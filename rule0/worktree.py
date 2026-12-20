"""Fail-closed dry-run audit & cleanup CLI for merged Git worktrees and orphaned directories.

Strictly DRY-RUN by default. Pass `--apply` to remove verified clean/merged worktrees
(`git worktree remove` + `git branch -d`, never `--force`/`-D`) and safe empty/sandbox-only
orphaned folders (detaching Windows NTFS junctions or POSIX symlinks without ever recursing
into external mirror targets).
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import unquote, urlparse

if __package__ in (None, ""):
    _THIS_ROOT = str(Path(__file__).resolve().parent.parent)
    if _THIS_ROOT not in sys.path:
        sys.path.insert(0, _THIS_ROOT)

from rule0.config import ProjectConfig, load_config
from rule0.hook_python import candidate_python_paths


def _norm_path(p: str | Path) -> str:
    return os.path.normcase(os.path.normpath(str(p)))


def _to_long_os_path(path: Path | str) -> str:
    abs_path = os.path.abspath(os.fspath(path))
    if os.name != "nt":
        return abs_path
    if abs_path.startswith("\\\\?\\"):
        return abs_path
    if abs_path.startswith("\\\\"):
        return "\\\\?\\UNC\\" + abs_path[2:]
    return "\\\\?\\" + abs_path


def _run(cmd: Sequence[str], cwd: Optional[Path] = None, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(cmd),
        cwd=str(cwd) if cwd is not None else None,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


def resolve_primary_repo_root(start_dir: Path) -> Path:
    """Resolve the primary repository checkout root from any linked Git worktree."""
    probe = Path(start_dir).resolve()
    proc = _run(["git", "-C", str(probe), "rev-parse", "--git-common-dir"], timeout=5.0)
    if proc.returncode == 0 and proc.stdout.strip():
        common = Path(proc.stdout.strip())
        if not common.is_absolute():
            common = (probe / common).resolve()
        return common.parent
    return probe


def _is_reparse_or_symlink(path: Path | str) -> bool:
    lp = _to_long_os_path(path)
    if hasattr(os.path, "isjunction") and os.path.isjunction(lp):
        return True
    try:
        st = os.lstat(lp)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400))


def _detach_reparse_point(path: Path | str) -> None:
    lp = _to_long_os_path(path)
    if os.name == "nt" and not (os.path.islink(lp) and not os.path.isdir(lp)):
        os.rmdir(lp)
    else:
        os.unlink(lp)


def _unlink_with_readonly_retry(lp: str, *, is_dir: bool) -> None:
    remove_fn = os.rmdir if is_dir else os.unlink
    try:
        remove_fn(lp)
    except PermissionError:
        mode = stat.S_IWRITE | stat.S_IREAD | (stat.S_IEXEC if is_dir else 0)
        os.chmod(lp, mode)
        remove_fn(lp)


def safe_remove_tree(root: Path) -> None:
    """Iteratively remove ``root`` using extended-length paths without recursing into symlinks/junctions."""
    root_lp = _to_long_os_path(root)
    if _is_reparse_or_symlink(root_lp):
        _detach_reparse_point(root_lp)
        return
    try:
        root_st = os.lstat(root_lp)
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(root_st.st_mode):
        _unlink_with_readonly_retry(root_lp, is_dir=False)
        return

    stack: List[Tuple[str, bool]] = [(root_lp, False)]
    while stack:
        cur_lp, visited = stack.pop()
        if visited:
            _unlink_with_readonly_retry(cur_lp, is_dir=True)
            continue
        stack.append((cur_lp, True))
        try:
            with os.scandir(cur_lp) as entries:
                entry_paths = [entry.path for entry in entries]
        except PermissionError:
            os.chmod(cur_lp, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
            with os.scandir(cur_lp) as entries:
                entry_paths = [entry.path for entry in entries]
        for entry_lp in entry_paths:
            if _is_reparse_or_symlink(entry_lp):
                _detach_reparse_point(entry_lp)
                continue
            try:
                entry_st = os.lstat(entry_lp)
            except FileNotFoundError:
                continue
            if stat.S_ISDIR(entry_st.st_mode):
                stack.append((entry_lp, False))
            else:
                _unlink_with_readonly_retry(entry_lp, is_dir=False)


def _is_dev_sandbox_only_orphan(child: Path, entries: Sequence[str], safe_entries: Set[str]) -> bool:
    if not (set(entries) <= safe_entries):
        return False
    if "data" not in entries:
        return True
    data_dir = child / "data"
    if _is_reparse_or_symlink(data_dir) or not data_dir.is_dir():
        return False
    return {entry.name for entry in data_dir.iterdir()} <= {"dev"}


def _file_uri_to_path(uri: str) -> Optional[str]:
    parsed = urlparse(uri.strip())
    if parsed.scheme and parsed.scheme.lower() != "file":
        return None
    raw_path = unquote(parsed.path or "")
    if not raw_path:
        return None
    if os.name == "nt":
        if raw_path.startswith("/") and len(raw_path) >= 3 and raw_path[2] == ":":
            return raw_path[1:]
        if parsed.netloc:
            return f"//{parsed.netloc}{raw_path}"
    return raw_path


def load_protected_names(protect_file: Optional[Path], cli_names: Iterable[str]) -> Set[str]:
    names: Set[str] = {n.strip() for n in cli_names if n and n.strip()}
    if protect_file is not None and protect_file.exists():
        for raw_line in protect_file.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if line and not line.startswith("#"):
                names.add(line)
    return names


def load_protected_conversation_workspaces(
    state_dir: Optional[Path],
    *,
    allow_missing_db: bool = False,
) -> Tuple[Set[str], Set[str]]:
    """Optionally inspect a harness's read-only conversation DB to protect active/pinned worktrees."""
    if state_dir is None or not state_dir.exists():
        return set(), set()
    db_path = state_dir / "conversation_summaries.db"
    if not db_path.is_file():
        if allow_missing_db:
            return set(), set()
        raise FileNotFoundError(
            f"Fail-closed: Harness state dir exists at {state_dir}, but {db_path} is missing "
            "(pass --allow-missing-state-db to override)."
        )

    annotations_dir = state_dir / "annotations"
    pinned_ids: Set[str] = set()
    if annotations_dir.is_dir():
        for ann in annotations_dir.iterdir():
            if ann.is_file():
                raw = ann.read_bytes().decode("utf-8", errors="ignore").replace(" ", "")
                if "pinned:true" in raw and "archived:true" not in raw:
                    pinned_ids.add(ann.stem)

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        active_ws: Set[str] = set()
        pinned_ws: Set[str] = set()
        rows = conn.execute(
            "SELECT conversation_id, workspace_uris, status, not_fully_idle FROM conversation_summaries"
        ).fetchall()
        for cid, raw_uris, status, nfi in rows:
            is_active = (status != "CASCADE_RUN_STATUS_IDLE") or (nfi != 0)
            is_pinned = cid in pinned_ids
            if not (is_active or is_pinned) or not raw_uris:
                continue
            parsed = json.loads(raw_uris)
            if not isinstance(parsed, list):
                continue
            for uri in parsed:
                if isinstance(uri, str) and uri.strip():
                    local_path = _file_uri_to_path(uri)
                    if local_path:
                        norm_p = _norm_path(local_path)
                        if is_active:
                            active_ws.add(norm_p)
                        if is_pinned:
                            pinned_ws.add(norm_p)
        return active_ws, pinned_ws
    finally:
        conn.close()


def _worktree_has_submodules(wt_path: Path) -> bool:
    """Return True when a linked worktree tracks `.gitmodules` or has a worktree admin `modules/` dir."""
    if not wt_path.is_dir():
        return False
    if (wt_path / ".gitmodules").is_file():
        return True
    git_file = wt_path / ".git"
    if git_file.is_file():
        lines = git_file.read_text(encoding="utf-8", errors="replace").splitlines()
        if lines and lines[0].strip().lower().startswith("gitdir:"):
            raw = lines[0].split(":", 1)[1].strip()
            gitdir = Path(raw) if Path(raw).is_absolute() else (wt_path / raw).resolve()
            if (gitdir / "modules").is_dir():
                return True
    return False


def _parse_worktrees(primary_repo: Path) -> List[Dict[str, str]]:
    proc = _run(["git", "-C", str(primary_repo), "worktree", "list", "--porcelain"])
    if proc.returncode != 0:
        raise RuntimeError(f"git worktree list failed: {proc.stderr.strip()}")
    worktrees: List[Dict[str, str]] = []
    cur: Dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if line.startswith("worktree "):
            if cur:
                worktrees.append(cur)
            cur = {"path": line[len("worktree ") :].strip(), "head": "", "branch": "(detached)"}
        elif line.startswith("HEAD "):
            cur["head"] = line[len("HEAD ") :].strip()
        elif line.startswith("branch refs/heads/"):
            cur["branch"] = line[len("branch refs/heads/") :].strip()
    if cur:
        worktrees.append(cur)
    return worktrees


def collect_audit(
    primary_repo: Path,
    *,
    config: Optional[ProjectConfig] = None,
    orphan_roots: Sequence[Path] = (),
    active_ws: Optional[Set[str]] = None,
    pinned_ws: Optional[Set[str]] = None,
    protected_names: Optional[Set[str]] = None,
    merge_target: str = "origin/main",
) -> Dict[str, Any]:
    cfg = config if config is not None else load_config(primary_repo)
    wcfg = cfg.worktree
    act = active_ws or set()
    pin = pinned_ws or set()
    prot = protected_names or set()
    protected_branches = set(wcfg.protected_branches) | prot
    safe_entries = set(wcfg.safe_sandbox_entries)

    primary_norm = _norm_path(primary_repo)
    cwd_norm = _norm_path(Path.cwd())
    registered_norms: Set[str] = set()
    safe_merged_clean: List[Dict[str, Any]] = []
    merged_blocked: List[Dict[str, Any]] = []
    unmerged: List[Dict[str, Any]] = []

    for wt in _parse_worktrees(primary_repo):
        wt_path = Path(wt["path"])
        wt_norm = _norm_path(wt_path)
        registered_norms.add(wt_norm)
        if wt_norm == primary_norm:
            continue
        branch = wt["branch"]
        head = wt["head"]
        exists = wt_path.is_dir()
        is_dirty = False
        if exists:
            st = _run(
                [
                    "git",
                    "-c",
                    "core.longpaths=true",
                    "-C",
                    str(wt_path),
                    "status",
                    "--porcelain",
                    "--ignore-submodules=none",
                ]
            )
            is_dirty = (st.returncode != 0) or bool(st.stdout.strip())
        is_merged = bool(head) and (
            _run(["git", "-C", str(primary_repo), "merge-base", "--is-ancestor", head, merge_target]).returncode == 0
        )

        reasons: List[str] = []
        if not is_merged:
            reasons.append("unmerged")
        if is_dirty:
            reasons.append("dirty")
        if wt_norm in act:
            reasons.append("active_chat")
        if wt_norm in pin:
            reasons.append("pinned_chat")
        if branch in protected_branches or wt_path.name in prot:
            reasons.append("protected")
        if wt_norm == cwd_norm:
            reasons.append("cwd")
        if not exists:
            reasons.append("missing_dir")

        entry = {"path": str(wt_path), "branch": branch, "head": head[:8], "merged": is_merged, "dirty": is_dirty, "reasons": reasons}
        if not is_merged:
            unmerged.append(entry)
        elif reasons:
            merged_blocked.append(entry)
        else:
            safe_merged_clean.append(entry)

    orphan_empty: List[Dict[str, Any]] = []
    orphan_dev_sandbox_only: List[Dict[str, Any]] = []
    orphan_manual_review: List[Dict[str, Any]] = []
    for root in orphan_roots:
        if not root.is_dir():
            continue
        for child in sorted(root.iterdir(), key=lambda p: p.name.lower()):
            if not child.is_dir():
                continue
            cnorm = _norm_path(child)
            if cnorm in registered_norms:
                continue
            entries = sorted(c.name for c in child.iterdir())
            if child.name in prot:
                orphan_manual_review.append({"path": str(child), "reason": "protected", "entries": entries[:10]})
            elif cnorm in act:
                orphan_manual_review.append({"path": str(child), "reason": "active_chat", "entries": entries[:10]})
            elif cnorm in pin:
                orphan_manual_review.append({"path": str(child), "reason": "pinned_chat", "entries": entries[:10]})
            elif not entries:
                orphan_empty.append({"path": str(child), "entries": []})
            elif _is_dev_sandbox_only_orphan(child, entries, safe_entries):
                orphan_dev_sandbox_only.append({"path": str(child), "entries": entries})
            else:
                orphan_manual_review.append({"path": str(child), "reason": "has_other_files", "entries": entries[:10]})

    return {
        "primary_repo": str(primary_repo),
        "protected_names": sorted(prot),
        "safe_merged_clean": safe_merged_clean,
        "merged_blocked": merged_blocked,
        "unmerged": unmerged,
        "orphan_empty": orphan_empty,
        "orphan_dev_sandbox_only": orphan_dev_sandbox_only,
        "orphan_manual_review": orphan_manual_review,
    }


def apply_cleanup(
    primary_repo: Path,
    audit: Dict[str, Any],
    *,
    config: Optional[ProjectConfig] = None,
    skip_worktrees: bool = False,
    skip_orphans: bool = False,
    run_gc: bool = True,
) -> Dict[str, Any]:
    cfg = config if config is not None else load_config(primary_repo)
    wcfg = cfg.worktree
    protected_branches = set(wcfg.protected_branches) | set(audit.get("protected_names", ()))
    removed_worktrees: List[str] = []
    deleted_branches: List[str] = []
    warnings: List[str] = []
    removed_orphans: List[str] = []
    errors: List[str] = []

    if not skip_worktrees:
        for wt in audit["safe_merged_clean"]:
            wt_path = Path(wt["path"])
            branch = wt["branch"]

            has_sandbox = wt_path.is_dir() and any((wt_path / rel).exists() for rel in wcfg.sandbox_marker_paths)
            if has_sandbox and wcfg.pre_clean_command:
                py_cands = candidate_python_paths(wt_path, venv_candidates=cfg.venv_candidates)
                py_exe = next((p for p in py_cands if p.is_file()), Path(sys.executable))
                cmd = [str(py_exe) if tok == "{python}" else tok for tok in wcfg.pre_clean_command]
                clean_proc = _run(cmd, cwd=wt_path, timeout=45.0)
                for line in (clean_proc.stdout + "\n" + clean_proc.stderr).splitlines():
                    if "[WARNING]" in line:
                        warnings.append(f"{wt_path.name}: {line.strip()}")
                if clean_proc.returncode != 0:
                    errors.append(f"pre_clean_command failed for {wt_path}: {clean_proc.stderr.strip()}")
                    continue

            for rel in wcfg.reparse_unlink_relpaths:
                sub = wt_path / rel
                if _is_reparse_or_symlink(sub):
                    _detach_reparse_point(sub)

            build_failed = False
            for rel in wcfg.build_purge_relpaths:
                bdir = wt_path / rel
                try:
                    if _is_reparse_or_symlink(bdir):
                        errors.append(f"Fail-closed: refusing to purge reparse/symlink build directory {bdir}")
                        build_failed = True
                        break
                    if bdir.is_dir():
                        safe_remove_tree(bdir)
                except OSError as exc:
                    errors.append(f"Build directory cleanup failed for {bdir}: {exc}")
                    build_failed = True
                    break
            if build_failed:
                continue

            has_submodules = _worktree_has_submodules(wt_path)
            if has_submodules:
                sub_st = _run(
                    [
                        "git",
                        "-c",
                        "core.longpaths=true",
                        "-C",
                        str(wt_path),
                        "status",
                        "--porcelain",
                        "--ignore-submodules=none",
                    ]
                )
                if sub_st.returncode != 0 or sub_st.stdout.strip():
                    errors.append(
                        f"Fail-closed: refusing to remove worktree with dirty/unverified submodule state: {wt_path}"
                    )
                    continue

            rm_cmd = ["git", "-c", "core.longpaths=true", "-C", str(primary_repo), "worktree", "remove"]
            if has_submodules:
                # Git requires `--force --force` to remove a linked worktree containing initialized
                # submodules WITHOUT calling `submodule deinit --all` (which clears `submodule.<name>.url`
                # in the shared primary `.git/config` when extensions.worktreeConfig is off).
                # Only allowed here after clean `--ignore-submodules=none` + merged checks succeeded.
                rm_cmd.extend(["--force", "--force"])
            rm_cmd.append(str(wt_path))
            rm_proc = _run(rm_cmd)
            if rm_proc.returncode != 0:
                errors.append(f"git worktree remove failed for {wt_path}: {rm_proc.stderr.strip()}")
                continue
            removed_worktrees.append(str(wt_path))

            if branch and branch not in ("(detached)", *protected_branches):
                br_proc = _run(["git", "-C", str(primary_repo), "branch", "-d", branch])
                if br_proc.returncode == 0:
                    deleted_branches.append(branch)
                else:
                    errors.append(f"git branch -d {branch} skipped/failed: {br_proc.stderr.strip()}")

        prune_proc = _run(["git", "-C", str(primary_repo), "worktree", "prune"])
        if prune_proc.returncode != 0:
            errors.append(f"git worktree prune failed: {prune_proc.stderr.strip()}")

    if not skip_orphans:
        for item in audit["orphan_empty"] + audit["orphan_dev_sandbox_only"]:
            orph_path = Path(item["path"])
            try:
                safe_remove_tree(orph_path)
                removed_orphans.append(str(orph_path))
            except OSError as exc:
                errors.append(f"orphan removal failed for {orph_path}: {exc}")

    if run_gc and (removed_worktrees or removed_orphans):
        gc_proc = _run(["git", "-C", str(primary_repo), "gc", "--auto"], timeout=120.0)
        if gc_proc.returncode != 0:
            errors.append(f"git gc --auto failed: {gc_proc.stderr.strip()}")

    return {
        "removed_worktrees": removed_worktrees,
        "deleted_branches": deleted_branches,
        "warnings": warnings,
        "removed_orphans": removed_orphans,
        "errors": errors,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Fail-closed dry-run audit & cleanup for merged Git worktrees.")
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--skip-worktrees", action="store_true")
    parser.add_argument("--skip-orphans", action="store_true")
    parser.add_argument("--no-gc", action="store_true")
    parser.add_argument("--no-fetch", action="store_true", help="Skip `git fetch origin` (offline tests only).")
    parser.add_argument("--merge-target", default="origin/main")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--protect", action="append", default=[])
    parser.add_argument("--primary-repo", type=Path, default=None)
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--state-dir", type=Path, default=None, help="Optional harness conversation-summaries state directory (e.g. from worktree.harness_state_dir).")
    parser.add_argument("--protect-file", type=Path, default=None)
    parser.add_argument("--extra-orphan-root", action="append", default=[], type=Path)
    parser.add_argument("--allow-missing-state-db", action="store_true")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    primary_repo = args.primary_repo.resolve() if args.primary_repo else resolve_primary_repo_root(Path.cwd())
    if not (primary_repo / ".git").exists():
        print(f"ERROR: Primary repo not found at {primary_repo}", file=sys.stderr)
        return 2
    cfg = load_config(primary_repo, config_path=args.config)

    if not args.no_fetch:
        fetch_proc = _run(["git", "-C", str(primary_repo), "fetch", "origin", "--quiet"], timeout=30.0)
        if fetch_proc.returncode != 0:
            print(f"ERROR: Fail-closed abort — `git fetch origin` failed ({fetch_proc.stderr.strip()}).", file=sys.stderr)
            return 2

    state_dir: Optional[Path] = args.state_dir
    if state_dir is None and cfg.worktree.harness_state_dir:
        state_dir = Path(os.path.expanduser(cfg.worktree.harness_state_dir))
    if state_dir is not None:
        state_dir = state_dir.resolve()
    protect_file = args.protect_file or (state_dir / "worktree_cleanup_protect.txt" if state_dir else None)

    try:
        protected_names = load_protected_names(protect_file, args.protect)
        active_ws, pinned_ws = load_protected_conversation_workspaces(
            state_dir, allow_missing_db=args.allow_missing_state_db
        )
    except (FileNotFoundError, OSError, sqlite3.Error, json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    orphan_roots: List[Path] = [primary_repo.parent / f"{primary_repo.name}_worktrees"]
    if state_dir is not None:
        orphan_roots.insert(0, state_dir / "worktrees" / primary_repo.name)
    for raw in (*cfg.worktree.extra_orphan_roots, *args.extra_orphan_root):
        orphan_roots.append(Path(os.path.expanduser(str(raw))))

    audit = collect_audit(
        primary_repo,
        config=cfg,
        orphan_roots=orphan_roots,
        active_ws=active_ws,
        pinned_ws=pinned_ws,
        protected_names=protected_names,
        merge_target=args.merge_target,
    )
    apply_result = None
    if args.apply:
        apply_result = apply_cleanup(
            primary_repo,
            audit,
            config=cfg,
            skip_worktrees=args.skip_worktrees,
            skip_orphans=args.skip_orphans,
            run_gc=not args.no_gc,
        )

    payload: Dict[str, Any] = {"mode": "apply" if args.apply else "dry-run", "audit": audit}
    if apply_result is not None:
        payload["apply_result"] = apply_result
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"=== {cfg.repo_name} Worktree Audit [{'APPLY' if args.apply else 'DRY-RUN'}] ===")
        print(f"Safe merged+clean: {len(audit['safe_merged_clean'])} | Blocked: {len(audit['merged_blocked'])} | Unmerged: {len(audit['unmerged'])}")
        print(f"Orphans (empty/sandbox/manual): {len(audit['orphan_empty'])}/{len(audit['orphan_dev_sandbox_only'])}/{len(audit['orphan_manual_review'])}")
    return 1 if (apply_result and apply_result["errors"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
