"""Fail-closed `HEAD^{tree}` pass cache for `rule0/guard.py` (`#344`).

Eliminates redundant full-repo structural and diff guard scans across `pre-commit`,
`pre-push`, `PreToolUse`, and `poweruser train` whenever the exact clean committed
Git tree (`HEAD^{tree}`), config, `extra_checks_module`, `plugin_modules`, and
`rule0` + plugin versions are identical to an already-verified 0-violation run.

Fail-closed guarantees:
  - Never caches a failing run (only 0-violation passes write an entry).
  - Never hits on dirty working trees or untracked files in `scan_dirs` / outside `skip_dirs`.
  - Always bypassed when `--no-cache` (`use_cache=False`) is explicitly requested.
  - Corrupt, unreadable, or symlinked cache files warn cleanly and fall back to a full scan.
  - Bounded LRU cap (`MAX_PASS_CACHE_ENTRIES = 32`) keeps `<git-common-dir>` compact.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any, Dict, List, Mapping, Optional, Tuple

import rule0
from rule0._guard_advise import is_link_or_junction, is_under_any_dir, resolve_git_dir
from rule0.config import ProjectConfig
from rule0.plugins import get_plugin_cache_fingerprint

PASS_CACHE_VERSION = 1
GUARD_TREE_CACHE_FILENAME = "rule0_guard_pass_cache.json"
MAX_PASS_CACHE_ENTRIES = 32

_HEX_SHA_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
_CONFLICT_STATUSES: frozenset[str] = frozenset({"DD", "AU", "UD", "UA", "DU", "AA", "UU"})


def resolve_guard_pass_cache_path(repo_root: Path) -> Optional[Path]:
    """Return `<git-common-dir>/rule0_guard_pass_cache.json` (shared across linked worktrees)."""
    root = Path(repo_root).resolve()
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--git-common-dir"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5.0,
        )
    except (OSError, subprocess.SubprocessError):
        proc = None

    git_common: Optional[Path] = None
    if proc is not None and proc.returncode == 0 and proc.stdout.strip():
        cand = Path(proc.stdout.strip())
        if not cand.is_absolute():
            cand = (root / cand).resolve()
        else:
            cand = cand.resolve()
        if cand.is_dir():
            git_common = cand
    if git_common is None:
        git_common = resolve_git_dir(root)
    if git_common is None or not git_common.is_dir():
        return None
    cache_path = git_common / GUARD_TREE_CACHE_FILENAME
    if is_link_or_junction(cache_path):
        sys.stderr.write(f"WARNING: refusing symlinked guard pass cache {cache_path}; running full scan.\n")
        return None
    return cache_path


def _parse_porcelain_z(raw_stdout: bytes) -> List[Tuple[str, str]]:
    """Parse `git status --porcelain=v1 --untracked-files=all -z` into `(xy, relpath)` pairs."""
    if not raw_stdout:
        return []
    tokens = raw_stdout.split(b"\x00")
    entries: List[Tuple[str, str]] = []
    idx = 0
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        idx += 1
        if not tok:
            continue
        if len(tok) < 4 or tok[2:3] != b" ":
            raise ValueError(f"Malformed git status -z entry: {tok!r}")
        xy = tok[:2].decode("ascii", errors="replace")
        rel = tok[3:].decode("utf-8", errors="replace").replace("\\", "/")
        entries.append((xy, rel))
        if xy[0] in ("R", "C") or xy[1] in ("R", "C"):
            # Skip NUL-delimited original path for rename/copy records.
            idx += 1
    return entries


def _is_untracked_ignorable(root: Path, rel: str, cfg: ProjectConfig) -> bool:
    """Return True strictly when an untracked path is outside `scan_dirs`/`strict_src_dirs` and under `skip_dirs`."""
    clean = rel.strip().removeprefix("./").rstrip("/")
    if not clean:
        return False
    fp = (root / clean).resolve()
    if is_under_any_dir(fp, root, cfg.rule0.scan_dirs) or is_under_any_dir(fp, root, cfg.rule0.strict_src_dirs):
        return False
    skip_dirs = set(cfg.rule0.skip_dirs)
    return bool(set(Path(clean).parts) & skip_dirs)


def _read_git_porcelain_entries(root: Path) -> Optional[List[Tuple[str, str]]]:
    try:
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(root),
                "-c",
                "core.quotepath=false",
                "status",
                "--porcelain=v1",
                "--untracked-files=all",
                "-z",
            ],
            capture_output=True,
            check=False,
            timeout=10.0,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    try:
        return _parse_porcelain_z(proc.stdout)
    except ValueError:
        return None


def resolve_clean_head_tree_sha(repo_root: Path, cfg: ProjectConfig) -> Optional[str]:
    """Return `HEAD^{tree}` SHA strictly when working tree + index are clean relative to `HEAD`."""
    root = Path(repo_root).resolve()
    entries = _read_git_porcelain_entries(root)
    if entries is None:
        return None
    for xy, rel in entries:
        if xy != "??":
            return None
        if not _is_untracked_ignorable(root, rel, cfg):
            return None
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--verify", "HEAD^{tree}"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5.0,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    tree_sha = proc.stdout.strip().lower()
    if not _HEX_SHA_RE.fullmatch(tree_sha):
        return None
    return tree_sha


def resolve_clean_staged_tree_sha(repo_root: Path, cfg: ProjectConfig) -> Optional[str]:
    """Return staged index tree SHA (`git write-tree`) strictly when disk matches index 100%.

    Used by `pre-commit` (`--check --check-diff --staged`) so a 0-violation commit stamps
    the exact tree SHA that `git commit` is about to record as `HEAD^{tree}`. Fails closed
    (returns `None`) whenever any unstaged worktree edit, merge conflict, or untracked file
    in `scan_dirs` / outside `skip_dirs` is present.
    """
    root = Path(repo_root).resolve()
    entries = _read_git_porcelain_entries(root)
    if entries is None:
        return None
    for xy, rel in entries:
        if xy == "??":
            if not _is_untracked_ignorable(root, rel, cfg):
                return None
            continue
        if xy in _CONFLICT_STATUSES or xy[1] != " ":
            return None
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "write-tree"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    tree_sha = proc.stdout.strip().lower()
    if not _HEX_SHA_RE.fullmatch(tree_sha):
        return None
    return tree_sha


def resolve_git_object_sha(repo_root: Path, ref: str) -> Optional[str]:
    """Resolve a Git ref (branch/tag/SHA) to its exact canonical commit/tree hex SHA."""
    clean = str(ref or "").strip()
    if not clean or clean.startswith("-"):
        return None
    if _HEX_SHA_RE.fullmatch(clean.lower()):
        return clean.lower()
    try:
        proc = subprocess.run(
            ["git", "-C", str(Path(repo_root).resolve()), "rev-parse", "--verify", clean],
            capture_output=True,
            text=True,
            check=False,
            timeout=5.0,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    sha = proc.stdout.strip().lower()
    return sha if _HEX_SHA_RE.fullmatch(sha) else None


def _hash_repo_relative_file(root: Path, rel_path: str) -> Optional[str]:
    try:
        fp = (root / rel_path).resolve()
        fp.relative_to(root)
        if not fp.is_file():
            return None
        return hashlib.sha256(fp.read_bytes()).hexdigest()
    except (OSError, ValueError):
        return None


def _compute_config_sha256(cfg: ProjectConfig) -> Optional[str]:
    h = hashlib.sha256()
    if cfg.config_path is not None:
        try:
            if not cfg.config_path.is_file():
                return None
            h.update(b"file:")
            h.update(cfg.config_path.read_bytes())
        except OSError:
            return None
    else:
        h.update(b"file:<none>")
    h.update(b"\ncfg:")
    cfg_blob = json.dumps(
        dataclasses.asdict(cfg),
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    ).encode("utf-8")
    h.update(cfg_blob)
    return h.hexdigest()


def _compute_extra_checks_sha256(root: Path, cfg: ProjectConfig) -> Optional[str]:
    r0 = cfg.rule0
    if not r0.extra_checks_module and not r0.plugin_modules:
        return ""
    h = hashlib.sha256()
    if r0.extra_checks_module:
        digest = _hash_repo_relative_file(root, r0.extra_checks_module)
        if digest is None:
            return None
        h.update(f"extra:{r0.extra_checks_module}={digest}\n".encode("utf-8"))
    for pm in sorted(r0.plugin_modules):
        digest = _hash_repo_relative_file(root, pm)
        if digest is None:
            return None
        h.update(f"plugin_mod:{pm}={digest}\n".encode("utf-8"))
    return h.hexdigest()


def build_guard_pass_cache_key(
    repo_root: Path,
    cfg: ProjectConfig,
    *,
    tree_sha: str,
    check_mode: str,
) -> Optional[str]:
    """Compute the deterministic composite pass-cache key (returns `None` to fail closed)."""
    if not _HEX_SHA_RE.fullmatch(tree_sha):
        return None
    root = Path(repo_root).resolve()
    config_sha = _compute_config_sha256(cfg)
    if config_sha is None:
        return None
    extra_sha = _compute_extra_checks_sha256(root, cfg)
    if extra_sha is None:
        return None

    payload = {
        "schema_version": PASS_CACHE_VERSION,
        "tree_sha": tree_sha,
        "config_sha256": config_sha,
        "extra_checks_sha256": extra_sha,
        "rule0_version": str(getattr(rule0, "__version__", "")),
        "python_version": list(sys.version_info[:2]),
        "plugins": get_plugin_cache_fingerprint(cfg),
        "check_mode": check_mode,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _load_pass_cache_doc(cache_path: Path) -> Optional[Dict[str, Dict[str, Any]]]:
    if not cache_path.is_file():
        return {}
    if is_link_or_junction(cache_path):
        sys.stderr.write(f"WARNING: refusing symlinked guard pass cache {cache_path}; running full scan.\n")
        return None
    try:
        raw = json.loads(cache_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"WARNING: ignoring unreadable/corrupt guard pass cache {cache_path}: {exc}\n")
        return None
    if (
        not isinstance(raw, dict)
        or raw.get("version") != PASS_CACHE_VERSION
        or not isinstance(raw.get("entries"), dict)
    ):
        sys.stderr.write(f"WARNING: ignoring incompatible guard pass cache {cache_path}; running full scan.\n")
        return None
    clean_entries: Dict[str, Dict[str, Any]] = {}
    for k, v in raw["entries"].items():
        if isinstance(k, str) and isinstance(v, dict) and isinstance(v.get("tree_sha"), str):
            clean_entries[k] = dict(v)
    return clean_entries


def _save_pass_cache_doc(cache_path: Path, entries: Mapping[str, Dict[str, Any]]) -> None:
    if is_link_or_junction(cache_path):
        return
    ranked = sorted(
        entries.items(),
        key=lambda item: int(item[1].get("recorded_at_ns") or 0),
        reverse=True,
    )[:MAX_PASS_CACHE_ENTRIES]
    payload = {
        "version": PASS_CACHE_VERSION,
        "entries": dict(ranked),
    }
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = cache_path.with_name(f"{cache_path.name}.tmp.{os.getpid()}")
        tmp_path.write_text(json.dumps(payload, separators=(",", ":"), sort_keys=True), encoding="utf-8")
        os.replace(tmp_path, cache_path)
    except OSError as exc:
        sys.stderr.write(f"WARNING: unable to write guard pass cache {cache_path}: {exc}\n")


def lookup_guard_pass_cache(
    repo_root: Path,
    cfg: ProjectConfig,
    *,
    check_mode: str,
) -> Tuple[bool, Optional[str], Optional[str]]:
    """Check whether clean `HEAD^{tree}` has a verified 0-violation pass entry.

    Returns `(is_hit, tree_sha, cache_key)`. Fails closed (`is_hit=False`) on any error,
    dirty worktree, untracked file in `scan_dirs`/outside `skip_dirs`, or corrupt cache.
    """
    cache_path = resolve_guard_pass_cache_path(repo_root)
    if cache_path is None:
        return False, None, None
    tree_sha = resolve_clean_head_tree_sha(repo_root, cfg)
    if tree_sha is None:
        return False, None, None
    cache_key = build_guard_pass_cache_key(repo_root, cfg, tree_sha=tree_sha, check_mode=check_mode)
    if cache_key is None:
        return False, tree_sha, None
    entries = _load_pass_cache_doc(cache_path)
    if entries is None:
        return False, tree_sha, cache_key
    entry = entries.get(cache_key)
    if isinstance(entry, dict) and entry.get("tree_sha") == tree_sha and entry.get("check_mode") == check_mode:
        return True, tree_sha, cache_key
    return False, tree_sha, cache_key


def record_guard_pass_cache(
    repo_root: Path,
    cfg: ProjectConfig,
    *,
    tree_sha: Optional[str],
    check_mode: str,
    cache_key: Optional[str] = None,
) -> bool:
    """Persist a verified 0-violation pass entry for `tree_sha` (LRU-bounded to 32 entries)."""
    if not tree_sha:
        return False
    cache_path = resolve_guard_pass_cache_path(repo_root)
    if cache_path is None:
        return False
    eff_key = (
        cache_key
        if cache_key is not None
        else build_guard_pass_cache_key(repo_root, cfg, tree_sha=tree_sha, check_mode=check_mode)
    )
    if eff_key is None:
        return False
    entries = _load_pass_cache_doc(cache_path)
    if entries is None:
        entries = {}
    entries[eff_key] = {
        "tree_sha": tree_sha,
        "check_mode": check_mode,
        "recorded_at_ns": time.time_ns(),
    }
    _save_pass_cache_doc(cache_path, entries)
    return True


def build_diff_check_mode(
    repo_root: Path,
    resolved_base: Optional[str],
    *,
    pr_body: Optional[str] = None,
) -> Optional[str]:
    """Build deterministic `check_diff:<base_sha>:head=<head_sha>` mode string (or `None` when not cacheable).

    Binds diff pass-cache entries to the exact `HEAD` commit SHA (not just `HEAD^{tree}`) so
    commit-message amendments (e.g. `Spec-Ref:` / `Closes #N`) invalidate diff checks, and hashes
    `pr_body` plus GitHub Actions PR metadata env vars (`GITHUB_EVENT_PATH` bytes, `GITHUB_WORKSPACE`,
    `PR_TITLE`, `PR_BODY`) so workspace/event isolation remains strictly fail-closed.
    """
    if not resolved_base:
        return None
    base_sha = resolve_git_object_sha(repo_root, resolved_base)
    if not base_sha:
        return None
    head_sha = resolve_git_object_sha(repo_root, "HEAD")
    if not head_sha:
        return None
    mode = f"check_diff:{base_sha}:head={head_sha}"

    ev_digest = ""
    event_path = os.environ.get("GITHUB_EVENT_PATH", "").strip()
    if event_path:
        ep = Path(event_path)
        try:
            if ep.is_file():
                ev_digest = hashlib.sha256(ep.read_bytes()).hexdigest()[:16]
            else:
                ev_digest = f"missing:{event_path}"
        except OSError:
            return None

    env_context = {
        "pr_body": pr_body or "",
        "ev": ev_digest,
        "gh_ws": os.environ.get("GITHUB_WORKSPACE", ""),
        "pr_title_env": os.environ.get("PR_TITLE", ""),
        "pr_body_env": os.environ.get("PR_BODY", ""),
    }
    if any(env_context.values()):
        ctx_digest = hashlib.sha256(
            json.dumps(env_context, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()[:16]
        mode = f"{mode}:ctx={ctx_digest}"
    return mode
