"""Pure-stdlib Git diff, SDID design, AST testing,hotspot, and ledger evaluation pillar builders for `rule0.review_pack` (`DEC-012`).

Kept separate from `rule0/review_pack.py` so every `review_pack_engine` module stays well under `< 1,800` lines.
Imports strictly from `config_core`, `guard_engine`, `spec_engine`, `ledger_engine`, and Python stdlib.
"""

from __future__ import annotations

import ast
import difflib
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tokenize
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from rule0._spec_pr_backstop import resolve_spec_first_diff_base
from rule0._guard_test_mutation import audit_diff_mutations
from rule0._guard_test_quality import audit_test_diff, audit_test_quality_static, summarize_rule_counts
from rule0._spec_parity import parse_test_ref, test_node_has_negative_assertion, validate_verification_test_refs
from rule0._spec_pending import (
    SDID_ACK_FILENAME,
    SHA256_HEX_RE,
    compute_merge_base_diff_sha256,
    resolve_pending_dir,
)
from rule0._spec_yaml import DEC_FLAT_MAPPING_KEYS, SpecGuardError, parse_yaml_subset_frontmatter
from rule0.config import ProjectConfig
from rule0.spec import (
    audit_accepted_spec_amendments,
    audit_spec_api_drift,
    audit_spec_first_diff,
    audit_spec_graph_imports,
    audit_spec_module_coverage,
    audit_unmapped_source_roots,
    check_index_fresh,
    match_module_glob,
    resolve_inside_root,
    validate_pending_fragments,
    validate_spec,
)
from rule0.test_audit import audit_test_files_static

GIT_TIMEOUT_S = 20.0
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
_UPPER_SNAKE_RE = re.compile(r"^[A-Z][A-Z0-9_]+$")
_ENUM_BASE_NAMES: frozenset[str] = frozenset({"Enum", "IntEnum", "StrEnum", "Flag", "IntFlag", "ReprEnum"})
_ALLOWLIST_CALL_NAMES: frozenset[str] = frozenset({"frozenset", "set", "tuple"})

_RULE0_OK_COMMENT_RE = re.compile(
    r"(?:^|\s)#\s*rule0-ok(?:\s*:\s*(\S.*?))?\s*$",
    re.IGNORECASE,
)

HOTSPOT_KIND_PRIORITY: Dict[str, int] = {
    "rule0_ok_exemption": 0,
    "accepted_spec_amendment": 1,
    "anti_spec_or_reopen_trigger_edit": 2,
    "hazard_touch": 3,
    "test_deleted": 4,
    "test_skipped": 5,
    "test_assertion_weakened": 6,
    "security_or_hook_boundary": 7,
    "ci_or_release_workflow": 8,
    "mock_target": 9,
}


def run_git_review(
    root: Path,
    args: Sequence[str],
    *,
    timeout: float = GIT_TIMEOUT_S,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(root), "-c", "core.quotepath=false", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=timeout,
    )


def _norm_relpath(raw: str) -> str:
    norm = raw.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def resolve_repo_confined_relpath(root: Path, maybe_path: Optional[Path]) -> Optional[str]:
    if maybe_path is None:
        return None
    resolved = maybe_path.resolve()
    try:
        return resolved.relative_to(root).as_posix()
    except ValueError:
        return None


def inspect_working_tree_dirty_entries(
    root: Path,
    *,
    ignore_untracked_relpath: Optional[str] = None,
) -> List[str]:
    """Return non-empty porcelain entries if the Git working tree has uncommitted or untracked changes."""
    proc = subprocess.run(
        [
            "git",
            "-C",
            str(root),
            "-c",
            "core.quotepath=false",
            "status",
            "--porcelain",
            "-z",
            "--ignore-submodules=none",
        ],
        capture_output=True,
        check=False,
        timeout=GIT_TIMEOUT_S,
    )
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(f"[ReceiptGitError] git status failed in {root}: {detail}")

    tokens = proc.stdout.decode("utf-8", errors="replace").split("\x00")
    dirty: List[str] = []
    idx = 0
    while idx < len(tokens):
        entry = tokens[idx]
        idx += 1
        if not entry:
            continue
        status_xy = entry[:2]
        rel_path = _norm_relpath(entry[3:])
        if status_xy[0] in ("R", "C") and idx < len(tokens):
            idx += 1
        if ignore_untracked_relpath is not None and status_xy == "??" and rel_path == ignore_untracked_relpath:
            continue
        dirty.append(f"{status_xy} {rel_path}")
    return dirty


def resolve_head_sha(root: Path) -> str:
    proc = run_git_review(root, ["rev-parse", "--verify", "HEAD^{commit}"])
    sha = proc.stdout.strip().lower()
    if proc.returncode != 0 or not SHA40_RE.match(sha):
        detail = (proc.stderr or proc.stdout or "unknown HEAD").strip()
        raise ValueError(f"[ReceiptGitError] Cannot resolve committed Git HEAD in {root}: {detail}")
    return sha


def resolve_effective_base_ref(root: Path, cfg: ProjectConfig, explicit_base_ref: Optional[str]) -> str:
    if explicit_base_ref is not None:
        clean = str(explicit_base_ref).strip()
        if not clean or clean.startswith("-"):
            raise ValueError(f"[ReceiptBaseRef] Invalid --base-ref value: {explicit_base_ref!r}")
        verify = run_git_review(root, ["rev-parse", "--verify", f"{clean}^{{commit}}"])
        if verify.returncode != 0:
            detail = (verify.stderr or verify.stdout or "unknown ref").strip()
            raise ValueError(f"[ReceiptBaseRef] Cannot resolve --base-ref {clean!r}: {detail}")
        return clean

    candidates: List[str] = []
    if cfg.worktree.default_branch and cfg.worktree.default_branch.strip():
        clean_def = (
            cfg.worktree.default_branch.strip()
            .removeprefix("origin/")
            .removeprefix("refs/heads/")
            .strip()
        )
        if clean_def:
            candidates.extend([f"origin/{clean_def}", clean_def])

    sym = run_git_review(root, ["symbolic-ref", "--short", "refs/remotes/origin/HEAD"])
    if sym.returncode == 0 and sym.stdout.strip():
        sym_ref = sym.stdout.strip()
        if sym_ref not in candidates:
            candidates.append(sym_ref)

    for fallback in ("origin/main", "origin/master", "main", "master"):
        if fallback not in candidates:
            candidates.append(fallback)

    resolved_default: Optional[str] = None
    for cand in candidates:
        chk = run_git_review(root, ["rev-parse", "--verify", f"{cand}^{{commit}}"])
        if chk.returncode == 0:
            resolved_default = cand
            break

    train_or_default = resolve_spec_first_diff_base(
        root,
        cfg,
        base_ref=None,
        resolved_base=resolved_default,
    )
    if train_or_default is not None:
        return train_or_default
    if resolved_default is not None:
        return resolved_default
    raise ValueError("[ReceiptBaseRef] Could not resolve a default base Git ref; pass --base-ref <ref> explicitly")


def compute_commit_range_diff_sha256(
    root: Path,
    merge_base_sha: str,
    git_head_sha: str,
    *,
    exclude_relpaths: Sequence[str] = (),
) -> str:
    """Compute canonical 64-hex SHA-256 over `git diff --no-ext-diff --binary <merge_base_sha> <git_head_sha>`."""
    cmd: List[str] = [
        "git",
        "-C",
        str(root),
        "-c",
        "core.quotepath=false",
        "diff",
        "--no-ext-diff",
        "--binary",
        merge_base_sha,
        git_head_sha,
        "--",
        ".",
    ]
    for rel in sorted({_norm_relpath(r) for r in exclude_relpaths if r}):
        cmd.append(f":(exclude){rel}")
    proc = subprocess.run(cmd, capture_output=True, check=False, timeout=30.0)
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(
            f"[ReceiptGitError] git diff failed between {merge_base_sha[:12]} and {git_head_sha[:12]}: {detail}"
        )
    return hashlib.sha256(proc.stdout).hexdigest()


def collect_diff_name_status(
    root: Path,
    merge_base_sha: str,
    git_head_sha: str,
    *,
    exclude_relpaths: Sequence[str] = (),
) -> List[Tuple[str, Optional[str], str]]:
    """Return `(status_code, old_relpath_or_none, new_relpath)` for `<merge_base_sha>..<git_head_sha>`."""
    excluded = {_norm_relpath(r) for r in exclude_relpaths if r}
    proc = subprocess.run(
        [
            "git",
            "-C",
            str(root),
            "-c",
            "core.quotepath=false",
            "diff",
            "--name-status",
            "-z",
            merge_base_sha,
            git_head_sha,
        ],
        capture_output=True,
        check=False,
        timeout=20.0,
    )
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(f"[ReceiptGitError] git diff --name-status failed: {detail}")

    tokens = proc.stdout.decode("utf-8", errors="replace").split("\x00")
    entries: List[Tuple[str, Optional[str], str]] = []
    idx = 0
    while idx < len(tokens):
        st = tokens[idx].strip()
        idx += 1
        if not st:
            continue
        code = st[0]
        if code in ("R", "C"):
            if idx + 1 >= len(tokens):
                break
            old_p = _norm_relpath(tokens[idx])
            new_p = _norm_relpath(tokens[idx + 1])
            idx += 2
            if new_p in excluded:
                continue
            entries.append((st, old_p, new_p))
        else:
            if idx >= len(tokens):
                break
            p = _norm_relpath(tokens[idx])
            idx += 1
            if p in excluded:
                continue
            old_p = p if code in ("M", "D", "T") else None
            entries.append((code, old_p, p))
    return entries


def _git_show_blob_text(root: Path, rev: str, rel_posix: str) -> Optional[str]:
    proc = run_git_review(root, ["show", f"{rev}:{rel_posix}"])
    if proc.returncode != 0:
        return None
    return proc.stdout


def _extract_public_api_snapshot(
    source: str,
    rel_posix: str,
) -> Tuple[
    Dict[str, int],
    Dict[str, int],
    Dict[str, Tuple[str, int, bool]],
    Dict[str, Tuple[Dict[str, str], int]],
    Dict[str, Tuple[int, Dict[str, Tuple[str, int]]]],
]:
    tree = ast.parse(source, filename=rel_posix)
    funcs: Dict[str, int] = {}
    classes: Dict[str, int] = {}
    consts: Dict[str, Tuple[str, int, bool]] = {}
    func_defaults: Dict[str, Tuple[Dict[str, str], int]] = {}
    enums: Dict[str, Tuple[int, Dict[str, Tuple[str, int]]]] = {}

    def _record_defaults(fn_node: ast.FunctionDef | ast.AsyncFunctionDef, qualname: str) -> None:
        defs: Dict[str, str] = {}
        pos_args = list(fn_node.args.posonlyargs) + list(fn_node.args.args)
        pos_defs = list(fn_node.args.defaults)
        offset = len(pos_args) - len(pos_defs)
        for idx_d, d_expr in enumerate(pos_defs):
            defs[pos_args[offset + idx_d].arg] = ast.dump(d_expr, include_attributes=False)
        for kw_arg, kw_def in zip(fn_node.args.kwonlyargs, fn_node.args.kw_defaults):
            if kw_def is not None:
                defs[kw_arg.arg] = ast.dump(kw_def, include_attributes=False)
        func_defaults[qualname] = (defs, fn_node.lineno)

    def _is_allowlist_expr(expr: Optional[ast.expr]) -> bool:
        if expr is None:
            return False
        if isinstance(expr, (ast.Set, ast.Tuple, ast.List)):
            return True
        if isinstance(expr, ast.Call):
            fn = expr.func
            if isinstance(fn, ast.Name) and fn.id in _ALLOWLIST_CALL_NAMES:
                return True
        return False

    def _is_enum_class(cls_node: ast.ClassDef) -> bool:
        for base in cls_node.bases:
            bname = base.id if isinstance(base, ast.Name) else (base.attr if isinstance(base, ast.Attribute) else "")
            if bname in _ENUM_BASE_NAMES:
                return True
        return False

    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not stmt.name.startswith("_"):
                funcs[stmt.name] = stmt.lineno
                _record_defaults(stmt, stmt.name)
        elif isinstance(stmt, ast.ClassDef):
            if not stmt.name.startswith("_"):
                classes[stmt.name] = stmt.lineno
                for sub in stmt.body:
                    if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        if not sub.name.startswith("_") or sub.name in ("__init__", "__call__"):
                            _record_defaults(sub, f"{stmt.name}.{sub.name}")
                if _is_enum_class(stmt):
                    members: Dict[str, Tuple[str, int]] = {}
                    for sub in stmt.body:
                        if isinstance(sub, ast.Assign) and sub.value is not None:
                            val_dump = ast.dump(sub.value, include_attributes=False)
                            for tgt in sub.targets:
                                if isinstance(tgt, ast.Name) and not tgt.id.startswith("_"):
                                    members[tgt.id] = (val_dump, sub.lineno)
                        elif isinstance(sub, ast.AnnAssign) and isinstance(sub.target, ast.Name) and sub.value is not None:
                            if not sub.target.id.startswith("_"):
                                members[sub.target.id] = (ast.dump(sub.value, include_attributes=False), sub.lineno)
                    enums[stmt.name] = (stmt.lineno, members)
        elif isinstance(stmt, ast.Assign):
            val_dump = ast.dump(stmt.value, include_attributes=False)
            is_allow = _is_allowlist_expr(stmt.value)
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Name) and _UPPER_SNAKE_RE.match(tgt.id):
                    consts[tgt.id] = (val_dump, stmt.lineno, is_allow)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            if _UPPER_SNAKE_RE.match(stmt.target.id):
                val_dump = ast.dump(stmt.value, include_attributes=False) if stmt.value is not None else "<unassigned>"
                consts[stmt.target.id] = (val_dump, stmt.lineno, _is_allowlist_expr(stmt.value))

    return funcs, classes, consts, func_defaults, enums


def _collect_public_api_changes(
    root: Path,
    *,
    merge_base_sha: str,
    git_head_sha: str,
    diff_entries: Sequence[Tuple[str, Optional[str], str]],
    node_globs: Mapping[str, Sequence[str]],
) -> Tuple[List[str], Dict[str, List[str]]]:
    all_symbols: Set[str] = set()
    by_node: Dict[str, Set[str]] = {}

    for status, old_p, new_p in diff_entries:
        if status == "D" or not new_p.endswith(".py"):
            continue
        owning_nodes = sorted(
            nid for nid, globs in node_globs.items() if any(match_module_glob(new_p, g) for g in globs)
        )
        if not owning_nodes:
            continue

        new_src = _git_show_blob_text(root, git_head_sha, new_p)
        if new_src is None:
            continue
        try:
            new_funcs, new_classes, new_consts, new_fdefs, new_enums = _extract_public_api_snapshot(new_src, new_p)
        except SyntaxError:
            continue

        old_funcs: Dict[str, int] = {}
        old_classes: Dict[str, int] = {}
        old_consts: Dict[str, Tuple[str, int, bool]] = {}
        old_fdefs: Dict[str, Tuple[Dict[str, str], int]] = {}
        old_enums: Dict[str, Tuple[int, Dict[str, Tuple[str, int]]]] = {}
        if old_p is not None and not status.startswith("C"):
            old_src = _git_show_blob_text(root, merge_base_sha, old_p)
            if old_src is not None:
                try:
                    old_funcs, old_classes, old_consts, old_fdefs, old_enums = _extract_public_api_snapshot(
                        old_src, old_p
                    )
                except SyntaxError:
                    old_funcs, old_classes, old_consts, old_fdefs, old_enums = {}, {}, {}, {}, {}

        file_syms: List[str] = []
        for fname in sorted(new_funcs):
            if fname not in old_funcs:
                file_syms.append(f"{new_p}:func:{fname}")
        for cname in sorted(new_classes):
            if cname not in old_classes:
                file_syms.append(f"{new_p}:class:{cname}")
        for kname, (new_val, _ln, _is_allow) in sorted(new_consts.items()):
            if kname not in old_consts or old_consts[kname][0] != new_val:
                file_syms.append(f"{new_p}:const:{kname}")
        for kname, (_old_val, _old_ln, was_allow) in sorted(old_consts.items()):
            if was_allow and kname not in new_consts:
                file_syms.append(f"{new_p}:allowlist:{kname}")
        for fn_key, (new_defs, _ln) in sorted(new_fdefs.items()):
            if fn_key not in old_fdefs:
                continue
            old_defs = old_fdefs[fn_key][0]
            if old_defs != new_defs:
                for pname in sorted(set(old_defs) | set(new_defs)):
                    if old_defs.get(pname) != new_defs.get(pname):
                        file_syms.append(f"{new_p}:default_param:{fn_key}({pname})")
        for ename, (_cls_ln, new_members) in sorted(new_enums.items()):
            if ename not in old_classes:
                continue
            old_members = old_enums[ename][1] if ename in old_enums else {}
            for mname in sorted(set(old_members) | set(new_members)):
                if (
                    mname not in old_members
                    or mname not in new_members
                    or old_members[mname][0] != new_members[mname][0]
                ):
                    file_syms.append(f"{new_p}:enum:{ename}.{mname}")
        for ename, (_old_ln, old_members) in sorted(old_enums.items()):
            if ename in new_classes and ename not in new_enums:
                for mname in sorted(old_members):
                    file_syms.append(f"{new_p}:enum:{ename}.{mname}")

        for sym_entry in file_syms:
            all_symbols.add(sym_entry)
            for nid in owning_nodes:
                by_node.setdefault(nid, set()).add(sym_entry)

    return sorted(all_symbols), {nid: sorted(syms) for nid, syms in sorted(by_node.items())}


def _check_valid_no_spec_change_ack(
    root: Path,
    cfg: ProjectConfig,
    spec_path: Path,
    spec_rel: str,
    merge_base_sha: str,
    explicit_manifest: Optional[Path | str],
    ack_errors: List[str],
) -> bool:
    manifest_path = (
        (Path(explicit_manifest).resolve() if Path(explicit_manifest).is_absolute() else (root / explicit_manifest).resolve())
        if explicit_manifest is not None
        else (spec_path / SDID_ACK_FILENAME)
    )
    if not manifest_path.is_file():
        return False
    try:
        _pp, pending_rel, _sp, _sr = resolve_pending_dir(root, cfg, spec_rel, None)
    except SpecGuardError as exc:
        ack_errors.append(f"[SpecApiDrift] {exc}")
        return False
    excludes = [spec_rel, pending_rel, f"{spec_rel}/{SDID_ACK_FILENAME}"]
    try:
        excludes.append(manifest_path.relative_to(root).as_posix())
    except ValueError as exc:
        ack_errors.append(f"[SpecApiDrift] Invalid no_spec_change manifest path {manifest_path}: {exc}")
        return False
    expected_sha, sha_err = compute_merge_base_diff_sha256(root, merge_base_sha, exclude_relpaths=excludes)
    if sha_err is not None or expected_sha is None:
        ack_errors.append(f"[SpecApiDrift] {sha_err or 'Failed computing diff SHA-256'}")
        return False
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        ack_errors.append(f"[SpecApiDrift] Failed parsing {manifest_path.name}: {exc}")
        return False
    if not isinstance(data, dict):
        ack_errors.append(f"[SpecApiDrift] {manifest_path.name} must contain a JSON object")
        return False
    raw_sha = data.get("diff_sha256")
    rationale = data.get("rationale")
    return (
        data.get("kind") == "no_spec_change"
        and isinstance(raw_sha, str)
        and bool(SHA256_HEX_RE.match(raw_sha.strip()))
        and raw_sha.strip() == expected_sha
        and isinstance(rationale, str)
        and len(rationale.strip()) >= 8
    )


def _extract_h2_section_text(markdown_body: str, heading: str) -> str:
    lines = markdown_body.splitlines()
    collecting = False
    captured: List[str] = []
    for ln in lines:
        stripped = ln.strip()
        if stripped == heading:
            collecting = True
            continue
        if collecting and stripped.startswith("## "):
            break
        if collecting:
            captured.append(stripped)
    return "\n".join(x for x in captured if x)


def _detect_anti_spec_and_hazard_tampering(
    root: Path,
    *,
    spec_rel: str,
    hazards_rel: Optional[str],
    merge_base_sha: str,
    git_head_sha: str,
    diff_entries: Sequence[Tuple[str, Optional[str], str]],
) -> Tuple[List[str], List[str], List[Dict[str, Any]]]:
    dec_prefix = f"{spec_rel}/decisions/DEC-"
    haz_prefixes = [f"{spec_rel}/hazards/HAZ-"]
    if hazards_rel:
        alt_haz = f"{hazards_rel.rstrip('/')}/HAZ-"
        if alt_haz not in haz_prefixes:
            haz_prefixes.append(alt_haz)

    anti_edits: List[str] = []
    touched_hazards: List[str] = []
    hotspots: List[Dict[str, Any]] = []

    for status, old_p, new_p in diff_entries:
        is_dec = new_p.startswith(dec_prefix) and new_p.endswith(".md")
        is_haz = any(new_p.startswith(hp) for hp in haz_prefixes) and new_p.endswith(".md")
        if not (is_dec or is_haz):
            continue

        doc_stem = Path(new_p).stem
        if is_haz:
            touched_hazards.append(f"{doc_stem} ({new_p}): {status}")
            hotspots.append(
                {
                    "kind": "hazard_touch",
                    "path": new_p,
                    "line": 1,
                    "symbol": doc_stem,
                    "detail": f"Hazard specification `{doc_stem}` modified in diff (status={status})",
                }
            )

        lookup_old = old_p if old_p is not None else new_p
        if status == "A":
            continue
        old_text = _git_show_blob_text(root, merge_base_sha, lookup_old)
        if old_text is None:
            continue
        try:
            old_parsed = parse_yaml_subset_frontmatter(
                old_text,
                source=f"{merge_base_sha[:12]}:{lookup_old}",
                flat_mapping_keys=DEC_FLAT_MAPPING_KEYS if is_dec else (),
            )
        except SpecGuardError:
            continue
        old_anti = list(old_parsed.frontmatter.get("anti_specs") or ())
        old_trig = list(old_parsed.frontmatter.get("reopen_triggers") or ())
        old_anti_body = _extract_h2_section_text(old_parsed.body, "## Anti-Specs (Do Not Rebuild)") if is_dec else ""

        if status == "D":
            if old_anti or old_trig:
                msg = f"{doc_stem} ({lookup_old}): deleted pre-existing spec containing anti_specs/reopen_triggers"
                anti_edits.append(msg)
                hotspots.append(
                    {
                        "kind": "anti_spec_or_reopen_trigger_edit",
                        "path": lookup_old,
                        "line": 1,
                        "symbol": doc_stem,
                        "detail": msg,
                    }
                )
            continue

        new_text = _git_show_blob_text(root, git_head_sha, new_p)
        if new_text is None:
            fp = root / new_p
            if fp.is_file():
                new_text = fp.read_text(encoding="utf-8", errors="replace")
        if new_text is None:
            continue
        try:
            new_parsed = parse_yaml_subset_frontmatter(
                new_text,
                source=new_p,
                flat_mapping_keys=DEC_FLAT_MAPPING_KEYS if is_dec else (),
            )
        except SpecGuardError:
            continue

        new_anti = list(new_parsed.frontmatter.get("anti_specs") or ())
        new_trig = list(new_parsed.frontmatter.get("reopen_triggers") or ())
        new_anti_body = _extract_h2_section_text(new_parsed.body, "## Anti-Specs (Do Not Rebuild)") if is_dec else ""

        changed_parts: List[str] = []
        if old_anti != new_anti or (is_dec and old_anti_body != new_anti_body):
            changed_parts.append("anti_specs")
        if old_trig != new_trig:
            changed_parts.append("reopen_triggers")

        if changed_parts:
            joined = " & ".join(changed_parts)
            msg = f"{doc_stem} ({new_p}): modified {joined}"
            anti_edits.append(msg)
            hotspots.append(
                {
                    "kind": "anti_spec_or_reopen_trigger_edit",
                    "path": new_p,
                    "line": 1,
                    "symbol": doc_stem,
                    "detail": f"Modified existing `{joined}` in `{doc_stem}`",
                }
            )

    return sorted(anti_edits), sorted(touched_hazards), hotspots


def _extract_python_rule0_ok_comments(source: str) -> Dict[int, str]:
    found: Dict[int, str] = {}
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except tokenize.TokenError:
        tokens = []
    for tok in tokens:
        if tok.type != tokenize.COMMENT:
            continue
        m = _RULE0_OK_COMMENT_RE.search(tok.string)
        if m:
            reason = (m.group(1) or "").strip()
            found[tok.start[0]] = reason if reason else "<bare>"
    return found


def _build_python_line_symbol_map(source: str, rel_posix: str) -> Dict[int, str]:
    line_to_sym: Dict[int, str] = {}
    try:
        tree = ast.parse(source, filename=rel_posix)
    except SyntaxError:
        return line_to_sym

    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            end_ln = getattr(stmt, "end_lineno", stmt.lineno)
            for ln in range(stmt.lineno, end_ln + 1):
                line_to_sym[ln] = stmt.name
        elif isinstance(stmt, ast.ClassDef):
            cls_end = getattr(stmt, "end_lineno", stmt.lineno)
            for ln in range(stmt.lineno, cls_end + 1):
                line_to_sym[ln] = stmt.name
            for sub in stmt.body:
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    sub_end = getattr(sub, "end_lineno", sub.lineno)
                    for ln in range(sub.lineno, sub_end + 1):
                        line_to_sym[ln] = f"{stmt.name}.{sub.name}"
    return line_to_sym


def _collect_diff_added_rule0_ok_hotspots(
    root: Path,
    *,
    merge_base_sha: str,
    git_head_sha: str,
    diff_entries: Sequence[Tuple[str, Optional[str], str]],
    skip_dirs: Set[str],
) -> List[Dict[str, Any]]:
    hotspots: List[Dict[str, Any]] = []
    for status, old_p, new_p in diff_entries:
        if status == "D" or not new_p.endswith(".py"):
            continue
        if any(part in skip_dirs for part in Path(new_p).parts[:-1]):
            continue
        new_src = _git_show_blob_text(root, git_head_sha, new_p)
        if new_src is None:
            fp = root / new_p
            if fp.is_file():
                new_src = fp.read_text(encoding="utf-8", errors="replace")
        if new_src is None:
            continue
        old_src = (
            _git_show_blob_text(root, merge_base_sha, old_p)
            if (old_p is not None and not status.startswith("C"))
            else None
        )
        old_comments = _extract_python_rule0_ok_comments(old_src) if old_src is not None else {}
        new_comments = _extract_python_rule0_ok_comments(new_src)
        if not new_comments:
            continue

        old_lines = old_src.splitlines() if old_src is not None else []
        new_lines = new_src.splitlines()
        added_lns: Set[int] = set()
        removed_lns: Set[int] = set()
        matcher = difflib.SequenceMatcher(a=old_lines, b=new_lines, autojunk=False)
        for tag, i1, i2, j1, j2 in matcher.get_opcodes():
            if tag in ("replace", "delete"):
                for i_idx in range(i1, i2):
                    removed_lns.add(i_idx + 1)
            if tag in ("replace", "insert"):
                for j_idx in range(j1, j2):
                    added_lns.add(j_idx + 1)

        removed_reasons_budget: Dict[str, int] = {}
        for r_ln, r_reason in old_comments.items():
            if r_ln in removed_lns:
                removed_reasons_budget[r_reason] = removed_reasons_budget.get(r_reason, 0) + 1

        sym_map = _build_python_line_symbol_map(new_src, new_p)
        for ln, reason in sorted(new_comments.items()):
            if ln not in added_lns:
                continue
            if removed_reasons_budget.get(reason, 0) > 0:
                removed_reasons_budget[reason] -= 1
                continue
            detail = (
                "Added bare `# rule0-ok` exemption (missing reason)"
                if reason == "<bare>"
                else f"Added `# rule0-ok: {reason}`"
            )
            hotspots.append(
                {
                    "kind": "rule0_ok_exemption",
                    "path": new_p,
                    "line": ln,
                    "symbol": sym_map.get(ln),
                    "detail": detail,
                }
            )
    return hotspots


def first_changed_line_in_diff(root: Path, merge_base_sha: str, git_head_sha: str, rel_posix: str) -> int:
    proc = run_git_review(
        root,
        ["diff", "-U0", "--no-ext-diff", merge_base_sha, git_head_sha, "--", rel_posix],
    )
    if proc.returncode == 0:
        for raw in proc.stdout.splitlines():
            if raw.startswith("@@ "):
                m = re.search(r"\+(\d+)", raw)
                if m:
                    return max(1, int(m.group(1)))
    return 1


def is_under_any_dir_prefix(rel_posix: str, dirs: Sequence[str]) -> bool:
    for raw_d in dirs:
        clean = str(raw_d or "").replace("\\", "/").strip("/")
        if not clean:
            continue
        if clean == "." or rel_posix == clean or rel_posix.startswith(f"{clean}/"):
            return True
    return False


def dedup_and_sort_hotspots(items: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    seen_key: Set[Tuple[Any, ...]] = set()
    cleaned: List[Dict[str, Any]] = []
    for raw in items:
        kind = str(raw["kind"])
        path = str(raw["path"])
        line_val = raw.get("line")
        line = int(line_val) if isinstance(line_val, int) and not isinstance(line_val, bool) and line_val >= 1 else None
        sym_val = raw.get("symbol")
        symbol = str(sym_val) if isinstance(sym_val, str) and sym_val.strip() else None
        detail = str(raw["detail"]).strip()
        dedup_sig = (kind, path, line) if kind == "rule0_ok_exemption" else (kind, path, line, symbol, detail)
        if dedup_sig in seen_key:
            continue
        seen_key.add(dedup_sig)
        cleaned.append(
            {
                "kind": kind,
                "path": path,
                "line": line,
                "symbol": symbol,
                "detail": detail,
            }
        )

    cleaned.sort(
        key=lambda h: (
            HOTSPOT_KIND_PRIORITY.get(h["kind"], 99),
            h["path"],
            h["line"] if h["line"] is not None else 0,
            h["symbol"] or "",
            h["detail"],
        )
    )
    return cleaned


def _dedup_strings(items: Sequence[str]) -> List[str]:
    seen: Set[str] = set()
    out: List[str] = []
    for item in items:
        s = str(item).strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def _collect_diff_touched_test_nodes(
    root: Path,
    *,
    git_head_sha: str,
    diff_entries: Sequence[Tuple[str, Optional[str], str]],
    test_dirs: Sequence[str],
    skip_dirs: Set[str],
) -> Tuple[List[str], List[str]]:
    verified: Set[str] = set()
    negative: Set[str] = set()
    for status, _old_p, new_p in diff_entries:
        if status == "D" or not new_p.endswith(".py"):
            continue
        if not is_under_any_dir_prefix(new_p, test_dirs):
            continue
        if any(part in skip_dirs for part in Path(new_p).parts[:-1]):
            continue
        src = _git_show_blob_text(root, git_head_sha, new_p)
        if src is None:
            fp = root / new_p
            if fp.is_file():
                src = fp.read_text(encoding="utf-8", errors="replace")
        if src is None:
            continue
        try:
            tree = ast.parse(src, filename=new_p)
        except SyntaxError:
            continue
        for stmt in tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and stmt.name.startswith("test_"):
                nid = f"{new_p}::{stmt.name}"
                verified.add(nid)
                if test_node_has_negative_assertion(stmt):
                    negative.add(nid)
            elif isinstance(stmt, ast.ClassDef):
                for sub in stmt.body:
                    if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)) and sub.name.startswith("test_"):
                        nid = f"{new_p}::{stmt.name}::{sub.name}"
                        verified.add(nid)
                        if test_node_has_negative_assertion(sub):
                            negative.add(nid)
    return sorted(verified), sorted(negative)


def _expand_spec_test_refs_to_nodes(
    root: Path,
    refs: Sequence[str],
) -> Tuple[List[str], List[str]]:
    pos_nodes: Set[str] = set()
    neg_nodes: Set[str] = set()
    ast_cache: Dict[Path, ast.Module] = {}

    for ref in refs:
        file_part, node_parts, err = parse_test_ref(ref)
        if err is not None:
            continue
        fp = (root / file_part).resolve()
        if not fp.is_file() or not file_part.endswith(".py"):
            pos_nodes.add(ref)
            continue
        if fp not in ast_cache:
            try:
                ast_cache[fp] = ast.parse(fp.read_text(encoding="utf-8"), filename=file_part)
            except (OSError, UnicodeDecodeError, SyntaxError):
                continue
        tree = ast_cache[fp]
        if node_parts:
            pos_nodes.add(ref)
            cur_body: Sequence[ast.stmt] = tree.body
            found_fn: Optional[ast.FunctionDef | ast.AsyncFunctionDef] = None
            for cls_name in node_parts[:-1]:
                cls_node = next(
                    (s for s in cur_body if isinstance(s, ast.ClassDef) and s.name == cls_name),
                    None,
                )
                if cls_node is None:
                    cur_body = ()
                    break
                cur_body = cls_node.body
            if cur_body:
                found_fn = next(
                    (
                        s
                        for s in cur_body
                        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)) and s.name == node_parts[-1]
                    ),
                    None,
                )
            if found_fn is not None and test_node_has_negative_assertion(found_fn):
                neg_nodes.add(ref)
        else:
            for stmt in tree.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and stmt.name.startswith("test_"):
                    nid = f"{file_part}::{stmt.name}"
                    pos_nodes.add(nid)
                    if test_node_has_negative_assertion(stmt):
                        neg_nodes.add(nid)
                elif isinstance(stmt, ast.ClassDef):
                    for sub in stmt.body:
                        if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)) and sub.name.startswith("test_"):
                            nid = f"{file_part}::{stmt.name}::{sub.name}"
                            pos_nodes.add(nid)
                            if test_node_has_negative_assertion(sub):
                                neg_nodes.add(nid)

    return sorted(pos_nodes), sorted(neg_nodes)


def _git_ls_tree_spec_files(root: Path, rev: str, spec_rel: str) -> Set[str]:
    proc = run_git_review(root, ["ls-tree", "-r", "--name-only", rev, "--", spec_rel])
    if proc.returncode != 0:
        return set()
    return {_norm_relpath(ln.strip()) for ln in proc.stdout.splitlines() if ln.strip()}


def _audit_spec_first_train_aware(
    root: Path,
    cfg: ProjectConfig,
    *,
    eff_base_ref: str,
    eff_spec_dir: str,
    spec_rel: str,
    merge_base_sha: str,
    git_head_sha: str,
    validated: Mapping[str, Any],
) -> List[str]:
    """Enforce `spec_first` directly on linear branches and step-by-step across `--no-ff` integration merges."""
    direct_viols = audit_spec_first_diff(root, base_ref=eff_base_ref, spec_dir=eff_spec_dir, config=cfg)
    if not direct_viols:
        return []

    merges_proc = run_git_review(
        root,
        ["log", "--first-parent", "--merges", "--reverse", "--format=%H", f"{merge_base_sha}..{git_head_sha}"],
    )
    if merges_proc.returncode != 0:
        return direct_viols
    merges = [ln.strip().lower() for ln in merges_proc.stdout.splitlines() if SHA40_RE.match(ln.strip().lower())]
    if not merges:
        return direct_viols

    checkpoints: List[str] = [merge_base_sha, *merges]
    if checkpoints[-1] != git_head_sha:
        checkpoints.append(git_head_sha)

    nodes_by_id = validated.get("nodes") or {}
    caps_by_id = validated.get("capabilities") or {}
    decs_by_id = validated.get("decisions") or {}
    enforced_tiers = set(cfg.spec.spec_first_tiers)
    strict_prefixes = tuple(str(d).replace("\\", "/").strip("/") for d in cfg.rule0.strict_src_dirs if str(d).strip())
    source_exts = {ext.lower() for ext in cfg.spec.source_extensions}
    ignore_globs = cfg.spec.module_coverage_ignore_globs
    node_globs = {
        nid: tuple(n.get("module_globs") or ())
        for nid, n in sorted(nodes_by_id.items())
        if n.get("module_globs")
    }

    node_cap_paths: Dict[str, Set[str]] = {}
    node_all_spec_paths: Dict[str, Set[str]] = {}
    for nid, node in nodes_by_id.items():
        cap_ids = set(node.get("capabilities") or ()) | {
            cid for cid, c in caps_by_id.items() if c.get("owner_node") == nid
        }
        c_paths: Set[str] = set()
        a_paths: Set[str] = set()
        for cid in cap_ids:
            cap = caps_by_id.get(cid)
            if not cap:
                continue
            c_paths.add(cap["path"])
            a_paths.add(cap["path"])
            a_paths.update(cap.get("contracts") or ())
            a_paths.update(decs_by_id[did]["path"] for did in (cap.get("decisions") or ()) if did in decs_by_id)
        a_paths.update(dec["path"] for dec in decs_by_id.values() if set(dec.get("capabilities") or ()) & cap_ids)
        node_cap_paths[nid] = c_paths
        node_all_spec_paths[nid] = a_paths

    step_violations: List[str] = []
    for prev_sha, curr_sha in zip(checkpoints[:-1], checkpoints[1:]):
        step_entries = collect_diff_name_status(root, prev_sha, curr_sha)
        prev_spec_files: Optional[Set[str]] = None
        curr_spec_files: Optional[Set[str]] = None

        for status, old_p, new_p in step_entries:
            if status == "D" or Path(new_p).suffix.lower() not in source_exts:
                continue
            if any(match_module_glob(new_p, pat) for pat in ignore_globs):
                continue
            if not is_under_any_dir_prefix(new_p, strict_prefixes):
                continue

            added_reason: Optional[str] = "new module" if status == "A" else None
            if added_reason is None and new_p.endswith(".py"):
                new_src = _git_show_blob_text(root, curr_sha, new_p)
                if new_src is None:
                    step_violations.append(f"[SpecFirstMissingSpec] Unable to read {curr_sha[:12]}:{new_p} from git")
                    continue
                try:
                    new_funcs, new_classes, _nc, _nfd, _ne = _extract_public_api_snapshot(new_src, new_p)
                except SyntaxError as exc:
                    step_violations.append(
                        f"[SpecFirstMissingSpec] SyntaxError in {curr_sha[:12]}:{new_p}:{exc.lineno}: {exc.msg}"
                    )
                    continue
                old_funcs: Dict[str, int] = {}
                old_classes: Dict[str, int] = {}
                if old_p is not None and not status.startswith("C"):
                    old_src = _git_show_blob_text(root, prev_sha, old_p)
                    if old_src is not None:
                        try:
                            old_funcs, old_classes, _oc, _ofd, _oe = _extract_public_api_snapshot(old_src, old_p)
                        except SyntaxError:
                            old_funcs, old_classes = {}, {}
                added_syms = sorted((set(new_funcs) - set(old_funcs)) | (set(new_classes) - set(old_classes)))
                if added_syms:
                    added_reason = f"new public symbol(s): {', '.join(added_syms)}"
            if added_reason is None:
                continue

            owning_nodes = sorted(
                nid for nid, globs in node_globs.items() if any(match_module_glob(new_p, g) for g in globs)
            )
            if not owning_nodes:
                step_violations.append(
                    f"[SpecFirstMissingSpec] {new_p} ({added_reason}) under strict_src_dirs has no owning node/spec "
                    f"pre-existing at {prev_sha[:12]}"
                )
                continue

            if prev_spec_files is None:
                prev_spec_files = _git_ls_tree_spec_files(root, prev_sha, spec_rel)
            if curr_spec_files is None:
                curr_spec_files = _git_ls_tree_spec_files(root, curr_sha, spec_rel)

            for nid in owning_nodes:
                tier = str(nodes_by_id[nid].get("tier") or "")
                if enforced_tiers and tier not in enforced_tiers:
                    continue
                preexisting = node_all_spec_paths.get(nid, set()) & prev_spec_files
                newly_added_caps = (node_cap_paths.get(nid, set()) & curr_spec_files) - prev_spec_files
                if not preexisting:
                    step_violations.append(
                        f"[SpecFirstMissingSpec] {new_p} ({added_reason}, node '{nid}', tier '{tier}') has no "
                        f"pre-existing owning CAP-*/DEC-*/CONTRACT-* at train base {prev_sha[:12]} "
                        "(spec.workflow_mode='spec_first')"
                    )
                elif newly_added_caps:
                    step_violations.append(
                        f"[SpecFirstMissingSpec] {new_p} ({added_reason}, node '{nid}', tier '{tier}') introduces "
                        f"new capability spec(s) {sorted(newly_added_caps)} in the same PR step "
                        f"({prev_sha[:12]}..{curr_sha[:12]}) instead of landing the spec first "
                        "(spec.workflow_mode='spec_first')"
                    )

    return step_violations


def compute_pillar_design_and_spec_links(
    root: Path,
    cfg: ProjectConfig,
    *,
    eff_base_ref: str,
    merge_base_sha: str,
    git_head_sha: str,
    diff_entries: Sequence[Tuple[str, Optional[str], str]],
    spec_dir_override: Optional[str],
    hazards_dir_override: Optional[str],
    no_spec_change_manifest: Optional[Path | str],
) -> Tuple[
    Dict[str, Any],
    List[Dict[str, Any]],
    Dict[str, Dict[str, Any]],
    List[str],
    List[str],
    List[str],
    bool,
]:
    """Compute `(pillar_design, design_hotspots, nodes_by_id, linked_pos_tests, linked_neg_tests, spec_test_errs, touched_any_spec)`."""
    eff_spec_dir = spec_dir_override if spec_dir_override is not None else cfg.spec.spec_dir
    eff_haz_dir = hazards_dir_override if hazards_dir_override is not None else cfg.spec.hazards_dir
    workflow_mode = cfg.spec.workflow_mode if cfg.spec.workflow_mode in ("iterative", "spec_first") else "iterative"

    design_hotspots: List[Dict[str, Any]] = []
    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="review_pack")
    except SpecGuardError as exc:
        err_msg = f"[SpecDir] {exc}"
        pillar = {
            "ok": False,
            "workflow_mode": workflow_mode,
            "lineage": [],
            "boundaries": {
                "ok": False,
                "graph_import_violations": [],
                "module_coverage_violations": [],
                "polyglot_root_violations": [],
            },
            "api_drift": {
                "ok": False,
                "changed_symbols": [],
                "changed_schemas": [],
                "no_spec_change_ack": False,
                "violations": [],
            },
            "tamper_alerts": {
                "amended_accepted_specs": [],
                "anti_spec_or_trigger_edits": [],
                "touched_hazards": [],
            },
            "index_hygiene": {
                "ok": False,
                "index_fresh": False,
                "pending_fragments": [],
                "violations": [],
            },
            "violations": [err_msg],
        }
        return pillar, design_hotspots, {}, [], [], [], False

    spec_rel = spec_path.relative_to(root).as_posix()
    haz_rel: Optional[str] = None
    if eff_haz_dir is not None:
        try:
            haz_rel = resolve_inside_root(eff_haz_dir, root, field="hazards_dir", source="review_pack").relative_to(root).as_posix()
        except SpecGuardError:
            haz_rel = None

    sdid_required = (
        workflow_mode == "spec_first"
        or cfg.spec.enforce_graph_imports
        or cfg.spec.enforce_module_coverage
        or cfg.spec.enforce_unique_module_ownership
        or cfg.spec.enforce_declared_depends_on
        or cfg.spec.enforce_polyglot_roots
        or cfg.spec.require_spec_touch_on_new_module
    )

    if not spec_path.is_dir():
        viols = [f"[SpecDir] Spec directory does not exist: {spec_rel}"] if sdid_required else []
        ok_val = len(viols) == 0
        pillar = {
            "ok": ok_val,
            "workflow_mode": workflow_mode,
            "lineage": [],
            "boundaries": {
                "ok": ok_val,
                "graph_import_violations": [],
                "module_coverage_violations": [],
                "polyglot_root_violations": [],
            },
            "api_drift": {
                "ok": ok_val,
                "changed_symbols": [],
                "changed_schemas": [],
                "no_spec_change_ack": False,
                "violations": [],
            },
            "tamper_alerts": {
                "amended_accepted_specs": [],
                "anti_spec_or_trigger_edits": [],
                "touched_hazards": [],
            },
            "index_hygiene": {
                "ok": ok_val,
                "index_fresh": ok_val,
                "pending_fragments": [],
                "violations": [],
            },
            "violations": viols,
        }
        return pillar, design_hotspots, {}, [], [], [], False

    validated = validate_spec(root, spec_dir=eff_spec_dir, hazards_dir=eff_haz_dir, config=cfg)
    nodes_by_id: Dict[str, Dict[str, Any]] = dict(validated.get("nodes") or {})
    caps_by_id: Dict[str, Dict[str, Any]] = dict(validated.get("capabilities") or {})
    decs_by_id: Dict[str, Dict[str, Any]] = dict(validated.get("decisions") or {})
    hazards_by_id: Dict[str, Dict[str, Any]] = dict(validated.get("hazards") or {})

    node_globs: Dict[str, Tuple[str, ...]] = {
        nid: tuple(node.get("module_globs") or ())
        for nid, node in sorted(nodes_by_id.items())
        if node.get("module_globs")
    }

    amend_res = audit_accepted_spec_amendments(
        root,
        base_ref=eff_base_ref,
        spec_dir=eff_spec_dir,
        hazards_dir=eff_haz_dir,
        config=cfg,
        fail_on_unacked=False,
    )
    amended_strings: List[str] = []
    for item in amend_res.get("amended_accepted_specs") or ():
        doc_id = str(item.get("id") or "")
        rel_p = str(item.get("path") or "")
        from_st = str(item.get("from_status") or "accepted")
        to_st = str(item.get("to_status") or "")
        rationale_tag = "with rationale" if item.get("has_evidence_rationale") else "unacknowledged"
        desc = f"{doc_id} ({rel_p}): {from_st} -> {to_st} [{rationale_tag}]"
        amended_strings.append(desc)
        design_hotspots.append(
            {
                "kind": "accepted_spec_amendment",
                "path": rel_p,
                "line": 1,
                "symbol": doc_id,
                "detail": f"Amended already-accepted spec `{doc_id}` ({from_st} -> {to_st}, {rationale_tag})",
            }
        )

    anti_edits, touched_hazards, tamper_hotspots = _detect_anti_spec_and_hazard_tampering(
        root,
        spec_rel=spec_rel,
        hazards_rel=haz_rel,
        merge_base_sha=merge_base_sha,
        git_head_sha=git_head_sha,
        diff_entries=diff_entries,
    )
    design_hotspots.extend(tamper_hotspots)

    spec_first_viols = (
        _audit_spec_first_train_aware(
            root,
            cfg,
            eff_base_ref=eff_base_ref,
            eff_spec_dir=eff_spec_dir,
            spec_rel=spec_rel,
            merge_base_sha=merge_base_sha,
            git_head_sha=git_head_sha,
            validated=validated,
        )
        if workflow_mode == "spec_first"
        else []
    )
    graph_import_viols = audit_spec_graph_imports(
        root,
        spec_dir=eff_spec_dir,
        config=cfg,
        strict_undeclared_deps=True,
    )
    module_cov_viols = audit_spec_module_coverage(
        root,
        spec_dir=eff_spec_dir,
        config=cfg,
        check_ambiguous=True,
    )
    polyglot_viols = audit_unmapped_source_roots(root, spec_dir=eff_spec_dir, config=cfg)
    boundaries_ok = not (graph_import_viols or module_cov_viols or polyglot_viols)

    changed_symbols, symbols_by_node = _collect_public_api_changes(
        root,
        merge_base_sha=merge_base_sha,
        git_head_sha=git_head_sha,
        diff_entries=diff_entries,
        node_globs=node_globs,
    )
    schema_prefix = f"{spec_rel}/schemas/"
    changed_schemas = sorted(
        {
            new_p
            for _st, _old_p, new_p in diff_entries
            if new_p.startswith(schema_prefix) and new_p.endswith(".schema.json")
        }
    )
    ack_errors: List[str] = []
    no_spec_ack = _check_valid_no_spec_change_ack(
        root,
        cfg,
        spec_path,
        spec_rel,
        merge_base_sha,
        no_spec_change_manifest,
        ack_errors,
    )
    api_drift_viols = _dedup_strings(
        [
            *ack_errors,
            *audit_spec_api_drift(
                root,
                base_ref=eff_base_ref,
                spec_dir=eff_spec_dir,
                no_spec_change_manifest=no_spec_change_manifest,
                config=cfg,
            ),
        ]
    )

    pending_files: List[str] = []
    pending_viols: List[str] = []
    pending_rel_dir = f"{spec_rel}/pending"
    try:
        pend_path, pending_rel_dir, _sp, _sr = resolve_pending_dir(root, cfg, eff_spec_dir, None)
        if pend_path.is_dir():
            pending_files = sorted(
                p.relative_to(root).as_posix()
                for p in pend_path.iterdir()
                if p.is_file() and p.name != ".gitkeep" and p.suffix.lower() == ".md"
            )
    except SpecGuardError as exc:
        pending_viols.append(f"[SpecPendingFragment] {exc}")

    if pending_files:
        pend_val = validate_pending_fragments(
            root,
            spec_dir=eff_spec_dir,
            base_ref=eff_base_ref,
            config=cfg,
        )
        if not pend_val.get("ok"):
            pending_viols.extend(pend_val.get("errors") or ())

    fresh_res = check_index_fresh(root, spec_dir=eff_spec_dir, hazards_dir=eff_haz_dir, config=cfg)
    index_fresh = bool(fresh_res.get("ok"))
    index_viols = _dedup_strings([*(fresh_res.get("errors") or ()), *pending_viols])

    spec_prefixes = [f"{spec_rel}/"]
    if haz_rel and f"{haz_rel}/" not in spec_prefixes:
        spec_prefixes.append(f"{haz_rel}/")
    if pending_rel_dir and f"{pending_rel_dir.rstrip('/')}/" not in spec_prefixes:
        spec_prefixes.append(f"{pending_rel_dir.rstrip('/')}/")

    touched_spec_paths = sorted(
        {
            new_p
            for _st, _old_p, new_p in diff_entries
            if any(new_p.startswith(pfx) for pfx in spec_prefixes)
        }
    )

    changed_modules_by_node: Dict[str, List[str]] = {}
    for _st, _old_p, new_p in diff_entries:
        for nid, globs in node_globs.items():
            if any(match_module_glob(new_p, g) for g in globs):
                changed_modules_by_node.setdefault(nid, []).append(new_p)

    touched_spec_set = set(touched_spec_paths)
    lineage: List[Dict[str, Any]] = []
    linked_pos_raw: List[str] = []
    linked_neg_raw: List[str] = []
    spec_test_errs: List[str] = []

    for nid in sorted(nodes_by_id):
        node = nodes_by_id[nid]
        cap_ids = sorted(
            set(node.get("capabilities") or ())
            | {cid for cid, cap in caps_by_id.items() if cap.get("owner_node") == nid}
        )
        dec_ids = sorted(
            {
                *(did for cid in cap_ids for did in (caps_by_id.get(cid, {}).get("decisions") or ())),
                *(did for did, dec in decs_by_id.items() if set(dec.get("capabilities") or ()) & set(cap_ids)),
            }
        )
        haz_ids = sorted(
            hid
            for hid, haz in hazards_by_id.items()
            if nid in (haz.get("affected_nodes") or ()) or (set(haz.get("capabilities") or ()) & set(cap_ids))
        )

        node_spec_touched = (
            any(caps_by_id.get(cid, {}).get("path") in touched_spec_set for cid in cap_ids)
            or any(decs_by_id.get(did, {}).get("path") in touched_spec_set for did in dec_ids)
            or any(hazards_by_id.get(hid, {}).get("path") in touched_spec_set for hid in haz_ids)
        )
        node_mods = sorted(set(changed_modules_by_node.get(nid, ())))
        if not node_mods and not node_spec_touched:
            continue

        node_issues: Set[str] = set()
        node_contracts: Set[str] = set()
        node_pos_refs: List[str] = []
        node_neg_refs: List[str] = []

        for cid in cap_ids:
            cap = caps_by_id.get(cid)
            if not cap:
                continue
            node_issues.update(str(x) for x in (cap.get("source_issues") or ()))
            node_contracts.update(str(x) for x in (cap.get("contracts") or ()))
            v_list = list(cap.get("verification_tests") or ())
            nv_list = list(cap.get("negative_verification_tests") or ())
            if v_list:
                validate_verification_test_refs(
                    v_list,
                    repo_root=root,
                    rel=cap["path"],
                    prefix="[PillarTesting]",
                    field="verification_tests",
                    errors=spec_test_errs,
                )
                node_pos_refs.extend(v_list)
            if nv_list:
                validate_verification_test_refs(
                    nv_list,
                    repo_root=root,
                    rel=cap["path"],
                    prefix="[PillarTesting]",
                    field="negative_verification_tests",
                    errors=spec_test_errs,
                    require_node_id=True,
                    require_negative_assertion=True,
                )
                node_neg_refs.extend(nv_list)

        touched_decs_for_node = [
            did for did in dec_ids if decs_by_id.get(did, {}).get("path") in touched_spec_set
        ]
        active_dec_scope = touched_decs_for_node if touched_decs_for_node else dec_ids
        for did in active_dec_scope:
            dec = decs_by_id.get(did)
            if not dec:
                continue
            node_issues.update(str(x) for x in (dec.get("source_issues") or ()))
            v_list = list(dec.get("verification_tests") or ())
            nv_list = list(dec.get("negative_verification_tests") or ())
            if v_list:
                validate_verification_test_refs(
                    v_list,
                    repo_root=root,
                    rel=dec["path"],
                    prefix="[PillarTesting]",
                    field="verification_tests",
                    errors=spec_test_errs,
                )
                node_pos_refs.extend(v_list)
            if nv_list:
                validate_verification_test_refs(
                    nv_list,
                    repo_root=root,
                    rel=dec["path"],
                    prefix="[PillarTesting]",
                    field="negative_verification_tests",
                    errors=spec_test_errs,
                    require_node_id=True,
                    require_negative_assertion=True,
                )
                node_neg_refs.extend(nv_list)

        for hid in haz_ids:
            haz = hazards_by_id.get(hid)
            if not haz:
                continue
            v_list = list(haz.get("verification_tests") or ())
            nv_list = list(haz.get("negative_verification_tests") or ())
            if v_list:
                validate_verification_test_refs(
                    v_list,
                    repo_root=root,
                    rel=haz["path"],
                    prefix="[PillarTesting]",
                    field="verification_tests",
                    errors=spec_test_errs,
                )
                node_pos_refs.extend(v_list)
            if nv_list:
                validate_verification_test_refs(
                    nv_list,
                    repo_root=root,
                    rel=haz["path"],
                    prefix="[PillarTesting]",
                    field="negative_verification_tests",
                    errors=spec_test_errs,
                    require_node_id=True,
                    require_negative_assertion=True,
                )
                node_neg_refs.extend(nv_list)

        exp_pos, exp_neg_from_pos = _expand_spec_test_refs_to_nodes(root, node_pos_refs)
        exp_neg, _unused = _expand_spec_test_refs_to_nodes(root, node_neg_refs)
        merged_node_neg = sorted(set(exp_neg) | set(exp_neg_from_pos))
        merged_node_pos = sorted(set(exp_pos) | set(merged_node_neg))

        linked_pos_raw.extend(merged_node_pos)
        linked_neg_raw.extend(merged_node_neg)

        lineage.append(
            {
                "node_id": nid,
                "tier": str(node.get("tier") or ""),
                "source_issues": sorted(node_issues),
                "decisions": active_dec_scope,
                "capabilities": cap_ids,
                "contracts": sorted(node_contracts),
                "changed_modules": node_mods,
                "changed_symbols": symbols_by_node.get(nid, []),
                "verification_tests": merged_node_pos,
                "negative_verification_tests": merged_node_neg,
            }
        )

    all_design_violations = _dedup_strings(
        [
            *(validated.get("errors") or ()),
            *(amend_res.get("errors") or ()),
            *spec_first_viols,
            *graph_import_viols,
            *module_cov_viols,
            *polyglot_viols,
            *api_drift_viols,
            *index_viols,
        ]
    )

    pillar_design: Dict[str, Any] = {
        "ok": len(all_design_violations) == 0,
        "workflow_mode": workflow_mode,
        "lineage": lineage,
        "boundaries": {
            "ok": boundaries_ok,
            "graph_import_violations": list(graph_import_viols),
            "module_coverage_violations": list(module_cov_viols),
            "polyglot_root_violations": list(polyglot_viols),
        },
        "api_drift": {
            "ok": len(api_drift_viols) == 0,
            "changed_symbols": changed_symbols,
            "changed_schemas": changed_schemas,
            "no_spec_change_ack": no_spec_ack,
            "violations": list(api_drift_viols),
        },
        "tamper_alerts": {
            "amended_accepted_specs": sorted(amended_strings),
            "anti_spec_or_trigger_edits": anti_edits,
            "touched_hazards": touched_hazards,
        },
        "index_hygiene": {
            "ok": len(index_viols) == 0,
            "index_fresh": index_fresh,
            "pending_fragments": pending_files,
            "violations": index_viols,
        },
        "violations": all_design_violations,
    }
    return (
        pillar_design,
        design_hotspots,
        nodes_by_id,
        sorted(set(linked_pos_raw)),
        sorted(set(linked_neg_raw)),
        _dedup_strings(spec_test_errs),
        bool(touched_spec_paths),
    )


def compute_pillar_testing(
    root: Path,
    cfg: ProjectConfig,
    *,
    eff_base_ref: str,
    merge_base_sha: str,
    git_head_sha: str,
    diff_entries: Sequence[Tuple[str, Optional[str], str]],
    linked_pos_tests: Sequence[str],
    linked_neg_tests: Sequence[str],
    spec_test_errs: Sequence[str],
    with_static_test_audit: bool,
    include_mutation: bool,
    max_mutants: int,
    mutant_timeout_s: Optional[float],
    min_mutation_score: Optional[float],
    mutation_test_cmd: Optional[str],
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Compute `(pillar_testing, testing_hotspots)` across `<merge_base_sha>..<git_head_sha>`."""
    tcfg = cfg.test_audit
    skip_dirs = set(cfg.rule0.skip_dirs)
    existing_test_dirs = tuple(d for d in tcfg.test_dirs if (root / d).is_dir())

    diff_wide_rule0_ok = _collect_diff_added_rule0_ok_hotspots(
        root,
        merge_base_sha=merge_base_sha,
        git_head_sha=git_head_sha,
        diff_entries=diff_entries,
        skip_dirs=skip_dirs,
    )

    diff_report: Optional[Dict[str, Any]] = None
    diff_violations: List[str] = []
    if existing_test_dirs or any(is_under_any_dir_prefix(new_p, tcfg.test_dirs) for _s, _o, new_p in diff_entries):
        diff_report = audit_test_diff(
            root,
            base_ref=eff_base_ref,
            test_dirs=tcfg.test_dirs,
            skip_dirs=cfg.rule0.skip_dirs,
            strict_src_dirs=cfg.rule0.strict_src_dirs,
            scan_dirs=cfg.rule0.scan_dirs,
            allow_test_deletion=False,
        )
        diff_violations = list(diff_report["violations"])

    static_audit_obj: Optional[Dict[str, Any]] = None
    static_violations: List[str] = []
    if with_static_test_audit:
        if existing_test_dirs:
            timing_viols = audit_test_files_static(
                root,
                test_dirs=existing_test_dirs,
                skip_dirs=cfg.rule0.skip_dirs,
                check_sleep_calls=tcfg.check_sleep_calls,
                max_sleep_seconds=tcfg.max_sleep_seconds,
                max_subprocesses_per_test=tcfg.max_subprocesses_per_test,
            )
            quality_res = audit_test_quality_static(
                root,
                test_dirs=existing_test_dirs,
                skip_dirs=cfg.rule0.skip_dirs,
                strict_src_dirs=cfg.rule0.strict_src_dirs,
                scan_dirs=cfg.rule0.scan_dirs,
            )
            q_viols = list(quality_res["violations"])
            seen_parse = {v.split(":", 1)[0] for v in timing_viols if v.startswith("[TestAuditParseError]")}
            static_violations = list(timing_viols) + [
                v for v in q_viols if not (v.startswith("[TestAuditParseError]") and v.split(":", 1)[0] in seen_parse)
            ]
            combined_static_diff = [*static_violations, *diff_violations]
            static_audit_obj = {
                "ok": len(combined_static_diff) == 0,
                "timing_static_violation_count": len(timing_viols),
                "no_assertion_count": len(quality_res["no_assertion_violations"]),
                "mock_tautology_count": len(quality_res["mock_tautology_violations"]),
                "assertion_weakened_count": (
                    len(diff_report["assertion_weakened_violations"]) if diff_report is not None else 0
                ),
                "counts_by_rule": summarize_rule_counts(combined_static_diff),
            }
        else:
            static_audit_obj = {
                "ok": len(diff_violations) == 0,
                "timing_static_violation_count": 0,
                "no_assertion_count": 0,
                "mock_tautology_count": 0,
                "assertion_weakened_count": (
                    len(diff_report["assertion_weakened_violations"]) if diff_report is not None else 0
                ),
                "counts_by_rule": summarize_rule_counts(diff_violations),
            }

    mutation_audit_obj: Optional[Dict[str, Any]] = None
    mutation_violations: List[str] = []
    if include_mutation:
        mut_res = audit_diff_mutations(
            root,
            base_ref=eff_base_ref,
            config=cfg,
            test_dirs=existing_test_dirs if existing_test_dirs else tcfg.test_dirs,
            mutation_test_cmd=mutation_test_cmd,
            max_mutants=max_mutants,
            mutant_timeout_s=mutant_timeout_s,
            min_mutation_score=min_mutation_score,
        )
        mutation_violations = list(mut_res["violations"])
        mutation_audit_obj = {
            "ok": bool(mut_res["ok"]),
            "killed": int(mut_res["killed"]),
            "survived": int(mut_res["survived"]),
            "timed_out": int(mut_res["timed_out"]),
            "total_candidates": int(mut_res["total_candidates"]),
            "total_evaluated": int(mut_res["total_evaluated"]),
            "capped_skipped": int(mut_res["capped_skipped"]),
            "score": float(mut_res["score"]),
            "score_pct": float(mut_res["score_pct"]),
            "summary_line": str(mut_res["summary_line"]),
            "survivors": [
                {
                    "path": str(s["path"]),
                    "line": int(s["line"]),
                    "col": int(s["col"]),
                    "kind": str(s["kind"]),
                    "original": str(s["original"]),
                    "mutated": str(s["mutated"]),
                }
                for s in (mut_res.get("survivors") or ())
            ],
        }

    diff_touched_pos, diff_touched_neg = _collect_diff_touched_test_nodes(
        root,
        git_head_sha=git_head_sha,
        diff_entries=diff_entries,
        test_dirs=tcfg.test_dirs,
        skip_dirs=skip_dirs,
    )
    verified_test_nodes = sorted(set(linked_pos_tests) | set(diff_touched_pos))
    negative_test_nodes = sorted(set(linked_neg_tests) | set(diff_touched_neg))

    d_hot = diff_report["hotspots"] if diff_report is not None else {}
    deleted_or_skipped: List[str] = []
    for item in d_hot.get("deleted_tests") or ():
        deleted_or_skipped.append(f"deleted:{item['node_id']}")
    for item in d_hot.get("skipped_tests") or ():
        markers = ", ".join(item.get("markers") or ())
        suffix = f" ({markers})" if markers else ""
        deleted_or_skipped.append(f"skipped:{item['node_id']}{suffix}")
    deleted_or_skipped = sorted(set(deleted_or_skipped))

    mock_targets_list = sorted(
        {
            f"{m['path']}:{m['line']} {m['symbol']} -> {m['target']}"
            for m in (d_hot.get("mock_targets") or ())
        }
    )

    testing_hotspots = dedup_and_sort_hotspots(
        [
            *diff_wide_rule0_ok,
            *(d_hot.get("attention_hotspots") or ()),
        ]
    )
    added_rule0_ok_count = sum(1 for h in testing_hotspots if h["kind"] == "rule0_ok_exemption")

    all_testing_violations = _dedup_strings(
        [
            *spec_test_errs,
            *static_violations,
            *diff_violations,
            *mutation_violations,
        ]
    )

    pillar_testing: Dict[str, Any] = {
        "ok": len(all_testing_violations) == 0,
        "verified_test_nodes": verified_test_nodes,
        "negative_test_nodes": negative_test_nodes,
        "added_rule0_ok_count": added_rule0_ok_count,
        "deleted_or_skipped_tests": deleted_or_skipped,
        "mock_targets": mock_targets_list,
        "static_audit": static_audit_obj,
        "mutation_audit": mutation_audit_obj,
        "violations": all_testing_violations,
    }
    return pillar_testing, testing_hotspots

