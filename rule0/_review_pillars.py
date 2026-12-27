"""Pure-stdlib Git diff, AST testing, hotspot, and boundary helpers for `rule0.review_pack` (`DEC-012`, `DEC-021`).

Owned by `review_pack_engine`; imports strictly from `config_core`, `guard_engine`, and Python stdlib.
SDID Pillar 1 (Proof of Design) and Pillar 3 (Proof of Evaluation) are contributed via `Rule0Plugin.on_review_pack`.
"""

from __future__ import annotations

import ast
import difflib
import fnmatch
import hashlib
import io
import os
from pathlib import Path
import re
import subprocess
import tokenize
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from rule0._guard_test_mutation import audit_diff_mutations
from rule0._guard_test_quality import (
    audit_code_diff_requires_tests,
    audit_test_diff,
    audit_test_quality_static,
    find_untested_code_diff_files,
    summarize_rule_counts,
)
from rule0.config import ProjectConfig, build_canonical_git_diff_cmd
from rule0.test_audit import audit_test_files_static

GIT_TIMEOUT_S = 20.0
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")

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
    "untested_code_diff": 7,
    "security_or_hook_boundary": 8,
    "ci_or_release_workflow": 9,
    "mock_target": 10,
    "decision_co_amendment_check": 11,
}

_NEGATIVE_UNITTEST_METHODS: frozenset[str] = frozenset(
    {
        "assertRaises",
        "assertRaisesRegex",
        "assertRaisesRegexp",
        "assertFalse",
        "assertNotEqual",
        "assertNotEquals",
        "assertNotAlmostEqual",
        "assertNotIn",
        "assertNotRegex",
        "assertNotRegexpMatches",
    }
)
_EXIT_CODE_NAMES: frozenset[str] = frozenset({"returncode", "exit_code", "exitcode"})
_NEGATIVE_KEYWORD_RE = re.compile(
    r"(?:\b(?:error|errors|err|violation|violations|deny|denied|block|blocked|"
    r"reject|rejected|refuse|refused|forbid|forbidden|fail|failed|failure|"
    r"invalid|escape|escapes|missing|unauthorized)\b|\[Spec[A-Za-z0-9_]+\]|\[Rule0[A-Za-z0-9_]+\])",
    re.IGNORECASE,
)


def matches_module_glob(rel_posix: str, pattern: str) -> bool:
    norm_rel = _norm_relpath(rel_posix)
    norm_pat = _norm_relpath(pattern)
    if not norm_pat:
        return False
    if fnmatch.fnmatchcase(norm_rel, norm_pat):
        return True
    if norm_pat.startswith("**/") and fnmatch.fnmatchcase(norm_rel, norm_pat[3:]):
        return True
    if norm_pat.endswith("/**"):
        prefix = norm_pat[:-3].rstrip("/")
        if norm_rel == prefix or norm_rel.startswith(prefix + "/"):
            return True
    return False


def resolve_merge_base_sha(root: Path, base_ref: str) -> Tuple[Optional[str], Optional[str]]:
    """Resolve `git merge-base <base_ref> HEAD` fail-closed."""
    ref = str(base_ref or "").strip()
    if not ref:
        return None, "Empty base_ref"
    proc = run_git_review(root, ["merge-base", ref, "HEAD"])
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip() or f"git merge-base exited {proc.returncode}"
        return None, f"Failed to resolve merge-base for {ref!r}: {detail}"
    sha = proc.stdout.strip().splitlines()[0].strip() if proc.stdout.strip() else ""
    if not SHA40_RE.match(sha.lower()):
        return None, f"Invalid merge-base SHA {sha!r} for {ref!r}"
    return sha.lower(), None


def _is_false_literal(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def _is_exit_code_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.Name):
        return node.id in _EXIT_CODE_NAMES
    if isinstance(node, ast.Attribute):
        return node.attr in _EXIT_CODE_NAMES
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
        return node.slice.value in _EXIT_CODE_NAMES
    return False


def _nonzero_int_value(node: ast.AST) -> Optional[int]:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return int(node.value) if node.value != 0 else None
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        inner = _nonzero_int_value(node.operand)
        return -inner if inner is not None else None
    return None


def _expr_contains_negative_keyword(expr: ast.AST) -> bool:
    try:
        src = ast.unparse(expr)
    except (ValueError, TypeError):
        return False
    return bool(_NEGATIVE_KEYWORD_RE.search(src))


def _test_fn_has_negative_assertion(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for node in ast.walk(fn_node):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute):
                attr = func.attr
                if attr in _NEGATIVE_UNITTEST_METHODS or attr == "raises":
                    return True
                if attr in ("assertEqual", "assertEquals", "assertIs") and len(node.args) >= 2:
                    lhs, rhs = node.args[0], node.args[1]
                    if _is_false_literal(lhs) or _is_false_literal(rhs):
                        return True
                    if attr in ("assertEqual", "assertEquals"):
                        if (_is_exit_code_expr(lhs) and _nonzero_int_value(rhs) is not None) or (
                            _is_exit_code_expr(rhs) and _nonzero_int_value(lhs) is not None
                        ):
                            return True
                        if _expr_contains_negative_keyword(lhs) or _expr_contains_negative_keyword(rhs):
                            return True
                if attr in ("assertIn", "assertRegex", "assertRegexpMatches") and len(node.args) >= 2:
                    if _expr_contains_negative_keyword(node.args[0] if attr == "assertIn" else node.args[1]):
                        return True
                if attr == "assertTrue" and len(node.args) >= 1 and _expr_contains_negative_keyword(node.args[0]):
                    return True
            elif isinstance(func, ast.Name) and func.id == "raises":
                return True
        elif isinstance(node, ast.Assert):
            test = node.test
            if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
                return True
            if isinstance(test, ast.Compare):
                if any(isinstance(op, (ast.NotEq, ast.NotIn)) for op in test.ops):
                    return True
                if _expr_contains_negative_keyword(test):
                    return True
            elif _expr_contains_negative_keyword(test):
                return True
    return False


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


def _strip_leading_dot_slash(raw: str) -> str:
    """Strip leading `./` from git porcelain paths without rewriting literal POSIX backslashes."""
    norm = raw
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def _normalize_skip_dir_entries(skip_dirs: Sequence[str]) -> Tuple[Set[str], Tuple[str, ...]]:
    """Split normalized `skip_dirs` into single-segment dir names and multi-segment relative dir prefixes."""
    single_names: Set[str] = set()
    multi_prefixes: List[str] = []
    for raw in skip_dirs:
        norm = _norm_relpath(str(raw or "").strip()).strip("/")
        if not norm:
            continue
        parts = [p for p in norm.split("/") if p]
        if not parts or any(p in (".", "..") for p in parts):
            continue
        if len(parts) == 1:
            single_names.add(parts[0])
        else:
            multi_prefixes.append("/".join(parts))
    return single_names, tuple(sorted(set(multi_prefixes)))


def _dir_tree_contains_only_skip_dirs(
    root: Path,
    rel_dir: str,
    single_names: Set[str],
    multi_prefixes: Tuple[str, ...],
) -> bool:
    """Return True strictly when an untracked directory tree contains only matched `skip_dirs` subtrees."""
    prefix_needle = f"{rel_dir}/"
    if not any(p.startswith(prefix_needle) for p in multi_prefixes):
        return False
    start_dir = root / rel_dir
    if start_dir.is_symlink() or not start_dir.is_dir():
        return False
    multi_set = set(multi_prefixes)
    matched_any_skip = False
    walk_failed = False

    def _on_walk_error(_exc: OSError) -> None:
        nonlocal walk_failed
        walk_failed = True

    for cur_root, dirnames, filenames in os.walk(start_dir, followlinks=False, onerror=_on_walk_error):
        if walk_failed:
            return False
        cur_path = Path(cur_root)
        cur_rel = cur_path.relative_to(root).as_posix()
        if filenames:
            return False
        kept_dirs: List[str] = []
        for d in sorted(dirnames):
            child_path = cur_path / d
            if child_path.is_symlink():
                return False
            child_rel = f"{cur_rel}/{d}"
            if d in single_names or child_rel in multi_set:
                matched_any_skip = True
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs
    if walk_failed:
        return False
    return matched_any_skip


def _is_untracked_under_skip_dirs(
    root: Path,
    rel_path: str,
    single_names: Set[str],
    multi_prefixes: Tuple[str, ...],
) -> bool:
    """Return True strictly when an untracked (`??`) path lives inside a configured `skip_dirs` directory."""
    if not single_names and not multi_prefixes:
        return False
    is_dir_entry = rel_path.endswith("/")
    trimmed = rel_path.rstrip("/")
    if not trimmed:
        return False
    parts = [p for p in trimmed.split("/") if p]
    if not parts:
        return False
    dir_parts = parts if is_dir_entry else parts[:-1]
    if not dir_parts:
        return False
    if any(part in single_names for part in dir_parts):
        return True
    for prefix in multi_prefixes:
        if (is_dir_entry and trimmed == prefix) or trimmed.startswith(f"{prefix}/"):
            return True
    if is_dir_entry and _dir_tree_contains_only_skip_dirs(root, trimmed, single_names, multi_prefixes):
        return True
    return False


def inspect_working_tree_dirty_entries(
    root: Path,
    *,
    ignore_untracked_relpath: Optional[str] = None,
    ignore_untracked_relpaths: Sequence[str] = (),
    ignore_untracked_skip_dirs: Sequence[str] = (),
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

    ignored_untracked: Set[str] = set(ignore_untracked_relpaths)
    if ignore_untracked_relpath is not None:
        ignored_untracked.add(ignore_untracked_relpath)
    skip_single, skip_multi = _normalize_skip_dir_entries(ignore_untracked_skip_dirs)

    tokens = proc.stdout.decode("utf-8", errors="replace").split("\x00")
    dirty: List[str] = []
    idx = 0
    while idx < len(tokens):
        entry = tokens[idx]
        idx += 1
        if not entry:
            continue
        status_xy = entry[:2]
        rel_path = _strip_leading_dot_slash(entry[3:])
        if status_xy[0] in ("R", "C") and idx < len(tokens):
            idx += 1
        if status_xy == "??" and (
            rel_path in ignored_untracked or _is_untracked_under_skip_dirs(root, rel_path, skip_single, skip_multi)
        ):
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

    # Prefer configured rolling integration branch when present and not the active branch
    train_branch = str(getattr(cfg.train, "base_branch", "") or getattr(cfg.queue, "integration_branch", "") or "").strip()
    if train_branch:
        head_proc = run_git_review(root, ["rev-parse", "--abbrev-ref", "HEAD"])
        cur_branch = head_proc.stdout.strip() if head_proc.returncode == 0 else ""
        if cur_branch != train_branch:
            for cand_ref in (f"origin/{train_branch}", train_branch):
                chk_t = run_git_review(root, ["rev-parse", "--verify", f"{cand_ref}^{{commit}}"])
                if chk_t.returncode == 0:
                    return cand_ref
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
    """Compute canonical 64-hex SHA-256 over a config- and object-count-invariant `git diff` range (`#311`)."""
    cmd: List[str] = [
        "git",
        "-C",
        str(root),
        "-c",
        "core.quotepath=false",
        "-c",
        "color.ui=false",
        "-c",
        "color.diff=false",
        "-c",
        "diff.algorithm=myers",
        "-c",
        "diff.mnemonicPrefix=false",
        "-c",
        "diff.noprefix=false",
        "-c",
        "diff.renames=false",
        "-c",
        "diff.indentHeuristic=true",
        "diff",
        "-O",
        os.devnull,
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--full-index",
        "--no-renames",
        "--submodule=short",
        "--inter-hunk-context=0",
        "--binary",
        "-U3",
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


def _is_relpath_under_skip_dirs(
    rel_path: str,
    single_names: Set[str],
    multi_prefixes: Tuple[str, ...],
) -> bool:
    norm = _norm_relpath(rel_path).strip("/")
    if not norm:
        return False
    parts = [p for p in norm.split("/") if p]
    if any(part in single_names for part in parts[:-1]):
        return True
    return any(norm.startswith(f"{prefix}/") for prefix in multi_prefixes)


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
        build_canonical_git_diff_cmd(root, ["--name-status", "-z", merge_base_sha, git_head_sha]),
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
    skip_single, skip_multi = _normalize_skip_dir_entries(sorted(skip_dirs))
    for status, old_p, new_p in diff_entries:
        if status == "D" or not new_p.endswith(".py"):
            continue
        if _is_relpath_under_skip_dirs(new_p, skip_single, skip_multi):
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
    proc = subprocess.run(
        build_canonical_git_diff_cmd(root, ["-U0", merge_base_sha, git_head_sha, "--", rel_posix]),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=GIT_TIMEOUT_S,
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
    skip_single, skip_multi = _normalize_skip_dir_entries(sorted(skip_dirs))
    for status, _old_p, new_p in diff_entries:
        if status == "D" or not new_p.endswith(".py"):
            continue
        if not is_under_any_dir_prefix(new_p, test_dirs):
            continue
        if _is_relpath_under_skip_dirs(new_p, skip_single, skip_multi):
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
                if _test_fn_has_negative_assertion(stmt):
                    negative.add(nid)
            elif isinstance(stmt, ast.ClassDef):
                for sub in stmt.body:
                    if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)) and sub.name.startswith("test_"):
                        nid = f"{new_p}::{stmt.name}::{sub.name}"
                        verified.add(nid)
                        if _test_fn_has_negative_assertion(sub):
                            negative.add(nid)
    return sorted(verified), sorted(negative)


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

    untested_code_hotspots: List[Dict[str, Any]] = []
    code_diff_test_violations: List[str] = []
    if tcfg.code_diff_test_policy in ("advise", "enforce"):
        untested_files, _diff_tests = find_untested_code_diff_files(
            root,
            cfg,
            base_ref=merge_base_sha,
            diff_entries=diff_entries,
        )
        for uf in untested_files[:10]:
            untested_code_hotspots.append(
                {
                    "kind": "untested_code_diff",
                    "path": uf,
                    "line": None,
                    "symbol": None,
                    "detail": "Governed code file changed without an accompanying test update in diff",
                }
            )
        if tcfg.code_diff_test_policy == "enforce" and untested_files:
            code_diff_test_violations.extend(
                audit_code_diff_requires_tests(
                    root,
                    cfg,
                    base_ref=merge_base_sha,
                    diff_entries=diff_entries,
                )
            )

    testing_hotspots = dedup_and_sort_hotspots(
        [
            *diff_wide_rule0_ok,
            *(d_hot.get("attention_hotspots") or ()),
            *untested_code_hotspots,
        ]
    )
    added_rule0_ok_count = sum(1 for h in testing_hotspots if h["kind"] == "rule0_ok_exemption")

    all_testing_violations = _dedup_strings(
        [
            *spec_test_errs,
            *static_violations,
            *diff_violations,
            *mutation_violations,
            *code_diff_test_violations,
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

