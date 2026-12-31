"""Pure-stdlib AST diff conditional-guard micro-mutation engine (`DEC-014`).

Implements fast, inner-loop PR diff micro-mutation (`rule0/test_audit.py --mutate-diff`):
  1. Resolves `git merge-base <base-ref> HEAD` fail-closed and extracts changed (`+`)
     line numbers across non-deleted Python files under `rule0.strict_src_dirs`
     (skipping `rule0.skip_dirs`, `spec.module_coverage_ignore_globs`,
     `if __name__ == "__main__":` guards, `if TYPE_CHECKING:` blocks, and lines
     annotated with valid `# rule0-ok: <reason>`).
  2. Enumerates deterministic single-site AST mutants intersecting changed lines:
       - Comparison flips (`ast.Compare`): `==` <-> `!=`, `<` <-> `>=`, `<=` <-> `>`,
         `is` <-> `is not`, `in` <-> `not in`
       - Boolean operator flips (`ast.BoolOp`): `and` <-> `or`
       - Unary negation removal (`ast.UnaryOp` `ast.Not`): `not x` -> `x`
       - Conditional guard forcing (`ast.If.test` / `ast.IfExp.test`): `True` / `False`
       - Boolean constant return flips (`ast.Return`): `return True` <-> `return False`
  3. Executes each mutant inside an isolated `tempfile.TemporaryDirectory` overlay
     prepended to `PYTHONPATH` with `PYTHONDONTWRITEBYTECODE=1` and finite timeouts —
     never mutating files inside the live Git working tree in place.
"""

from __future__ import annotations

import ast
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import fnmatch
import io
import math
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import time
import tokenize
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from rule0._guard_test_quality import resolve_git_merge_base, run_git
from rule0.config import DEFAULT_MODULE_COVERAGE_IGNORE_GLOBS, DEFAULT_SKIP_DIRS, ProjectConfig, load_config

DEFAULT_MAX_MUTANTS: int = 25
_BASELINE_DEFAULT_TIMEOUT_SECONDS: float = 60.0

_VALID_RULE0_OK_RE = re.compile(r"#\s*rule0-ok\s*:\s*(\S.*)$", re.IGNORECASE)
_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")

_COMPARE_OP_FLIPS: Dict[type[ast.cmpop], Tuple[type[ast.cmpop], str, str]] = {
    ast.Eq: (ast.NotEq, "==", "!="),
    ast.NotEq: (ast.Eq, "!=", "=="),
    ast.Lt: (ast.GtE, "<", ">="),
    ast.GtE: (ast.Lt, ">=", "<"),
    ast.LtE: (ast.Gt, "<=", ">"),
    ast.Gt: (ast.LtE, ">", "<="),
    ast.Is: (ast.IsNot, "is", "is not"),
    ast.IsNot: (ast.Is, "is not", "is"),
    ast.In: (ast.NotIn, "in", "not in"),
    ast.NotIn: (ast.In, "not in", "in"),
}

_BOOL_OP_FLIPS: Dict[type[ast.boolop], Tuple[type[ast.boolop], str, str]] = {
    ast.And: (ast.Or, "and", "or"),
    ast.Or: (ast.And, "or", "and"),
}

_PAREN_SENSITIVE_PARENTS: Tuple[type[ast.AST], ...] = (
    ast.BoolOp,
    ast.UnaryOp,
    ast.IfExp,
    ast.Compare,
    ast.BinOp,
    ast.NamedExpr,
    ast.Attribute,
    ast.Subscript,
    ast.Call,
)

MutantRunnerFn = Callable[[Sequence[str], Path, Mapping[str, str], float], subprocess.CompletedProcess[str]]


@dataclass(frozen=True)
class MutantCandidate:
    """Single-site AST diff mutant descriptor and pre-validated mutated source."""

    path: str
    line: int
    col: int
    kind: str
    operator_from: str
    operator_to: str
    original: str
    mutated: str
    snippet: str
    mutated_source: str

    def sort_key(self) -> Tuple[str, int, int, str, str]:
        return (self.path, self.line, self.col, self.kind, self.operator_to)

    def to_public_dict(
        self,
        *,
        status: Optional[str] = None,
        duration_seconds: Optional[float] = None,
        returncode: Optional[int] = None,
    ) -> Dict[str, Any]:
        rec: Dict[str, Any] = {
            "path": self.path,
            "file": self.path,
            "line": self.line,
            "col": self.col,
            "kind": self.kind,
            "operator_from": self.operator_from,
            "operator_to": self.operator_to,
            "original": self.original,
            "mutated": self.mutated,
            "snippet": self.snippet,
        }
        if status is not None:
            rec["status"] = status
        if duration_seconds is not None:
            rec["duration_seconds"] = round(float(duration_seconds), 4)
        if returncode is not None:
            rec["returncode"] = returncode
        return rec


def parse_unified_diff_added_lines(diff_text: str) -> Dict[str, Set[int]]:
    """Extract `{rel_posix: {1-based added/modified line numbers}}` from `git diff -U0` output."""
    added_by_file: Dict[str, Set[int]] = {}
    current_file: Optional[str] = None

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("+++ "):
            target = raw_line[4:].strip()
            if target == "/dev/null":
                current_file = None
            elif target.startswith("b/"):
                current_file = target[2:].replace("\\", "/")
                while current_file.startswith("./"):
                    current_file = current_file[2:]
                current_file = current_file.lstrip("/")
            else:
                current_file = target.replace("\\", "/")
                while current_file.startswith("./"):
                    current_file = current_file[2:]
                current_file = current_file.lstrip("/")
            continue

        if current_file is None or not raw_line.startswith("@@ "):
            continue

        match = _HUNK_HEADER_RE.match(raw_line)
        if not match:
            continue
        new_start = int(match.group(1))
        new_count = int(match.group(2)) if match.group(2) is not None else 1
        if new_count <= 0:
            # Pure deletion hunk (`+line,0`) adds zero new lines.
            continue
        line_set = added_by_file.setdefault(current_file, set())
        line_set.update(range(new_start, new_start + new_count))

    return added_by_file


def _strip_rel_prefix(raw: str) -> str:
    norm = raw.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _matches_rel_glob(rel_posix: str, pattern: str) -> bool:
    norm_rel = _strip_rel_prefix(rel_posix)
    norm_pat = _strip_rel_prefix(pattern)
    if not norm_pat:
        return False
    if fnmatch.fnmatchcase(norm_rel, norm_pat):
        return True
    if norm_pat.startswith("**/") and fnmatch.fnmatchcase(norm_rel, norm_pat[3:]):
        return True
    return False


def _is_governed_strict_py(
    rel_posix: str,
    *,
    norm_strict_dirs: Sequence[str],
    skip_dirs: Set[str],
    ignore_globs: Sequence[str],
) -> bool:
    if not rel_posix.endswith(".py"):
        return False
    parts = [p for p in rel_posix.split("/") if p]
    if not parts or any(p in skip_dirs for p in parts[:-1]):
        return False
    if any(_matches_rel_glob(rel_posix, pat) for pat in ignore_globs):
        return False
    return any(sd == "." or rel_posix == sd or rel_posix.startswith(f"{sd}/") for sd in norm_strict_dirs)


def collect_diff_changed_src_lines(
    repo_root: Path,
    *,
    base_ref: str,
    strict_src_dirs: Sequence[str] = ("src",),
    skip_dirs: Sequence[str] = DEFAULT_SKIP_DIRS,
    ignore_globs: Sequence[str] = DEFAULT_MODULE_COVERAGE_IGNORE_GLOBS,
) -> Tuple[str, Dict[str, Set[int]]]:
    """Return `(merge_base_sha, {rel_posix: changed_line_numbers})` across `strict_src_dirs`."""
    root = Path(repo_root).resolve()
    merge_base = resolve_git_merge_base(root, base_ref)
    norm_strict = [str(d).replace("\\", "/").strip("/") or "." for d in strict_src_dirs if str(d).strip()]
    if not norm_strict:
        return merge_base, {}

    eff_skip = set(skip_dirs)
    diff_proc = run_git(
        root,
        ["diff", "-U0", "--no-color", "--no-ext-diff", "--no-renames", merge_base, "--", *norm_strict],
    )
    if diff_proc.returncode != 0:
        detail = (diff_proc.stderr or diff_proc.stdout or "").strip()
        raise ValueError(f"git diff failed against {merge_base[:12]}: {detail}")

    raw_added = parse_unified_diff_added_lines(diff_proc.stdout)

    # Also include brand-new untracked (non-ignored) Python files under `strict_src_dirs`
    untracked_proc = run_git(
        root,
        ["ls-files", "--others", "--exclude-standard", "--", *norm_strict],
    )
    if untracked_proc.returncode == 0:
        for raw_rel in untracked_proc.stdout.splitlines():
            rel = _strip_rel_prefix(raw_rel.strip())
            if not rel or rel in raw_added:
                continue
            fp = root / rel
            if fp.is_file() and not fp.is_symlink():
                try:
                    n_lines = len(fp.read_text(encoding="utf-8-sig", errors="replace").splitlines())
                except OSError:
                    continue
                if n_lines > 0:
                    raw_added[rel] = set(range(1, n_lines + 1))

    filtered: Dict[str, Set[int]] = {}
    for rel in sorted(raw_added):
        if not _is_governed_strict_py(
            rel,
            norm_strict_dirs=norm_strict,
            skip_dirs=eff_skip,
            ignore_globs=ignore_globs,
        ):
            continue
        fp = root / rel
        if not fp.is_file() or fp.is_symlink():
            continue
        lines = raw_added[rel]
        if lines:
            filtered[rel] = set(lines)

    return merge_base, filtered


def _extract_rule0_ok_lines(source: str) -> Tuple[Set[int], Set[int]]:
    """Return `(inline_or_any_rule0_ok_lines, standalone_comment_rule0_ok_lines)` via `tokenize`."""
    any_ok: Set[int] = set()
    standalone_ok: Set[int] = set()
    raw_lines = source.splitlines()
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except tokenize.TokenError:
        return any_ok, standalone_ok

    for tok in tokens:
        if tok.type != tokenize.COMMENT:
            continue
        if not _VALID_RULE0_OK_RE.search(tok.string):
            continue
        ln = tok.start[0]
        any_ok.add(ln)
        if 1 <= ln <= len(raw_lines) and raw_lines[ln - 1].lstrip().startswith("#"):
            standalone_ok.add(ln)
    return any_ok, standalone_ok


def _is_main_name_guard(test_expr: ast.expr) -> bool:
    if not isinstance(test_expr, ast.Compare) or len(test_expr.ops) != 1 or len(test_expr.comparators) != 1:
        return False
    if not isinstance(test_expr.ops[0], ast.Eq):
        return False
    left, right = test_expr.left, test_expr.comparators[0]
    return (
        isinstance(left, ast.Name)
        and left.id == "__name__"
        and isinstance(right, ast.Constant)
        and right.value == "__main__"
    ) or (
        isinstance(right, ast.Name)
        and right.id == "__name__"
        and isinstance(left, ast.Constant)
        and left.value == "__main__"
    )


def _is_type_checking_guard(test_expr: ast.expr) -> bool:
    if isinstance(test_expr, ast.Name) and test_expr.id == "TYPE_CHECKING":
        return True
    if isinstance(test_expr, ast.Attribute) and test_expr.attr == "TYPE_CHECKING":
        return True
    return False


def _collect_excluded_ast_nodes(tree: ast.AST) -> Set[ast.AST]:
    """Collect AST nodes inside `if __name__ == '__main__':` and `if TYPE_CHECKING:` blocks."""
    excluded: Set[ast.AST] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and (_is_main_name_guard(node.test) or _is_type_checking_guard(node.test)):
            for sub in ast.walk(node):
                excluded.add(sub)
    return excluded


def _build_line_byte_offsets(source: str) -> Tuple[bytes, List[int]]:
    """Return `(utf8_bytes, line_start_byte_offsets)` so AST UTF-8 `col_offset` slices cleanly."""
    encoded_lines = [ln.encode("utf-8") for ln in source.splitlines(keepends=True)]
    offsets: List[int] = []
    acc = 0
    for b_ln in encoded_lines:
        offsets.append(acc)
        acc += len(b_ln)
    return b"".join(encoded_lines), offsets


def _replace_ast_span(
    src_bytes: bytes,
    line_offsets: Sequence[int],
    node: ast.AST,
    replacement: str,
) -> Optional[Tuple[str, str]]:
    """Replace `node`'s exact UTF-8 byte span with `replacement`, returning `(orig_slice, mutated_src)`."""
    lineno = getattr(node, "lineno", None)
    col = getattr(node, "col_offset", None)
    end_lineno = getattr(node, "end_lineno", None)
    end_col = getattr(node, "end_col_offset", None)
    if (
        lineno is None
        or col is None
        or end_lineno is None
        or end_col is None
        or lineno < 1
        or end_lineno < lineno
        or end_lineno > len(line_offsets)
    ):
        return None
    start_b = line_offsets[lineno - 1] + int(col)
    end_b = line_offsets[end_lineno - 1] + int(end_col)
    if start_b < 0 or end_b < start_b or end_b > len(src_bytes):
        return None
    try:
        orig_text = src_bytes[start_b:end_b].decode("utf-8")
        mutated_bytes = src_bytes[:start_b] + replacement.encode("utf-8") + src_bytes[end_b:]
        mutated_src = mutated_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return orig_text, mutated_src


def _compact_snippet(text: str, *, limit: int = 120) -> str:
    collapsed = " ".join(text.strip().split())
    if len(collapsed) <= limit:
        return collapsed
    return collapsed[: limit - 3] + "..."


def enumerate_file_mutants(
    source: str,
    rel_posix: str,
    changed_lines: Set[int],
) -> List[MutantCandidate]:
    """Parse `source` and enumerate deterministic single-site AST mutants on `changed_lines`."""
    if not changed_lines:
        return []
    tree = ast.parse(source, filename=rel_posix)
    raw_lines = source.splitlines()
    src_bytes, line_offsets = _build_line_byte_offsets(source)
    any_ok_lines, standalone_ok_lines = _extract_rule0_ok_lines(source)
    excluded_nodes = _collect_excluded_ast_nodes(tree)

    parent_map: Dict[ast.AST, ast.AST] = {}
    stmt_line_map: Dict[ast.AST, int] = {}
    for pnode in ast.walk(tree):
        for child in ast.iter_child_nodes(pnode):
            parent_map[child] = pnode

    def _enclosing_stmt_lineno(node: ast.AST) -> int:
        if node in stmt_line_map:
            return stmt_line_map[node]
        cur: Optional[ast.AST] = node
        while cur is not None and not isinstance(cur, ast.stmt):
            cur = parent_map.get(cur)
        ln = int(getattr(cur, "lineno", getattr(node, "lineno", 1)))
        stmt_line_map[node] = ln
        return ln

    def _is_exempt(node: ast.AST, start_ln: int, end_ln: int) -> bool:
        if node in excluded_nodes:
            return True
        if any(ln in any_ok_lines for ln in range(start_ln, end_ln + 1)):
            return True
        stmt_ln = _enclosing_stmt_lineno(node)
        if stmt_ln in any_ok_lines or (stmt_ln - 1) in standalone_ok_lines:
            return True
        if (start_ln - 1) in standalone_ok_lines:
            return True
        return False

    def _overlaps_changed(start_ln: int, end_ln: int) -> bool:
        return any(ln in changed_lines for ln in range(start_ln, end_ln + 1))

    def _try_build_candidate(
        target_node: ast.AST,
        *,
        report_line: int,
        report_col: int,
        kind: str,
        op_from: str,
        op_to: str,
        replacement_expr: str,
        allow_paren_fallback: bool = True,
    ) -> Optional[MutantCandidate]:
        parent = parent_map.get(target_node)
        needs_parens = isinstance(parent, _PAREN_SENSITIVE_PARENTS)
        attempts: List[str] = (
            [f"({replacement_expr})", replacement_expr]
            if needs_parens
            else ([replacement_expr, f"({replacement_expr})"] if allow_paren_fallback else [replacement_expr])
        )
        for repl in attempts:
            replaced = _replace_ast_span(src_bytes, line_offsets, target_node, repl)
            if replaced is None:
                continue
            orig_slice, mutated_src = replaced
            if mutated_src == source:
                continue
            try:
                ast.parse(mutated_src, filename=rel_posix)
            except SyntaxError:
                continue
            line_snippet = raw_lines[report_line - 1].strip() if 1 <= report_line <= len(raw_lines) else ""
            return MutantCandidate(
                path=rel_posix,
                line=report_line,
                col=report_col,
                kind=kind,
                operator_from=op_from,
                operator_to=op_to,
                original=_compact_snippet(orig_slice),
                mutated=_compact_snippet(repl),
                snippet=_compact_snippet(line_snippet, limit=160),
                mutated_source=mutated_src,
            )
        return None

    raw_candidates: List[MutantCandidate] = []

    for node in ast.walk(tree):
        if node in excluded_nodes:
            continue
        start_ln = getattr(node, "lineno", None)
        if start_ln is None:
            continue
        end_ln = int(getattr(node, "end_lineno", start_ln) or start_ln)
        col = int(getattr(node, "col_offset", 0) or 0)

        if isinstance(node, ast.Compare) and len(node.ops) == len(node.comparators):
            operands: List[ast.expr] = [node.left, *node.comparators]
            for idx, op in enumerate(node.ops):
                flip = _COMPARE_OP_FLIPS.get(type(op))
                if flip is None:
                    continue
                new_op_cls, op_from, op_to = flip
                left_end = int(getattr(operands[idx], "end_lineno", start_ln) or start_ln)
                right_start = int(getattr(operands[idx + 1], "lineno", end_ln) or end_ln)
                op_start_ln = min(left_end, right_start)
                op_end_ln = max(left_end, right_start)
                if not _overlaps_changed(op_start_ln, op_end_ln) or _is_exempt(node, op_start_ln, op_end_ln):
                    continue
                new_ops = list(node.ops)
                new_ops[idx] = new_op_cls()
                mut_cmp = ast.Compare(left=node.left, ops=new_ops, comparators=list(node.comparators))
                cand = _try_build_candidate(
                    node,
                    report_line=op_start_ln,
                    report_col=int(getattr(operands[idx], "col_offset", col) or col),
                    kind="compare_flip",
                    op_from=op_from,
                    op_to=op_to,
                    replacement_expr=ast.unparse(mut_cmp),
                )
                if cand is not None:
                    raw_candidates.append(cand)

        elif isinstance(node, ast.BoolOp):
            flip_b = _BOOL_OP_FLIPS.get(type(node.op))
            if flip_b is not None and _overlaps_changed(start_ln, end_ln) and not _is_exempt(node, start_ln, end_ln):
                new_b_cls, op_from, op_to = flip_b
                mut_bool = ast.BoolOp(op=new_b_cls(), values=list(node.values))
                cand = _try_build_candidate(
                    node,
                    report_line=start_ln,
                    report_col=col,
                    kind="boolop_flip",
                    op_from=op_from,
                    op_to=op_to,
                    replacement_expr=ast.unparse(mut_bool),
                )
                if cand is not None:
                    raw_candidates.append(cand)

        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            if _overlaps_changed(start_ln, end_ln) and not _is_exempt(node, start_ln, end_ln):
                cand = _try_build_candidate(
                    node,
                    report_line=start_ln,
                    report_col=col,
                    kind="unary_not_strip",
                    op_from="not",
                    op_to="strip_not",
                    replacement_expr=ast.unparse(node.operand),
                )
                if cand is not None:
                    raw_candidates.append(cand)

        elif isinstance(node, (ast.If, ast.IfExp)):
            test_node = node.test
            if isinstance(test_node, ast.Constant) and isinstance(test_node.value, bool):
                continue
            t_start = int(getattr(test_node, "lineno", start_ln) or start_ln)
            t_end = int(getattr(test_node, "end_lineno", t_start) or t_start)
            t_col = int(getattr(test_node, "col_offset", col) or col)
            if not (_overlaps_changed(t_start, t_end) or (start_ln in changed_lines)):
                continue
            if _is_exempt(test_node, t_start, t_end) or _is_exempt(node, start_ln, t_end):
                continue
            prefix_lbl = "if" if isinstance(node, ast.If) else "ifexp"
            for forced_bool, mut_kind in (("True", "if_force_true"), ("False", "if_force_false")):
                cand = _try_build_candidate(
                    test_node,
                    report_line=t_start,
                    report_col=t_col,
                    kind=mut_kind,
                    op_from=f"{prefix_lbl} <cond>",
                    op_to=forced_bool,
                    replacement_expr=forced_bool,
                    allow_paren_fallback=False,
                )
                if cand is not None:
                    raw_candidates.append(cand)

        elif (
            isinstance(node, ast.Return)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, bool)
        ):
            if _overlaps_changed(start_ln, end_ln) and not _is_exempt(node, start_ln, end_ln):
                orig_val = bool(node.value.value)
                flipped_str = "False" if orig_val else "True"
                val_col = int(getattr(node.value, "col_offset", col) or col)
                cand = _try_build_candidate(
                    node.value,
                    report_line=start_ln,
                    report_col=val_col,
                    kind="return_bool_flip",
                    op_from=f"return {orig_val}",
                    op_to=f"return {flipped_str}",
                    replacement_expr=flipped_str,
                    allow_paren_fallback=False,
                )
                if cand is not None:
                    raw_candidates.append(cand)

    raw_candidates.sort(key=lambda c: c.sort_key())
    deduped: List[MutantCandidate] = []
    seen_sources: Set[str] = set()
    for cand in raw_candidates:
        if cand.mutated_source not in seen_sources:
            seen_sources.add(cand.mutated_source)
            deduped.append(cand)
    return deduped



from rule0._guard_mutation_select import (
    is_pytest_available as _is_pytest_available,
    module_names_for_relpath as _module_names_for_relpath,
    resolve_import_root_rel as _resolve_import_root_rel,
    select_mutation_test_command as _select_mutation_test_command_impl,
)


def select_mutation_test_command(
    repo_root: Path,
    *,
    rel_posix: str,
    merge_base: str,
    cfg: ProjectConfig,
    test_dirs: Sequence[str],
    explicit_cmd: Optional[Sequence[str]] = None,
    explicit_pattern: Optional[str] = None,
) -> Tuple[List[str], str]:
    return _select_mutation_test_command_impl(
        repo_root,
        rel_posix=rel_posix,
        merge_base=merge_base,
        cfg=cfg,
        test_dirs=test_dirs,
        explicit_cmd=explicit_cmd,
        explicit_pattern=explicit_pattern,
        pytest_available_fn=lambda: _is_pytest_available(),
    )




_SITECUSTOMIZE_SOURCE: str = (
    "import importlib.abc\n"
    "import importlib.util\n"
    "import os\n"
    "import sys\n\n"
    "_MODS = frozenset(m for m in os.environ.get('RULE0_MUTATION_MODULES', '').split(',') if m)\n"
    "_FILE = os.environ.get('RULE0_MUTATION_FILE', '')\n"
    "_IS_PKG = os.environ.get('RULE0_MUTATION_IS_PKG', '') == '1'\n"
    "_PKG_DIRS = [p for p in os.environ.get('RULE0_MUTATION_PKG_DIRS', '').split(os.pathsep) if p]\n\n"
    "class _Rule0MutationFinder(importlib.abc.MetaPathFinder):\n"
    "    def find_spec(self, fullname, path=None, target=None):\n"
    "        if fullname in _MODS and _FILE:\n"
    "            return importlib.util.spec_from_file_location(\n"
    "                fullname,\n"
    "                _FILE,\n"
    "                submodule_search_locations=_PKG_DIRS if _IS_PKG else None,\n"
    "            )\n"
    "        return None\n\n"
    "if _MODS and _FILE:\n"
    "    sys.meta_path.insert(0, _Rule0MutationFinder())\n"
)


def _prepare_overlay_skeleton(repo_root: Path, overlay_root: Path, rel_posix: str) -> Path:
    """Mirror package directory chain of `rel_posix` inside `overlay_root` and write `sitecustomize.py`."""
    (overlay_root / "sitecustomize.py").write_text(_SITECUSTOMIZE_SOURCE, encoding="utf-8")
    parts = [p for p in rel_posix.split("/") if p]
    cur_src = repo_root
    cur_dst = overlay_root

    for idx, part in enumerate(parts[:-1]):
        next_part = parts[idx + 1]
        cur_src = cur_src / part
        cur_dst = cur_dst / part
        cur_dst.mkdir(parents=True, exist_ok=True)
        if not cur_src.is_dir():
            continue
        for entry in sorted(cur_src.iterdir(), key=lambda p: p.name):
            if entry.name in (next_part, "__pycache__", ".git", ".pytest_cache"):
                continue
            dst_entry = cur_dst / entry.name
            if dst_entry.exists() or dst_entry.is_symlink():
                continue
            try:
                os.symlink(entry, dst_entry, target_is_directory=entry.is_dir())
            except (OSError, NotImplementedError):
                if entry.is_dir():
                    shutil.copytree(
                        entry,
                        dst_entry,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
                    )
                elif entry.is_file():
                    shutil.copy2(entry, dst_entry)

    target_file = overlay_root.joinpath(*parts)
    target_file.parent.mkdir(parents=True, exist_ok=True)
    if target_file.is_symlink() or target_file.exists():
        target_file.unlink()
    return target_file


def _build_overlay_env(
    repo_root: Path,
    overlay_root: Optional[Path],
    strict_src_dirs: Sequence[str],
    *,
    rel_posix: Optional[str] = None,
    overlay_target: Optional[Path] = None,
) -> Dict[str, str]:
    """Construct environment with `PYTHONDONTWRITEBYTECODE=1`, `sitecustomize` hook, and `PYTHONPATH`."""
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    if overlay_root is not None and rel_posix is not None and overlay_target is not None:
        mod_names = sorted(_module_names_for_relpath(rel_posix, strict_src_dirs, repo_root=repo_root))
        is_pkg = Path(rel_posix).name == "__init__.py"
        env["RULE0_MUTATION_MODULES"] = ",".join(mod_names)
        env["RULE0_MUTATION_FILE"] = str(overlay_target.resolve())
        env["RULE0_MUTATION_IS_PKG"] = "1" if is_pkg else "0"
        if is_pkg:
            orig_pkg_dir = (repo_root / rel_posix).resolve().parent
            env["RULE0_MUTATION_PKG_DIRS"] = os.pathsep.join(
                [str(overlay_target.resolve().parent), str(orig_pkg_dir)]
            )
        else:
            env.pop("RULE0_MUTATION_PKG_DIRS", None)
    else:
        env.pop("RULE0_MUTATION_MODULES", None)
        env.pop("RULE0_MUTATION_FILE", None)
        env.pop("RULE0_MUTATION_IS_PKG", None)
        env.pop("RULE0_MUTATION_PKG_DIRS", None)

    non_pkg_roots: List[str] = []
    for raw_sd in strict_src_dirs:
        imp_root = _resolve_import_root_rel(repo_root, raw_sd)
        if imp_root and imp_root not in non_pkg_roots and (repo_root / imp_root).is_dir():
            non_pkg_roots.append(imp_root)

    path_entries: List[str] = []
    if overlay_root is not None:
        ov_resolved = overlay_root.resolve()
        path_entries.append(str(ov_resolved))
        for sd in non_pkg_roots:
            path_entries.append(str(ov_resolved / sd))

    root_resolved = repo_root.resolve()
    path_entries.append(str(root_resolved))
    for sd in non_pkg_roots:
        path_entries.append(str(root_resolved / sd))

    existing_py_path = env.get("PYTHONPATH", "").strip()
    if existing_py_path:
        path_entries.append(existing_py_path)
    env["PYTHONPATH"] = os.pathsep.join(path_entries)
    return env


def _default_mutant_runner(
    cmd: Sequence[str],
    cwd: Path,
    env: Mapping[str, str],
    timeout_seconds: float,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(cmd),
        cwd=str(cwd),
        env=dict(env),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=timeout_seconds,
    )


def _normalize_mutation_test_cmd(
    raw_cmd: Optional[Sequence[str] | str],
) -> Optional[Tuple[str, ...]]:
    if raw_cmd is None:
        return None
    if isinstance(raw_cmd, str):
        stripped = raw_cmd.strip()
        if not stripped:
            raise ValueError("--mutation-test-cmd must not be empty")
        try:
            tokens = shlex.split(stripped)
        except ValueError as exc:
            raise ValueError(f"Invalid --mutation-test-cmd quoting: {exc}") from exc
        if not tokens:
            raise ValueError("--mutation-test-cmd must not be empty")
        return tuple(tokens)
    tokens_seq = tuple(str(tok) for tok in raw_cmd if str(tok))
    if not tokens_seq:
        raise ValueError("--mutation-test-cmd must not be empty")
    return tokens_seq


_BASELINE_FAILURE_HEADER_RE = re.compile(r"^(?:FAILED|ERROR|FAIL:|ERROR:)\s+\S")
_BASELINE_EXCERPT_MAX_TAIL_LINES = 25
_BASELINE_EXCERPT_MAX_CHARS = 2000


def _format_baseline_failure_excerpt(
    snippet_err: str,
    returncode: int,
    *,
    max_tail_lines: int = _BASELINE_EXCERPT_MAX_TAIL_LINES,
    max_chars: int = _BASELINE_EXCERPT_MAX_CHARS,
) -> str:
    """Preserve failing test summary headers and bounded traceback tail for baseline failures (#379)."""
    raw_lines = [ln.rstrip() for ln in str(snippet_err or "").splitlines() if ln.strip()]
    if not raw_lines:
        return f"exit code {returncode}"

    tail = raw_lines[-max_tail_lines:]
    tail_set = set(tail)
    extra_headers: List[str] = []
    seen_headers: Set[str] = set()
    for ln in raw_lines[:-max_tail_lines] if len(raw_lines) > max_tail_lines else ():
        if _BASELINE_FAILURE_HEADER_RE.match(ln.lstrip()) and ln not in tail_set and ln not in seen_headers:
            seen_headers.add(ln)
            extra_headers.append(ln)

    combined_lines = [*extra_headers[:5], *tail]
    joined = "\n".join(combined_lines)
    if len(joined) <= max_chars:
        return joined

    header_block = "\n".join(extra_headers[:5])
    marker = "... (truncated)\n"
    if header_block and len(header_block) + len(marker) + 200 < max_chars:
        remaining = max_chars - len(header_block) - len(marker) - 1
        return f"{header_block}\n{marker}{joined[-remaining:]}"
    return f"{marker}{joined[-(max_chars - len(marker)):]}"


def audit_diff_mutations(
    repo_root: Path,
    *,
    base_ref: str,
    config: Optional[ProjectConfig] = None,
    test_dirs: Optional[Sequence[str]] = None,
    explicit_pattern: Optional[str] = None,
    mutation_test_cmd: Optional[Sequence[str] | str] = None,
    max_mutants: int = DEFAULT_MAX_MUTANTS,
    mutant_timeout_s: Optional[float] = None,
    min_mutation_score: Optional[float] = None,
    mutation_workers: Optional[int] = None,
    runner_fn: Optional[MutantRunnerFn] = None,
) -> Dict[str, Any]:
    """Run diff-scoped pure-stdlib AST micro-mutation inside an isolated overlay (`DEC-014`)."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_workers = cfg.test_audit.mutation_workers if mutation_workers is None else mutation_workers
    if isinstance(eff_workers, bool) or not isinstance(eff_workers, int) or eff_workers < 1:
        raise ValueError(f"--mutation-workers must be an integer >= 1, got {eff_workers!r}")

    if isinstance(max_mutants, bool) or not isinstance(max_mutants, int) or max_mutants < 1:
        raise ValueError(f"--max-mutants must be an integer >= 1, got {max_mutants!r}")

    if mutant_timeout_s is not None:
        if (
            isinstance(mutant_timeout_s, bool)
            or not isinstance(mutant_timeout_s, (int, float))
            or not math.isfinite(float(mutant_timeout_s))
            or float(mutant_timeout_s) <= 0.0
        ):
            raise ValueError(f"--mutant-timeout-s must be a finite float > 0, got {mutant_timeout_s!r}")

    if min_mutation_score is not None:
        if (
            isinstance(min_mutation_score, bool)
            or not isinstance(min_mutation_score, (int, float))
            or not math.isfinite(float(min_mutation_score))
            or float(min_mutation_score) < 0.0
            or float(min_mutation_score) > 1.0
        ):
            raise ValueError(
                f"--min-mutation-score must be a finite float between 0.0 and 1.0, got {min_mutation_score!r}"
            )

    norm_cmd = _normalize_mutation_test_cmd(mutation_test_cmd)
    eff_test_dirs = tuple(test_dirs) if test_dirs else cfg.test_audit.test_dirs
    runner = runner_fn if runner_fn is not None else _default_mutant_runner

    merge_base, changed_by_file = collect_diff_changed_src_lines(
        root,
        base_ref=base_ref,
        strict_src_dirs=cfg.rule0.strict_src_dirs,
        skip_dirs=cfg.rule0.skip_dirs,
        ignore_globs=cfg.spec.module_coverage_ignore_globs,
    )

    all_candidates: List[MutantCandidate] = []
    for rel_posix in sorted(changed_by_file):
        fp = root / rel_posix
        try:
            src_text = fp.read_text(encoding="utf-8-sig", errors="replace")
        except OSError as exc:
            raise ValueError(f"Failed reading changed source file {rel_posix}: {exc}") from exc
        try:
            file_mutants = enumerate_file_mutants(src_text, rel_posix, changed_by_file[rel_posix])
        except SyntaxError as exc:
            raise ValueError(f"SyntaxError in changed source file {rel_posix}:{exc.lineno}: {exc.msg}") from exc
        all_candidates.extend(file_mutants)

    all_candidates.sort(key=lambda c: c.sort_key())
    total_candidates = len(all_candidates)
    evaluated_candidates = all_candidates[:max_mutants]
    total_evaluated = len(evaluated_candidates)
    capped_skipped = max(0, total_candidates - total_evaluated)

    if total_evaluated == 0:
        summary_line = "Diff Guard Mutation Score: 0/0 changed branches killed (100.0%)"
        return {
            "ok": True,
            "passed": True,
            "base_ref": str(base_ref).strip(),
            "merge_base": merge_base,
            "changed_files": sorted(changed_by_file),
            "test_command": list(norm_cmd) if norm_cmd is not None else [],
            "test_selection_source": "explicit_cmd" if norm_cmd is not None else "none",
            "baseline_seconds": 0.0,
            "mutant_timeout_seconds": round(float(mutant_timeout_s), 4) if mutant_timeout_s is not None else 0.0,
            "max_mutants": max_mutants,
            "total_candidates": 0,
            "total_evaluated": 0,
            "total_mutants": 0,
            "killed": 0,
            "killed_mutants": 0,
            "survived": 0,
            "survived_mutants": 0,
            "timed_out": 0,
            "timeout_killed": 0,
            "capped_skipped": 0,
            "truncated_by_max_mutants": False,
            "score": 1.0,
            "score_pct": 100.0,
            "min_mutation_score": float(min_mutation_score) if min_mutation_score is not None else None,
            "summary_line": summary_line,
            "violations": [],
            "survivors": [],
            "mutants": [],
        }

    # Resolve test commands per mutated file and run unmutated baseline once per unique test command
    file_to_cmd: Dict[str, Tuple[Tuple[str, ...], str]] = {}
    cmd_baseline_timing: Dict[Tuple[str, ...], Tuple[float, float]] = {}
    baseline_env = _build_overlay_env(root, None, cfg.rule0.strict_src_dirs)

    evaluated_files = sorted({cand.path for cand in evaluated_candidates})
    for rel_posix in evaluated_files:
        cmd_list, sel_src = select_mutation_test_command(
            root,
            rel_posix=rel_posix,
            merge_base=merge_base,
            cfg=cfg,
            test_dirs=eff_test_dirs,
            explicit_cmd=norm_cmd,
            explicit_pattern=explicit_pattern,
        )
        cmd_key = tuple(cmd_list)
        file_to_cmd[rel_posix] = (cmd_key, sel_src)
        if cmd_key not in cmd_baseline_timing:
            base_timeout = (
                max(_BASELINE_DEFAULT_TIMEOUT_SECONDS, float(mutant_timeout_s) * 3.0)
                if mutant_timeout_s is not None
                else _BASELINE_DEFAULT_TIMEOUT_SECONDS
            )
            t0 = time.perf_counter()
            try:
                base_proc = runner(cmd_key, root, baseline_env, base_timeout)
            except subprocess.TimeoutExpired as exc:
                raise ValueError(
                    f"Unmutated baseline test command timed out after {base_timeout:.2f}s: {' '.join(cmd_key)}"
                ) from exc
            except (OSError, subprocess.SubprocessError) as exc:
                raise ValueError(f"Failed running baseline test command {' '.join(cmd_key)}: {exc}") from exc
            base_elapsed = max(0.0, time.perf_counter() - t0)
            snippet_err = ((base_proc.stderr or "") + "\n" + (base_proc.stdout or "")).strip()
            if base_proc.returncode != 0:
                excerpt = _format_baseline_failure_excerpt(snippet_err, base_proc.returncode)
                sep = "\n" if "\n" in excerpt else " "
                raise ValueError(
                    f"Unmutated baseline tests failed before mutation run ({' '.join(cmd_key)}):{sep}{excerpt}"
                )
            if "unittest" in cmd_key and re.search(r"\bRan 0 tests\b", snippet_err):
                raise ValueError(
                    f"Unmutated baseline ran 0 tests under unittest ({' '.join(cmd_key)}); "
                    "if these are pytest-style tests, set test_audit.runner='pytest' or install pytest."
                )
            eff_mut_timeout = (
                float(mutant_timeout_s)
                if mutant_timeout_s is not None
                else max(1.0, min(10.0, 3.0 * base_elapsed))
            )
            cmd_baseline_timing[cmd_key] = (base_elapsed, eff_mut_timeout)

    killed = 0
    survived = 0
    timed_out = 0
    survivors: List[Dict[str, Any]] = []
    mutant_records: List[Dict[str, Any]] = []

    # Group execution by file while preserving exact sorted evaluation order
    candidates_by_file: Dict[str, List[Tuple[int, MutantCandidate]]] = {}
    for order_idx, cand in enumerate(evaluated_candidates):
        candidates_by_file.setdefault(cand.path, []).append((order_idx, cand))

    ordered_results: Dict[int, Tuple[Dict[str, Any], Optional[Dict[str, Any]]]] = {}

    def _eval_single_mutant(
        cmd_key: Tuple[str, ...],
        eff_timeout: float,
        mutant_env: Mapping[str, str],
        cand: MutantCandidate,
    ) -> Tuple[str, Dict[str, Any], Optional[Dict[str, Any]]]:
        m_t0 = time.perf_counter()
        try:
            proc = runner(cmd_key, root, mutant_env, eff_timeout)
            m_elapsed = max(0.0, time.perf_counter() - m_t0)
            if proc.returncode != 0:
                rec = cand.to_public_dict(
                    status="killed",
                    duration_seconds=m_elapsed,
                    returncode=proc.returncode,
                )
                return "killed", rec, None
            rec = cand.to_public_dict(
                status="survived",
                duration_seconds=m_elapsed,
                returncode=0,
            )
            return "survived", rec, cand.to_public_dict()
        except subprocess.TimeoutExpired:
            m_elapsed = max(eff_timeout, time.perf_counter() - m_t0)
            rec = cand.to_public_dict(
                status="timeout_killed",
                duration_seconds=m_elapsed,
                returncode=None,
            )
            return "timeout_killed", rec, None
        except (OSError, subprocess.SubprocessError) as exc:
            raise ValueError(f"Failed executing mutant test command {' '.join(cmd_key)}: {exc}") from exc

    def _run_mutant_isolated(
        rel_posix: str,
        cmd_key: Tuple[str, ...],
        eff_timeout: float,
        cand: MutantCandidate,
    ) -> Tuple[str, Dict[str, Any], Optional[Dict[str, Any]]]:
        with tempfile.TemporaryDirectory(prefix="rule0-mutate-") as tmp_dir:
            overlay_root = Path(tmp_dir).resolve()
            overlay_target = _prepare_overlay_skeleton(root, overlay_root, rel_posix)
            if overlay_target.is_symlink() or overlay_root not in overlay_target.resolve().parents:
                raise ValueError(f"Refusing unsafe overlay target outside temp directory: {overlay_target}")
            mutant_env = _build_overlay_env(
                root,
                overlay_root,
                cfg.rule0.strict_src_dirs,
                rel_posix=rel_posix,
                overlay_target=overlay_target,
            )
            overlay_target.write_text(cand.mutated_source, encoding="utf-8")
            return _eval_single_mutant(cmd_key, eff_timeout, mutant_env, cand)

    if eff_workers > 1 and total_evaluated > 1:
        with ThreadPoolExecutor(max_workers=min(eff_workers, total_evaluated)) as pool:
            futs: List[Tuple[int, Any]] = []
            for order_idx, cand in enumerate(evaluated_candidates):
                cmd_key, _sel_src = file_to_cmd[cand.path]
                _base_sec, eff_timeout = cmd_baseline_timing[cmd_key]
                futs.append((order_idx, pool.submit(_run_mutant_isolated, cand.path, cmd_key, eff_timeout, cand)))
            for order_idx, fut in futs:
                outcome, rec, surv_rec = fut.result()
                if outcome == "timeout_killed":
                    timed_out += 1
                    killed += 1
                elif outcome == "killed":
                    killed += 1
                else:
                    survived += 1
                ordered_results[order_idx] = (rec, surv_rec)
    else:
        for rel_posix, indexed_cands in candidates_by_file.items():
            cmd_key, _sel_src = file_to_cmd[rel_posix]
            _base_sec, eff_timeout = cmd_baseline_timing[cmd_key]
            with tempfile.TemporaryDirectory(prefix="rule0-mutate-") as tmp_dir:
                overlay_root = Path(tmp_dir).resolve()
                overlay_target = _prepare_overlay_skeleton(root, overlay_root, rel_posix)
                if overlay_target.is_symlink() or overlay_root not in overlay_target.resolve().parents:
                    raise ValueError(f"Refusing unsafe overlay target outside temp directory: {overlay_target}")
                mutant_env = _build_overlay_env(
                    root,
                    overlay_root,
                    cfg.rule0.strict_src_dirs,
                    rel_posix=rel_posix,
                    overlay_target=overlay_target,
                )

                for order_idx, cand in indexed_cands:
                    overlay_target.write_text(cand.mutated_source, encoding="utf-8")
                    outcome, rec, surv_rec = _eval_single_mutant(cmd_key, eff_timeout, mutant_env, cand)
                    if outcome == "timeout_killed":
                        timed_out += 1
                        killed += 1
                    elif outcome == "killed":
                        killed += 1
                    else:
                        survived += 1
                    ordered_results[order_idx] = (rec, surv_rec)

    for idx in range(total_evaluated):
        m_rec, s_rec = ordered_results[idx]
        mutant_records.append(m_rec)
        if s_rec is not None:
            survivors.append(s_rec)

    raw_ratio = killed / total_evaluated
    score = round(raw_ratio, 4)
    score_pct = round(raw_ratio * 100.0, 1)
    summary_line = f"Diff Guard Mutation Score: {killed}/{total_evaluated} changed branches killed ({score_pct:.1f}%)"

    violations: List[str] = []
    if min_mutation_score is not None and round(raw_ratio, 9) < round(float(min_mutation_score), 9):
        violations.append(
            f"[TestMutationScoreBelowThreshold] {summary_line} "
            f"(score={score:.4f} < --min-mutation-score={float(min_mutation_score):.4f})"
        )

    passed = len(violations) == 0
    first_cmd, first_sel = file_to_cmd[evaluated_files[0]]
    total_base_sec = sum(v[0] for v in cmd_baseline_timing.values())
    max_eff_timeout = max(v[1] for v in cmd_baseline_timing.values())

    return {
        "ok": passed,
        "passed": passed,
        "base_ref": str(base_ref).strip(),
        "merge_base": merge_base,
        "changed_files": sorted(changed_by_file),
        "test_command": list(first_cmd),
        "test_selection_source": first_sel,
        "baseline_seconds": round(total_base_sec, 4),
        "mutant_timeout_seconds": round(max_eff_timeout, 4),
        "max_mutants": max_mutants,
        "total_candidates": total_candidates,
        "total_evaluated": total_evaluated,
        "total_mutants": total_evaluated,
        "killed": killed,
        "killed_mutants": killed,
        "survived": survived,
        "survived_mutants": survived,
        "timed_out": timed_out,
        "timeout_killed": timed_out,
        "capped_skipped": capped_skipped,
        "truncated_by_max_mutants": capped_skipped > 0,
        "score": score,
        "score_pct": score_pct,
        "min_mutation_score": float(min_mutation_score) if min_mutation_score is not None else None,
        "summary_line": summary_line,
        "violations": violations,
        "survivors": survivors,
        "mutants": mutant_records,
    }
