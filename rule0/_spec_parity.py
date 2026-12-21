"""Pure-stdlib Python AST test-node & negative-assertion parity verifier for `rule0.spec`.

Supports:
  - Backwards-compatible bare file paths (`tests/test_foo.py`) and pytest/unittest
    node IDs (`tests/test_foo.py::test_fn`, `tests/test_foo.py::TestClass::test_method`)
    in `verification_tests` on `DEC-*`, `CAP-*`, and `HAZ-*`.
  - Optional `negative_verification_tests` requiring node IDs (`file.py::...::test_fn`)
    whose target AST contains at least one negative/rejection assertion.
  - Strict path confinement inside `repo_root` via `rule0._spec_yaml.resolve_inside_root`.

Zero forbidden internal dependencies (imports only `rule0._spec_yaml` + stdlib).
"""

from __future__ import annotations

import ast
from pathlib import Path
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from rule0._spec_yaml import (
    SpecGuardError,
    collect_field,
    require_str_list,
    resolve_inside_root,
)

# Unittest methods that explicitly assert rejection / falsity / inequality / non-membership.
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

# Variable / attribute / subscript names denoting process exit or return codes.
_EXIT_CODE_NAMES: frozenset[str] = frozenset(
    {
        "returncode",
        "exit_code",
        "exitcode",
    }
)

# Tight negative/rejection keywords matched strictly inside tested assertion expressions
# (never against failure message arguments such as `assertEqual(a, b, "must not error")`
# or `assert expr, "unexpected error"`).
_NEGATIVE_KEYWORD_RE = re.compile(
    r"(?:\b(?:error|errors|err|violation|violations|deny|denied|block|blocked|"
    r"reject|rejected|refuse|refused|forbid|forbidden|fail|failed|failure|"
    r"invalid|escape|escapes|missing|unauthorized)\b|\[Spec[A-Za-z0-9_]+\]|\[Rule0[A-Za-z0-9_]+\])",
    re.IGNORECASE,
)


def parse_test_ref(raw_ref: str) -> Tuple[str, Tuple[str, ...], Optional[str]]:
    """Split a verification test reference into `(file_part, node_parts, error)`.

    Accepts bare file paths (`tests/test_foo.py`) or `::`-delimited Python AST node IDs
    (`tests/test_foo.py::test_fn`, `tests/test_foo.py::TestClass::test_method`).
    """
    ref = raw_ref.strip()
    if not ref:
        return "", (), "empty verification test reference"
    if "::" not in ref:
        return ref, (), None

    segments = ref.split("::")
    file_part = segments[0].strip()
    if not file_part:
        return "", (), f"missing file path before '::' in {raw_ref!r}"

    node_parts: List[str] = []
    for seg in segments[1:]:
        part = seg.strip()
        if not part:
            return file_part, (), f"empty test node segment in {raw_ref!r}"
        if not part.isidentifier():
            return file_part, (), f"invalid Python identifier {part!r} in {raw_ref!r}"
        node_parts.append(part)

    if not file_part.endswith(".py"):
        return (
            file_part,
            tuple(node_parts),
            f"test node IDs require a Python '.py' file for AST verification: {raw_ref!r}",
        )
    return file_part, tuple(node_parts), None


def _parse_python_ast(
    resolved_file: Path,
    file_rel: str,
    ast_cache: Optional[Dict[Path, ast.Module]] = None,
) -> Tuple[Optional[ast.Module], Optional[str]]:
    if ast_cache is not None and resolved_file in ast_cache:
        return ast_cache[resolved_file], None
    try:
        source = resolved_file.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=file_rel)
    except (OSError, UnicodeDecodeError, SyntaxError) as exc:
        return None, f"failed to parse Python AST for {file_rel!r}: {exc}"
    if ast_cache is not None:
        ast_cache[resolved_file] = tree
    return tree, None


def _find_test_node_in_ast(
    tree: ast.Module,
    node_parts: Sequence[str],
    *,
    file_rel: str,
) -> Tuple[Optional[ast.FunctionDef | ast.AsyncFunctionDef], Optional[str]]:
    """Resolve `node_parts` strictly against module/class bodies in `tree`."""
    if not node_parts:
        return None, "empty node path"

    current_body: Sequence[ast.stmt] = tree.body
    walked: List[str] = []
    for cls_name in node_parts[:-1]:
        found_cls: Optional[ast.ClassDef] = None
        for stmt in current_body:
            if isinstance(stmt, ast.ClassDef) and stmt.name == cls_name:
                found_cls = stmt
                break
        if found_cls is None:
            scope = "::".join(walked) if walked else file_rel
            return None, f"class {cls_name!r} not found in {scope}"
        walked.append(cls_name)
        current_body = found_cls.body

    target_fn = node_parts[-1]
    for stmt in current_body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and stmt.name == target_fn:
            return stmt, None

    scope = "::".join(walked) if walked else file_rel
    kind = "method" if walked else "function"
    return None, f"{kind} {target_fn!r} not found in {scope}"


def _is_exit_code_expr(expr: ast.AST) -> bool:
    if isinstance(expr, ast.Name):
        return expr.id in _EXIT_CODE_NAMES
    if isinstance(expr, ast.Attribute):
        return expr.attr in _EXIT_CODE_NAMES
    if isinstance(expr, ast.Subscript):
        sl = expr.slice
        if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
            return sl.value in _EXIT_CODE_NAMES
    return False


def _nonzero_int_value(expr: ast.AST) -> Optional[int]:
    if isinstance(expr, ast.Constant) and isinstance(expr.value, int) and not isinstance(expr.value, bool):
        return expr.value if expr.value != 0 else None
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.USub):
        inner = expr.operand
        if isinstance(inner, ast.Constant) and isinstance(inner.value, int) and not isinstance(inner.value, bool):
            return -inner.value if inner.value != 0 else None
    return None


def _is_zero_int(expr: ast.AST) -> bool:
    return (
        isinstance(expr, ast.Constant)
        and isinstance(expr.value, int)
        and not isinstance(expr.value, bool)
        and expr.value == 0
    )


def _is_false_literal(expr: ast.AST) -> bool:
    return isinstance(expr, ast.Constant) and expr.value is False


def _is_empty_or_zero_or_none(expr: ast.AST) -> bool:
    if isinstance(expr, ast.Constant):
        return expr.value is None or expr.value == 0 or expr.value == ""
    if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
        return len(expr.elts) == 0
    if isinstance(expr, ast.Dict):
        return len(expr.keys) == 0
    return False


def _expr_contains_negative_keyword(expr: ast.AST) -> bool:
    for node in ast.walk(expr):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if _NEGATIVE_KEYWORD_RE.search(node.value):
                return True
    return False


def _is_negative_eq_keyword(lhs: ast.AST, rhs: ast.AST) -> bool:
    if _is_empty_or_zero_or_none(lhs) or _is_empty_or_zero_or_none(rhs):
        return False
    # Match bare string literals (e.g. `status == "denied"`), not subscript keys alone.
    for expr in (lhs, rhs):
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            if _NEGATIVE_KEYWORD_RE.search(expr.value):
                return True
    return False


def _is_pytest_raises_call(node: ast.Call) -> bool:
    func = node.func
    if isinstance(func, ast.Attribute) and func.attr == "raises":
        if isinstance(func.value, ast.Name) and func.value.id == "pytest":
            return True
    return False


def _call_has_negative_assertion(node: ast.Call) -> bool:
    func = node.func
    attr_name: Optional[str] = None
    if isinstance(func, ast.Attribute):
        attr_name = func.attr
    elif isinstance(func, ast.Name):
        attr_name = func.id

    if attr_name in _NEGATIVE_UNITTEST_METHODS:
        return True
    if _is_pytest_raises_call(node):
        return True

    args = node.args
    if attr_name in ("assertEqual", "assertEquals", "assertIs") and len(args) >= 2:
        lhs, rhs = args[0], args[1]
        if _is_false_literal(lhs) or _is_false_literal(rhs):
            return True
        if attr_name in ("assertEqual", "assertEquals"):
            if (_is_exit_code_expr(lhs) and _nonzero_int_value(rhs) is not None) or (
                _is_exit_code_expr(rhs) and _nonzero_int_value(lhs) is not None
            ):
                return True
            if _is_negative_eq_keyword(lhs, rhs):
                return True
        return False

    if attr_name in ("assertIn", "assertRegex", "assertRegexpMatches") and len(args) >= 2:
        if attr_name == "assertIn":
            return _expr_contains_negative_keyword(args[0])
        return _expr_contains_negative_keyword(args[1])

    if attr_name == "assertTrue" and len(args) >= 1:
        test_expr = args[0]
        if isinstance(test_expr, (ast.Compare, ast.Call, ast.UnaryOp)):
            return _assert_expr_is_negative(test_expr)
        return False

    if attr_name == "expect" and len(args) >= 1:
        return _expr_contains_negative_keyword(args[0])

    return False


def _assert_expr_is_negative(expr: ast.AST) -> bool:
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
        return True
    if isinstance(expr, ast.Compare):
        left = expr.left
        for op, comp in zip(expr.ops, expr.comparators):
            if isinstance(op, (ast.NotEq, ast.NotIn)):
                return True
            if isinstance(op, (ast.Eq, ast.Is)):
                if _is_false_literal(left) or _is_false_literal(comp):
                    return True
                if (_is_exit_code_expr(left) and _nonzero_int_value(comp) is not None) or (
                    _is_exit_code_expr(comp) and _nonzero_int_value(left) is not None
                ):
                    return True
                if _is_negative_eq_keyword(left, comp):
                    return True
            if isinstance(op, ast.Gt) and _is_exit_code_expr(left) and _is_zero_int(comp):
                return True
            if isinstance(op, ast.GtE) and _is_exit_code_expr(left) and (_nonzero_int_value(comp) or 0) > 0:
                return True
            if isinstance(op, ast.Lt) and _is_zero_int(left) and _is_exit_code_expr(comp):
                return True
            if isinstance(op, ast.LtE) and (_nonzero_int_value(left) or 0) > 0 and _is_exit_code_expr(comp):
                return True
            if isinstance(op, ast.In):
                if _expr_contains_negative_keyword(left):
                    return True
            left = comp
        return False
    if isinstance(expr, ast.Call):
        func = expr.func
        if isinstance(func, ast.Name) and func.id in ("any", "all"):
            return _expr_contains_negative_keyword(expr)
        if _expr_contains_negative_keyword(expr):
            return True
    if isinstance(expr, ast.BoolOp):
        return any(_assert_expr_is_negative(v) for v in expr.values)
    return False


def test_node_has_negative_assertion(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> bool:
    """Return True if `fn_node` contains at least one negative/rejection assertion."""
    for node in ast.walk(fn_node):
        if isinstance(node, ast.Call) and _call_has_negative_assertion(node):
            return True
        if isinstance(node, ast.Assert) and _assert_expr_is_negative(node.test):
            return True
    return False


def validate_verification_test_refs(
    raw_refs: Sequence[str],
    *,
    repo_root: Path,
    rel: str,
    prefix: str,
    field: str,
    errors: List[str],
    require_node_id: bool = False,
    require_negative_assertion: bool = False,
    ast_cache: Optional[Dict[Path, ast.Module]] = None,
    error_tag: str = "[SpecMissingVerificationTest]",
) -> List[str]:
    """Validate path confinement, file/AST-node existence, and optional negative assertions.

    Returns deduplicated, sorted canonicalized references (preserving `::` node suffixes).
    """
    root_res = repo_root.resolve()
    cache: Dict[Path, ast.Module] = ast_cache if ast_cache is not None else {}
    norm_refs: List[str] = []

    for raw in raw_refs:
        file_part, node_parts, parse_err = parse_test_ref(raw)
        if parse_err is not None:
            errors.append(f"{prefix} {error_tag} {rel}: invalid {field} reference: {parse_err}")
            continue

        if require_node_id and not node_parts:
            errors.append(
                f"{prefix} [SpecNegativeVerificationTest] {rel}: "
                f"{field} entry must be a test node ID (file.py::...::test_fn), got {raw!r}"
            )
            continue

        try:
            resolved_t = resolve_inside_root(file_part, repo_root, field=field, source=rel)
        except SpecGuardError as exc:
            errors.append(f"{prefix} {error_tag} {exc}")
            continue

        t_rel = resolved_t.relative_to(root_res).as_posix()
        canonical = f"{t_rel}::{'::'.join(node_parts)}" if node_parts else t_rel

        if not resolved_t.is_file():
            errors.append(f"{prefix} {error_tag} {rel}: verification_test does not exist: {raw!r}")
            norm_refs.append(canonical)
            continue

        if node_parts:
            tree, ast_err = _parse_python_ast(resolved_t, t_rel, cache)
            if ast_err is not None or tree is None:
                errors.append(
                    f"{prefix} {error_tag} {rel}: verification_test does not exist: {raw!r} ({ast_err})"
                )
                norm_refs.append(canonical)
                continue

            fn_node, node_err = _find_test_node_in_ast(tree, node_parts, file_rel=t_rel)
            if node_err is not None or fn_node is None:
                errors.append(
                    f"{prefix} {error_tag} {rel}: verification_test does not exist: {raw!r} ({node_err})"
                )
                norm_refs.append(canonical)
                continue

            if require_negative_assertion and not test_node_has_negative_assertion(fn_node):
                errors.append(
                    f"{prefix} [SpecNegativeVerificationTest] {rel}: "
                    f"negative_verification_test lacks a negative/rejection assertion: {raw!r}"
                )

        norm_refs.append(canonical)

    return sorted(set(norm_refs))


def validate_optional_test_field(
    fm: Mapping[str, Any],
    *,
    field: str,
    repo_root: Path,
    rel: str,
    prefix: str,
    errors: List[str],
    require_node_id: bool = False,
    require_negative_assertion: bool = False,
    ast_cache: Optional[Dict[Path, ast.Module]] = None,
) -> Optional[List[str]]:
    """Validate an optional frontmatter test list field (`verification_tests` or `negative_verification_tests`)."""
    if field not in fm or fm[field] is None:
        return None
    ok_list, raw_tests = collect_field(
        require_str_list,
        fm[field],
        field=field,
        source=rel,
        errors=errors,
        prefix=prefix,
        default=[],
    )
    if not ok_list:
        return []
    return validate_verification_test_refs(
        raw_tests,
        repo_root=repo_root,
        rel=rel,
        prefix=prefix,
        field=field,
        errors=errors,
        require_node_id=require_node_id,
        require_negative_assertion=require_negative_assertion,
        ast_cache=ast_cache,
    )
