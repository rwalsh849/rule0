"""Pure-stdlib AST anti-tautology, zero-assertion, and diff assertion-weakening checks (`DEC-013`).

Implements deterministic static and Git-diff test quality analysis for `rule0.test_audit`:
  1. `[TestNoAssertion]` — flags `test_*` functions/methods with zero effective assertions
     (resolving intra-module/intra-class/nested helpers transitively via AST and recognizing
     `unittest`, `pytest.raises`, `unittest.mock`, and imported assertion helpers).
  2. `[TestMockTautology]` — flags `test_*` functions/methods that construct/patch mocks and
     assert solely on direct mock calls or canned `return_value` / call metadata without
     exercising any non-mock system-under-test target.
  3. `[TestAssertionWeakened]` — compares `<merge-base>..working_tree` via Git + AST to catch
     deleted `test_*` functions/methods, newly added skip/xfail decorators or `skipTest` calls,
     reduced effective assertion counts, and exact-to-weak assertion downgrades.
  4. Structured JSON & `DEC-012`-compatible `attention_hotspots` export for `rule0 review-pack`.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
import difflib
import fnmatch
import io
import os
from pathlib import Path
import re
import subprocess
import tokenize
from typing import Any, Dict, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

from rule0._guard_ast import (
    BARE_RULE0_OK_RE as _BARE_RULE0_OK_RE,
    COMBINED_BARE_RULE0_OK_RE as _COMBINED_BARE_RULE0_OK_RE,
    COMBINED_LINTER_RULE0_OK_RE as _COMBINED_LINTER_RULE0_OK_RE,
    DIRECTIVE_RULE0_OK_RE as _DIRECTIVE_RULE0_OK_RE,
)
from rule0.config import DEFAULT_SKIP_DIRS, ProjectConfig
_LEADING_RULE_TAG_RE = re.compile(r"^\[([A-Za-z][A-Za-z0-9_]+)\]")

_EXTERNAL_HELPER_NAME_RE = re.compile(r"^(?:_?assert[A-Za-z0-9_]*|_?check_[A-Za-z0-9_]+|_?verify_[A-Za-z0-9_]+)$")
_ASSERT_ONLY_NAME_RE = re.compile(r"^_?assert[A-Za-z0-9_]*$")

_WEAK_UNITTEST_METHODS: frozenset[str] = frozenset({"assertIsNotNone", "failIfEqual"})
_STRONG_MOCK_ASSERT_METHODS: frozenset[str] = frozenset(
    {
        "assert_called_once",
        "assert_called_with",
        "assert_called_once_with",
        "assert_any_call",
        "assert_has_calls",
        "assert_not_called",
        "assert_awaited_once",
        "assert_awaited_with",
        "assert_awaited_once_with",
        "assert_any_await",
        "assert_has_awaits",
        "assert_not_awaited",
    }
)
_WEAK_MOCK_ASSERT_METHODS: frozenset[str] = frozenset({"assert_called", "assert_awaited"})
_MOCK_ADMIN_METHODS: frozenset[str] = frozenset(
    {"reset_mock", "configure_mock", "attach_mock", "_get_child_mock"}
)
_MOCK_CLASS_NAMES: frozenset[str] = frozenset(
    {
        "Mock",
        "MagicMock",
        "AsyncMock",
        "NonCallableMock",
        "NonCallableMagicMock",
        "PropertyMock",
        "create_autospec",
    }
)
_PYTEST_ASSERT_FUNCS: frozenset[str] = frozenset({"raises", "warns", "deprecated_call", "fail"})
_PYTEST_SKIP_FUNCS: frozenset[str] = frozenset({"skip", "xfail"})
_UNITTEST_SKIP_DECORATORS: frozenset[str] = frozenset({"skip", "skipIf", "skipUnless"})
_PYTEST_MARK_SKIP_NAMES: frozenset[str] = frozenset({"skip", "skipif", "xfail"})

_PURE_BUILTIN_CALLS: frozenset[str] = frozenset(  # rule0-ok: canonical Python builtin names for AST classification
    {
        "abs",
        "all",
        "any",
        "bool",
        "bytes",
        "callable",
        "chr",
        "dict",
        "dir",
        "divmod",
        "enumerate",
        "Exception",
        "filter",
        "float",
        "format",
        "frozenset",
        "getattr",
        "hasattr",
        "hash",
        "hex",
        "id",
        "int",
        "isinstance",
        "issubclass",
        "iter",
        "KeyError",
        "len",
        "list",
        "map",
        "max",
        "min",
        "next",
        "object",
        "oct",
        "ord",
        "OSError",
        "pow",
        "print",
        "range",
        "repr",
        "reversed",
        "round",
        "RuntimeError",
        "set",
        "setattr",
        "slice",
        "sorted",
        "str",
        "sum",
        "tuple",
        "type",
        "TypeError",
        "ValueError",
        "vars",
        "zip",
    }
)

_STDLIB_SCAFFOLD_CALLS: frozenset[str] = frozenset(  # rule0-ok: stdlib test-fixture scaffolding call names
    {
        "Path",
        "pathlib.Path",
        "PurePath",
        "PurePosixPath",
        "tempfile.TemporaryDirectory",
        "TemporaryDirectory",
        "tempfile.NamedTemporaryFile",
        "NamedTemporaryFile",
        "tempfile.mkdtemp",
        "mkdtemp",
        "io.StringIO",
        "StringIO",
        "io.BytesIO",
        "BytesIO",
        "contextlib.redirect_stdout",
        "redirect_stdout",
        "contextlib.redirect_stderr",
        "redirect_stderr",
        "json.dumps",
        "json.loads",
        "self.addCleanup",
        "self.subTest",
    }
)

_CONTAINER_VALUE_METHODS: frozenset[str] = frozenset(
    {
        "append",
        "clear",
        "copy",
        "count",
        "encode",
        "endswith",
        "extend",
        "find",
        "format",
        "get",
        "index",
        "items",
        "join",
        "keys",
        "lower",
        "lstrip",
        "pop",
        "replace",
        "rstrip",
        "sort",
        "split",
        "splitlines",
        "startswith",
        "strip",
        "update",
        "upper",
        "values",
    }
)


@dataclass(frozen=True)
class _CommentMap:
    valid_rule0_ok: Dict[int, str]
    bare_rule0_ok: Set[int]


@dataclass
class _ModuleImports:
    mock_mod_aliases: Set[str] = field(default_factory=lambda: {"unittest.mock"})
    mock_cls_aliases: Set[str] = field(default_factory=set)
    patch_fn_aliases: Set[str] = field(default_factory=set)
    pytest_mod_aliases: Set[str] = field(default_factory=lambda: {"pytest"})
    pytest_assert_fn_aliases: Set[str] = field(default_factory=set)
    pytest_skip_fn_aliases: Set[str] = field(default_factory=set)
    pytest_mark_aliases: Set[str] = field(default_factory=set)
    unittest_mod_aliases: Set[str] = field(default_factory=lambda: {"unittest"})
    unittest_skip_fn_aliases: Set[str] = field(default_factory=set)
    src_imported_symbols: Set[str] = field(default_factory=set)
    imported_symbol_modules: Dict[str, str] = field(default_factory=dict)


@dataclass
class _CallableSummary:
    key: Tuple[str, ...]
    node: ast.FunctionDef | ast.AsyncFunctionDef
    class_scope: Tuple[str, ...]
    direct_strong: int = 0
    direct_weak: int = 0
    callees: List[Tuple[str, ...]] = field(default_factory=list)
    non_scaffold_calls: Set[str] = field(default_factory=set)


@dataclass(frozen=True)
class _TestNodeMetrics:
    rel_posix: str
    qualname: str
    node_id: str
    fn_name: str
    lineno: int
    end_lineno: int
    effective_assertions: int
    strong_assertions: int
    weak_assertions: int
    skip_markers: Tuple[Tuple[int, str], ...]
    rule0_ok: Optional[Tuple[int, str]]
    has_bare_rule0_ok: bool
    called_targets: frozenset[str]
    mock_targets: Tuple[Tuple[int, str], ...]
    is_mock_tautology: bool


def summarize_rule_counts(messages: Sequence[str]) -> Dict[str, int]:
    """Extract deterministic `{RuleCode: count}` totals from `[RuleCode] ...` violation strings."""
    counts: Dict[str, int] = {}
    for msg in messages:
        m = _LEADING_RULE_TAG_RE.match(msg.strip())
        code = m.group(1) if m else "Unclassified"
        counts[code] = counts.get(code, 0) + 1
    return dict(sorted(counts.items()))


def _extract_comments(source: str) -> _CommentMap:
    valid: Dict[int, str] = {}
    bare: Set[int] = set()
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except tokenize.TokenError:
        tokens = []
    for tok in tokens:
        if tok.type != tokenize.COMMENT:
            continue
        lineno = tok.start[0]
        raw = tok.string.strip()
        m = _DIRECTIVE_RULE0_OK_RE.match(raw) or _COMBINED_LINTER_RULE0_OK_RE.match(raw)
        if m:
            valid[lineno] = m.group(1).strip()
        elif _BARE_RULE0_OK_RE.match(raw) or _COMBINED_BARE_RULE0_OK_RE.match(raw):
            bare.add(lineno)
    return _CommentMap(valid_rule0_ok=valid, bare_rule0_ok=bare)


def _dotted_name(expr: ast.AST) -> str:
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        parts: List[str] = [expr.attr]
        cur = expr.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
            return ".".join(reversed(parts))
    return ""


def _walk_executable_stmts(stmts: Sequence[ast.stmt]) -> Iterator[ast.AST]:
    """Yield AST nodes in `stmts` without descending into nested `def`/`class`/`lambda` bodies."""
    stack: List[ast.AST] = list(reversed(stmts))
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        yield cur
        children = list(ast.iter_child_nodes(cur))
        if children:
            stack.extend(reversed(children))


def _is_pytest_fixture(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in node.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(target, ast.Name) and target.id == "fixture":
            return True
        if isinstance(target, ast.Attribute) and target.attr == "fixture":
            return True
    return False


def _collect_module_imports(
    tree: ast.Module,
    *,
    src_root_packages: Set[str],
) -> _ModuleImports:
    imp = _ModuleImports()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.name
                bound = alias.asname or name.split(".", 1)[0]
                imp.imported_symbol_modules[bound] = name
                top_seg = name.split(".", 1)[0]
                if top_seg in src_root_packages:
                    imp.src_imported_symbols.add(bound)
                if name in ("unittest.mock", "mock"):
                    imp.mock_mod_aliases.add(alias.asname or name)
                elif name == "unittest" and alias.asname:
                    imp.unittest_mod_aliases.add(alias.asname)
                    imp.mock_mod_aliases.add(f"{alias.asname}.mock")
                elif name == "pytest" and alias.asname:
                    imp.pytest_mod_aliases.add(alias.asname)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            top_seg = mod.split(".", 1)[0] if mod else ""
            is_src_mod = (node.level == 0 and top_seg in src_root_packages)
            for alias in node.names:
                sym = alias.name
                if sym == "*":
                    continue
                bound = alias.asname or sym
                imp.imported_symbol_modules[bound] = f"{mod}.{sym}".strip(".") if mod else sym
                if is_src_mod:
                    imp.src_imported_symbols.add(bound)
                if node.level == 0 and mod == "unittest" and sym == "mock":
                    imp.mock_mod_aliases.add(bound)
                elif node.level == 0 and mod in ("unittest.mock", "mock"):
                    if sym in _MOCK_CLASS_NAMES:
                        imp.mock_cls_aliases.add(bound)
                    elif sym == "patch":
                        imp.patch_fn_aliases.add(bound)
                elif node.level == 0 and mod == "unittest":
                    if sym in _UNITTEST_SKIP_DECORATORS:
                        imp.unittest_skip_fn_aliases.add(bound)
                elif node.level == 0 and mod == "pytest":
                    if sym in _PYTEST_ASSERT_FUNCS:
                        imp.pytest_assert_fn_aliases.add(bound)
                    elif sym in _PYTEST_SKIP_FUNCS:
                        imp.pytest_skip_fn_aliases.add(bound)
                    elif sym == "mark":
                        imp.pytest_mark_aliases.add(bound)
    return imp


def _is_none_constant(expr: ast.AST) -> bool:
    return isinstance(expr, ast.Constant) and expr.value is None


def _is_strong_bool_expr(expr: ast.AST) -> bool:
    """Return True if boolean expression `expr` performs an exact/relational/membership/predicate check."""
    if isinstance(expr, ast.Constant) and expr.value is False:
        return True
    if isinstance(expr, ast.Compare):
        left = expr.left
        for op, comp in zip(expr.ops, expr.comparators):
            if isinstance(op, (ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.In, ast.NotIn, ast.Is)):
                return True
            if isinstance(op, ast.IsNot) and not (_is_none_constant(comp) or _is_none_constant(left)):
                return True
            left = comp
        return False
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
        inner = expr.operand
        if (
            isinstance(inner, ast.Compare)
            and len(inner.ops) == 1
            and isinstance(inner.ops[0], ast.Is)
            and (_is_none_constant(inner.comparators[0]) or _is_none_constant(inner.left))
        ):
            return False
        return True
    if isinstance(expr, ast.BoolOp):
        return any(_is_strong_bool_expr(v) for v in expr.values)
    if isinstance(expr, ast.Call):
        fn = expr.func
        if isinstance(fn, ast.Name):
            if fn.id == "bool":
                return False
            if fn.id in ("isinstance", "issubclass", "callable", "hasattr"):
                return True
            if fn.id in ("any", "all") and expr.args:
                arg0 = expr.args[0]
                if isinstance(arg0, (ast.GeneratorExp, ast.ListComp, ast.SetComp)):
                    return _is_strong_bool_expr(arg0.elt)
                return _is_strong_bool_expr(arg0)
        elif isinstance(fn, ast.Attribute):
            if fn.attr in (
                "startswith",
                "endswith",
                "is_file",
                "is_dir",
                "exists",
                "is_symlink",
                "match",
                "fullmatch",
                "search",
            ):
                return True
    return False


def _classify_direct_call_assertion(
    call: ast.Call,
    imp: _ModuleImports,
) -> Optional[str]:
    """Return `'strong'`, `'weak'`, or `None` if `call` is a built-in unittest/pytest/mock assertion."""
    fn = call.func
    dotted = _dotted_name(fn)

    # 1. Mock assertion methods on any receiver (`m.assert_called_once_with(...)`, etc.)
    if isinstance(fn, ast.Attribute):
        if fn.attr in _STRONG_MOCK_ASSERT_METHODS:
            return "strong"
        if fn.attr in _WEAK_MOCK_ASSERT_METHODS:
            return "weak"

    # 2. `self.assert*` / `self.fail*` / `unittest.TestCase.assert*`
    if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) and fn.value.id == "self":
        attr = fn.attr
        if attr == "fail" or attr.startswith(("failIf", "failUnless")):
            return "strong" if attr not in _WEAK_UNITTEST_METHODS else "weak"
        if attr.startswith("assert") and not attr.startswith("assert_"):
            if attr in _WEAK_UNITTEST_METHODS:
                return "weak"
            if attr in ("assertTrue", "failUnless"):
                if call.args and _is_strong_bool_expr(call.args[0]):
                    return "strong"
                return "weak"
            return "strong"

    # 3. `pytest.raises` / `pytest.warns` / `pytest.fail`
    if "." in dotted:
        mod_part, attr_part = dotted.rsplit(".", 1)
        if mod_part in imp.pytest_mod_aliases and attr_part in _PYTEST_ASSERT_FUNCS:
            return "strong"
        if mod_part.endswith(".TestCase") and attr_part.startswith("assertRaises"):
            return "strong"
    elif isinstance(fn, ast.Name) and fn.id in imp.pytest_assert_fn_aliases:
        return "strong"

    return None


def _is_external_assertion_helper_call(
    call: ast.Call,
    imp: _ModuleImports,
) -> bool:
    """Return True if `call` invokes an imported/inherited assertion helper (never a `strict_src_dirs` SUT fn)."""
    fn = call.func
    if isinstance(fn, ast.Name):
        name = fn.id
        if _ASSERT_ONLY_NAME_RE.match(name):
            return True
        if _EXTERNAL_HELPER_NAME_RE.match(name) and name not in imp.src_imported_symbols:
            return True
        return False

    if isinstance(fn, ast.Attribute):
        attr = fn.attr
        if isinstance(fn.value, ast.Name) and fn.value.id == "self":
            return bool(_EXTERNAL_HELPER_NAME_RE.match(attr))
        if _ASSERT_ONLY_NAME_RE.match(attr):
            return True
        root_name = _dotted_name(fn.value).split(".", 1)[0]
        if _EXTERNAL_HELPER_NAME_RE.match(attr) and root_name and root_name not in imp.src_imported_symbols:
            return True
    return False


def _detect_decorator_skip(dec: ast.expr, imp: _ModuleImports) -> Optional[str]:
    target = dec.func if isinstance(dec, ast.Call) else dec
    dotted = _dotted_name(target)
    if isinstance(target, ast.Name) and target.id in imp.unittest_skip_fn_aliases:
        return f"@{target.id}"
    if "." in dotted:
        prefix, leaf = dotted.rsplit(".", 1)
        if prefix in imp.unittest_mod_aliases and leaf in _UNITTEST_SKIP_DECORATORS:
            return f"@{dotted}"
        if leaf in _PYTEST_MARK_SKIP_NAMES:
            if prefix in imp.pytest_mark_aliases:
                return f"@{dotted}"
            if "." in prefix:
                mod_part, mark_part = prefix.rsplit(".", 1)
                if mod_part in imp.pytest_mod_aliases and mark_part == "mark":
                    return f"@{dotted}"
    return None


def _detect_body_skip_call(call: ast.Call, imp: _ModuleImports) -> Optional[str]:
    fn = call.func
    dotted = _dotted_name(fn)
    if isinstance(fn, ast.Attribute) and fn.attr == "skipTest":
        if isinstance(fn.value, ast.Name) and (fn.value.id == "self" or fn.value.id in imp.unittest_mod_aliases):
            return f"{fn.value.id}.skipTest"
        if dotted.endswith(".TestCase.skipTest"):
            return dotted
    if "." in dotted:
        prefix, leaf = dotted.rsplit(".", 1)
        if prefix in imp.pytest_mod_aliases and leaf in _PYTEST_SKIP_FUNCS:
            return dotted
    elif isinstance(fn, ast.Name) and fn.id in imp.pytest_skip_fn_aliases:
        return fn.id
    return None


def _is_mock_constructor_call(call: ast.Call, imp: _ModuleImports) -> bool:
    fn = call.func
    dotted = _dotted_name(fn)
    if isinstance(fn, ast.Name) and fn.id in imp.mock_cls_aliases:
        return True
    if "." in dotted:
        prefix, leaf = dotted.rsplit(".", 1)
        if prefix in imp.mock_mod_aliases and leaf in _MOCK_CLASS_NAMES:
            return True
    return False


def _extract_patch_call_info(
    call: ast.Call,
    imp: _ModuleImports,
) -> Optional[Tuple[str, Optional[str], bool]]:
    """If `call` is `patch(...)` / `patch.object(...)` / `patch.dict(...)` / `patch.multiple(...)`,
    return `(patch_kind, target_label, injects_mock_arg)`.
    """
    fn = call.func
    dotted = _dotted_name(fn)
    patch_kind: Optional[str] = None
    if isinstance(fn, ast.Name) and fn.id in imp.patch_fn_aliases:
        patch_kind = "patch"
    elif "." in dotted:
        prefix, leaf = dotted.rsplit(".", 1)
        if prefix in imp.mock_mod_aliases and leaf == "patch":
            patch_kind = "patch"
        elif leaf in ("object", "dict", "multiple"):
            if prefix in imp.patch_fn_aliases:
                patch_kind = f"patch.{leaf}"
            elif "." in prefix:
                mod_p, p_word = prefix.rsplit(".", 1)
                if mod_p in imp.mock_mod_aliases and p_word == "patch":
                    patch_kind = f"patch.{leaf}"

    if patch_kind is None:
        return None

    has_new_kw = any(kw.arg == "new" for kw in call.keywords)
    target_label: Optional[str] = None
    injects_arg = False

    if patch_kind == "patch":
        if call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
            target_label = call.args[0].value.strip()
        elif hasattr(ast, "unparse") and call.args:
            target_label = ast.unparse(call.args[0])
        injects_arg = (not has_new_kw) and len(call.args) < 2
    elif patch_kind == "patch.object":
        if len(call.args) >= 2:
            obj_txt = _dotted_name(call.args[0]) or (ast.unparse(call.args[0]) if hasattr(ast, "unparse") else "<obj>")
            attr_node = call.args[1]
            attr_txt = (
                attr_node.value
                if isinstance(attr_node, ast.Constant) and isinstance(attr_node.value, str)
                else (ast.unparse(attr_node) if hasattr(ast, "unparse") else "<attr>")
            )
            target_label = f"{obj_txt}.{attr_txt}"
        injects_arg = (not has_new_kw) and len(call.args) < 3
    elif patch_kind == "patch.multiple":
        if call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
            target_label = f"{call.args[0].value}.*"
    elif patch_kind == "patch.dict":
        if call.args and hasattr(ast, "unparse"):
            target_label = f"dict:{ast.unparse(call.args[0])}"

    return patch_kind, target_label, injects_arg


def _patched_callable_aliases(
    target_label: str,
    imp: _ModuleImports,
) -> Set[str]:
    """Return local call expressions (e.g. `charge` or `billing.charge`) matching `target_label`."""
    aliases: Set[str] = {target_label}
    if "." not in target_label:
        return aliases
    mod_prefix, leaf_sym = target_label.rsplit(".", 1)
    # Match `mod_alias.leaf_sym` if `mod_alias` was imported as `mod_prefix` (or suffix after `src.`)
    for local_sym, full_mod in imp.imported_symbol_modules.items():
        if full_mod == target_label or (
            full_mod.endswith(f".{leaf_sym}") and mod_prefix.endswith(full_mod[: -(len(leaf_sym) + 1)])
        ):
            aliases.add(local_sym)
        elif full_mod == mod_prefix or mod_prefix.endswith(f".{full_mod}") or full_mod.endswith(f".{mod_prefix}"):
            aliases.add(f"{local_sym}.{leaf_sym}")
    return aliases


def _collect_assigned_names(target: ast.AST) -> List[str]:
    names: List[str] = []
    if isinstance(target, ast.Name):
        names.append(target.id)
    elif (
        isinstance(target, ast.Attribute)
        and isinstance(target.value, ast.Name)
        and target.value.id == "self"
    ):
        names.append(f"self.{target.attr}")
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            names.extend(_collect_assigned_names(elt))
    elif isinstance(target, ast.Starred):
        names.extend(_collect_assigned_names(target.value))
    return names


def _root_identifier(expr: ast.AST) -> Optional[str]:
    dotted = _dotted_name(expr)
    if dotted.startswith("self."):
        parts = dotted.split(".")
        if len(parts) >= 2:
            return f"self.{parts[1]}"
    cur: ast.AST = expr
    while True:
        if isinstance(cur, ast.Name):
            return cur.id
        if isinstance(cur, ast.Attribute):
            if isinstance(cur.value, ast.Name) and cur.value.id == "self":
                return f"self.{cur.attr}"
            cur = cur.value
        elif isinstance(cur, ast.Subscript):
            cur = cur.value
        elif isinstance(cur, ast.Call):
            cur = cur.func
        else:
            return None


def _analyze_mock_usage_in_test(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
    *,
    class_decorators: Sequence[ast.expr],
    is_method: bool,
    imp: _ModuleImports,
    helper_has_real_call: Mapping[Tuple[str, ...], bool],
    resolve_callee_fn: Any,
    owner_key: Tuple[str, ...],
    class_scope: Tuple[str, ...],
) -> Tuple[Tuple[Tuple[int, str], ...], bool]:
    """Return `(mock_targets, is_mock_tautology)` for a single `test_*` node."""
    mock_targets: List[Tuple[int, str]] = []
    bound_mocks: Set[str] = set()
    patched_callables: Set[str] = set()
    patcher_vars: Set[str] = set()

    injected_decorators: List[ast.Call] = []
    for dec in (*class_decorators, *fn_node.decorator_list):
        if not isinstance(dec, ast.Call):
            continue
        pinfo = _extract_patch_call_info(dec, imp)
        if pinfo is None:
            continue
        pkind, tlabel, injects = pinfo
        if tlabel:
            mock_targets.append((dec.lineno, tlabel))
            if pkind in ("patch", "patch.object"):
                patched_callables.update(_patched_callable_aliases(tlabel, imp))
        if injects and dec in fn_node.decorator_list:
            injected_decorators.append(dec)

    if injected_decorators:
        pos_args = list(fn_node.args.posonlyargs) + list(fn_node.args.args)
        start_idx = 1 if (is_method and pos_args and pos_args[0].arg in ("self", "cls")) else 0
        for arg in pos_args[start_idx : start_idx + len(injected_decorators)]:
            bound_mocks.add(arg.arg)

    # First pass over `with` items and assignments in execution order to bind mock vars
    for node in _walk_executable_stmts(fn_node.body):
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if isinstance(item.context_expr, ast.Call):
                    pinfo = _extract_patch_call_info(item.context_expr, imp)
                    if pinfo is not None:
                        pkind, tlabel, _inj = pinfo
                        if tlabel:
                            mock_targets.append((item.context_expr.lineno, tlabel))
                            if pkind in ("patch", "patch.object"):
                                patched_callables.update(_patched_callable_aliases(tlabel, imp))
                        if pkind in ("patch", "patch.object") and isinstance(item.optional_vars, ast.Name):
                            bound_mocks.add(item.optional_vars.id)
        elif isinstance(node, ast.Call) and _is_mock_constructor_call(node, imp):
            label = _dotted_name(node.func) or "Mock"
            mock_targets.append((node.lineno, label))

    # Track patcher assignments (`p = patch(...)` -> `m = p.start()`) and direct `m = MagicMock(...)`
    for node in _walk_executable_stmts(fn_node.body):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            val = node.value
            if val is None:
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            assigned = [n for t in targets for n in _collect_assigned_names(t)]
            if isinstance(val, ast.Call):
                if _is_mock_constructor_call(val, imp):
                    bound_mocks.update(assigned)
                else:
                    pinfo = _extract_patch_call_info(val, imp)
                    if pinfo is not None and pinfo[0] in ("patch", "patch.object"):
                        patcher_vars.update(assigned)
                    elif (
                        isinstance(val.func, ast.Attribute)
                        and val.func.attr == "start"
                        and isinstance(val.func.value, ast.Name)
                        and val.func.value.id in patcher_vars
                    ):
                        bound_mocks.update(assigned)

    dedup_targets: List[Tuple[int, str]] = []
    seen_mt: Set[Tuple[int, str]] = set()
    for item_mt in mock_targets:
        if item_mt not in seen_mt:
            seen_mt.add(item_mt)
            dedup_targets.append(item_mt)

    if not bound_mocks and not patched_callables:
        return tuple(dedup_targets), False

    mock_only_vars: Set[str] = set(bound_mocks)
    has_real_sut_call = False
    direct_mock_invoked = False

    def _is_mock_call(call: ast.Call) -> Optional[str]:
        """Classify `call` as `'mock_setup'`, `'mock_assert'`, `'mock_invoke'`, `'assertion'`,
        `'scaffold'`, or `None` (meaning a real non-mock target call).
        """
        if _is_mock_constructor_call(call, imp):
            return "mock_setup"
        if _extract_patch_call_info(call, imp) is not None:
            return "mock_setup"
        fn = call.func
        dotted = _dotted_name(fn)
        if isinstance(fn, ast.Attribute) and fn.attr in ("start", "stop"):
            if isinstance(fn.value, ast.Name) and fn.value.id in patcher_vars:
                return "mock_setup"
        if dotted.endswith("patch.stopall"):
            return "mock_setup"

        # Calls on a bound mock or mock-echo variable
        root_id = _root_identifier(fn)
        if root_id is not None and root_id in bound_mocks:
            if isinstance(fn, ast.Attribute):
                if (
                    fn.attr in _STRONG_MOCK_ASSERT_METHODS
                    or fn.attr in _WEAK_MOCK_ASSERT_METHODS
                    or fn.attr in _MOCK_ADMIN_METHODS
                ):
                    return "mock_assert"
            return "mock_invoke"

        if dotted and dotted in patched_callables:
            return "mock_invoke"

        if (
            isinstance(fn, ast.Attribute)
            and fn.attr in _CONTAINER_VALUE_METHODS
            and (
                (root_id is not None and root_id in mock_only_vars)
                or isinstance(fn.value, (ast.Constant, ast.List, ast.Dict, ast.Set, ast.Tuple))
            )
        ):
            return "scaffold"

        if _classify_direct_call_assertion(call, imp) is not None:
            return "assertion"
        if _detect_body_skip_call(call, imp) is not None:
            return "scaffold"

        if isinstance(fn, ast.Name) and fn.id in _PURE_BUILTIN_CALLS:
            return "scaffold"
        if dotted in _STDLIB_SCAFFOLD_CALLS:
            return "scaffold"

        # Intra-module helper call: check whether the helper itself makes a real SUT call
        callee_key = resolve_callee_fn(call, owner_key, class_scope)
        if callee_key is not None:
            if helper_has_real_call.get(callee_key, False):
                return None
            return "assertion"
        if _is_external_assertion_helper_call(call, imp):
            return "assertion"

        return None

    def _expr_is_mock_only(expr: ast.AST) -> bool:
        if isinstance(expr, ast.Call):
            ck = _is_mock_call(expr)
            if ck is None:
                return False
            if ck in ("mock_invoke", "mock_assert", "mock_setup"):
                return all(_expr_is_mock_only(a) for a in expr.args) and all(
                    _expr_is_mock_only(kw.value) for kw in expr.keywords
                )
            return (
                _expr_is_mock_only(expr.func)
                and all(_expr_is_mock_only(a) for a in expr.args)
                and all(_expr_is_mock_only(kw.value) for kw in expr.keywords)
            )
        if isinstance(expr, ast.Attribute):
            dotted_attr = _dotted_name(expr)
            if dotted_attr and dotted_attr in patched_callables:
                return True
            rid = _root_identifier(expr)
            if rid is not None and rid in mock_only_vars:
                return True
            return _expr_is_mock_only(expr.value)
        if isinstance(expr, ast.Name) and isinstance(expr.ctx, ast.Load):
            name = expr.id
            if (
                name in mock_only_vars
                or name in patched_callables
                or name in _PURE_BUILTIN_CALLS
                or name in imp.mock_cls_aliases
                or name in imp.patch_fn_aliases
                or name in ("self", "cls", "True", "False", "None")
                or name in imp.mock_mod_aliases
                or name in imp.pytest_mod_aliases
                or name in imp.unittest_mod_aliases
                or name in ("tempfile", "pathlib", "io", "contextlib", "json")
            ):
                return True
            return False
        return all(_expr_is_mock_only(child) for child in ast.iter_child_nodes(expr))

    # Propagate `mock_only_vars` across assignments & evaluate all calls in body
    for node in _walk_executable_stmts(fn_node.body):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            val = node.value
            if val is None:
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            assigned = [n for t in targets for n in _collect_assigned_names(t)]
            if _expr_is_mock_only(val):
                mock_only_vars.update(assigned)
            else:
                for a in assigned:
                    if a not in bound_mocks:
                        mock_only_vars.discard(a)

    for node in _walk_executable_stmts(fn_node.body):
        if isinstance(node, ast.Call):
            ck = _is_mock_call(node)
            if ck == "mock_invoke":
                direct_mock_invoked = True
            elif ck is None:
                has_real_sut_call = True

    if has_real_sut_call:
        return tuple(dedup_targets), False

    def _expr_touches_mock(expr: ast.AST) -> bool:
        for sub in ast.walk(expr):
            if isinstance(sub, ast.Call):
                if _is_mock_call(sub) in ("mock_invoke", "mock_assert", "mock_setup"):
                    return True
            elif isinstance(sub, ast.Attribute):
                rid = _root_identifier(sub)
                if rid is not None and rid in mock_only_vars:
                    return True
            elif isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load):
                if sub.id in mock_only_vars or sub.id in patched_callables:
                    return True
        return False

    # Verify that every assertion in the test checks only mock-derived data / mock metadata
    assertion_checked = 0
    assertion_touches_mock = False
    for node in _walk_executable_stmts(fn_node.body):
        if isinstance(node, ast.Assert):
            assertion_checked += 1
            if not _expr_is_mock_only(node.test):
                return tuple(dedup_targets), False
            if _expr_touches_mock(node.test):
                assertion_touches_mock = True
        elif isinstance(node, ast.Call):
            kind = _classify_direct_call_assertion(node, imp)
            if kind is not None:
                assertion_checked += 1
                fn = node.func
                if isinstance(fn, ast.Attribute) and (
                    fn.attr in _STRONG_MOCK_ASSERT_METHODS or fn.attr in _WEAK_MOCK_ASSERT_METHODS
                ):
                    root_id = _root_identifier(fn.value)
                    if root_id not in mock_only_vars:
                        return tuple(dedup_targets), False
                    assertion_touches_mock = True
                else:
                    # For `self.assert*(arg0, arg1, msg=...)`, inspect value args (up to 2 for binary, 1 for unary)
                    attr_name = fn.attr if isinstance(fn, ast.Attribute) else ""
                    if attr_name.startswith("assertRaises") or (
                        _dotted_name(fn).endswith(".raises") or (isinstance(fn, ast.Name) and fn.id == "raises")
                    ):
                        check_exprs = list(node.args[1:]) + [
                            kw.value for kw in node.keywords if kw.arg not in ("msg", "match")
                        ]
                    elif attr_name in (
                        "assertTrue",
                        "assertFalse",
                        "assertIsNone",
                        "assertIsNotNone",
                    ):
                        check_exprs = list(node.args[:1])
                    else:
                        check_exprs = list(node.args[:2])
                    if any(not _expr_is_mock_only(e) for e in check_exprs):
                        return tuple(dedup_targets), False
                    if any(_expr_touches_mock(e) for e in check_exprs):
                        assertion_touches_mock = True

    if assertion_checked == 0:
        # Zero-assertion tests are owned by `[TestNoAssertion]`
        return tuple(dedup_targets), False

    is_tautology = direct_mock_invoked or assertion_touches_mock
    return tuple(dedup_targets), is_tautology


def _discover_src_root_packages(
    repo_root: Path,
    strict_src_dirs: Sequence[str],
    scan_dirs: Sequence[str],
    test_dirs: Sequence[str],
) -> Set[str]:
    test_set = {d.replace("\\", "/").strip("/") for d in test_dirs if d.strip()}
    pkgs: Set[str] = set()
    for raw_dir in (*strict_src_dirs, *scan_dirs):
        norm = raw_dir.replace("\\", "/").strip("/")
        if not norm or norm in test_set:
            continue
        top = norm.split("/", 1)[0]
        pkgs.add(top)
        cand = (repo_root / norm).resolve()
        if cand.is_dir():
            if (cand / "__init__.py").is_file():
                pkgs.add(cand.name)
                cur = cand.parent
                root_res = repo_root.resolve()
                while cur != root_res and (cur / "__init__.py").is_file():
                    pkgs.add(cur.name)
                    cur = cur.parent
            for child in cand.iterdir():
                if child.is_dir() and (child / "__init__.py").is_file():
                    pkgs.add(child.name)
                elif child.is_file() and child.suffix == ".py" and child.stem != "__init__":
                    pkgs.add(child.stem)
    return pkgs


def _analyze_module_ast(
    source: str,
    rel_posix: str,
    *,
    src_root_packages: Set[str],
) -> Tuple[List[_TestNodeMetrics], _CommentMap]:
    tree = ast.parse(source, filename=rel_posix)
    comments = _extract_comments(source)
    imp = _collect_module_imports(tree, src_root_packages=src_root_packages)

    # 1. Index all module-level functions, class methods (with base-class map), and nested defs
    callables: Dict[Tuple[str, ...], _CallableSummary] = {}
    class_bases: Dict[Tuple[str, ...], List[str]] = {}
    class_skip_decorators: Dict[Tuple[str, ...], List[Tuple[int, str]]] = {}
    class_raw_decorators: Dict[Tuple[str, ...], List[ast.expr]] = {}
    test_keys: List[Tuple[str, ...]] = []

    def _index_nested_functions(owner_key: Tuple[str, ...], class_scope: Tuple[str, ...], stmts: Sequence[ast.stmt]) -> None:
        stack: List[ast.AST] = list(reversed(stmts))
        while stack:
            cur = stack.pop()
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
                nkey = (*owner_key, cur.name)
                callables[nkey] = _CallableSummary(key=nkey, node=cur, class_scope=class_scope)
                _index_nested_functions(nkey, class_scope, cur.body)
                continue
            if isinstance(cur, (ast.ClassDef, ast.Lambda)):
                continue
            children = list(ast.iter_child_nodes(cur))
            if children:
                stack.extend(reversed(children))

    def _index_scope(
        stmts: Sequence[ast.stmt],
        class_scope: Tuple[str, ...],
        inherited_skips: Sequence[Tuple[int, str]],
        inherited_decs: Sequence[ast.expr],
    ) -> None:
        for stmt in stmts:
            if isinstance(stmt, ast.ClassDef):
                cscope = (*class_scope, stmt.name)
                bases = [b.id for b in stmt.bases if isinstance(b, ast.Name)]
                class_bases[cscope] = bases
                c_skips = list(inherited_skips)
                for dec in stmt.decorator_list:
                    sk = _detect_decorator_skip(dec, imp)
                    if sk is not None:
                        c_skips.append((dec.lineno, sk))
                class_skip_decorators[cscope] = c_skips
                c_decs = [*inherited_decs, *stmt.decorator_list]
                class_raw_decorators[cscope] = c_decs
                _index_scope(stmt.body, cscope, c_skips, c_decs)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fkey = (*class_scope, stmt.name)
                callables[fkey] = _CallableSummary(key=fkey, node=stmt, class_scope=class_scope)
                _index_nested_functions(fkey, class_scope, stmt.body)
                if stmt.name.startswith("test_") and not _is_pytest_fixture(stmt):
                    test_keys.append(fkey)

    _index_scope(tree.body, (), (), ())

    def _resolve_method_on_class(cscope: Tuple[str, ...], method_name: str, visited: Set[Tuple[str, ...]]) -> Optional[Tuple[str, ...]]:
        if cscope in visited:
            return None
        visited.add(cscope)
        direct = (*cscope, method_name)
        if direct in callables:
            return direct
        parent_prefix = cscope[:-1]
        for base_name in class_bases.get(cscope, ()):
            for cand_scope in ((*parent_prefix, base_name), (base_name,)):
                if cand_scope in class_bases or (*cand_scope, method_name) in callables:
                    hit = _resolve_method_on_class(cand_scope, method_name, visited)
                    if hit is not None:
                        return hit
        return None

    def _resolve_callee(
        call: ast.Call,
        owner_key: Tuple[str, ...],
        class_scope: Tuple[str, ...],
    ) -> Optional[Tuple[str, ...]]:
        fn = call.func
        if isinstance(fn, ast.Name):
            # Check enclosing nested scopes innermost-first, then module scope
            cur_prefix = owner_key
            while len(cur_prefix) > len(class_scope):
                cand = (*cur_prefix, fn.id)
                if cand in callables:
                    return cand
                cur_prefix = cur_prefix[:-1]
            mod_cand = (fn.id,)
            if mod_cand in callables:
                return mod_cand
        elif isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
            if fn.value.id in ("self", "cls") and class_scope:
                return _resolve_method_on_class(class_scope, fn.attr, set())
            cls_cand = (fn.value.id, fn.attr)
            if cls_cand in callables:
                return cls_cand
        return None

    # 2. Populate direct assertions, intra-module callees, and non-scaffold called targets
    for key, summary in callables.items():
        for sub in _walk_executable_stmts(summary.node.body):
            if isinstance(sub, ast.Assert):
                if _is_strong_bool_expr(sub.test):
                    summary.direct_strong += 1
                else:
                    summary.direct_weak += 1
            elif isinstance(sub, ast.Call):
                direct_kind = _classify_direct_call_assertion(sub, imp)
                if direct_kind == "strong":
                    summary.direct_strong += 1
                    continue
                if direct_kind == "weak":
                    summary.direct_weak += 1
                    continue

                callee = _resolve_callee(sub, key, summary.class_scope)
                if callee is not None:
                    summary.callees.append(callee)
                    continue

                if _is_external_assertion_helper_call(sub, imp):
                    summary.direct_strong += 1
                    continue

                # Record non-assertion, non-scaffold call target names (for rename similarity & SUT detection)
                if _is_mock_constructor_call(sub, imp) or _extract_patch_call_info(sub, imp) is not None:
                    continue
                if _detect_body_skip_call(sub, imp) is not None:
                    continue
                dotted = _dotted_name(sub.func)
                if isinstance(sub.func, ast.Name) and sub.func.id in _PURE_BUILTIN_CALLS:
                    continue
                if dotted in _STDLIB_SCAFFOLD_CALLS:
                    continue
                call_sym = (
                    dotted
                    or (sub.func.attr if isinstance(sub.func, ast.Attribute) else "<call>")
                )
                summary.non_scaffold_calls.add(call_sym)

    # 3. Cycle-safe transitive assertion & SUT-call resolution
    memo_counts: Dict[Tuple[str, ...], Tuple[int, int]] = {}
    memo_targets: Dict[Tuple[str, ...], frozenset[str]] = {}

    def _transitive_counts(key: Tuple[str, ...], active: Set[Tuple[str, ...]]) -> Tuple[int, int]:
        if key in memo_counts:
            return memo_counts[key]
        if key in active:
            return (0, 0)
        summary = callables[key]
        next_active = active | {key}
        strong = summary.direct_strong
        weak = summary.direct_weak
        for callee in summary.callees:
            cs, cw = _transitive_counts(callee, next_active)
            strong += cs
            weak += cw
        if key not in active:
            memo_counts[key] = (strong, weak)
        return (strong, weak)

    def _transitive_targets(key: Tuple[str, ...], active: Set[Tuple[str, ...]]) -> frozenset[str]:
        if key in memo_targets:
            return memo_targets[key]
        if key in active:
            return frozenset()
        summary = callables[key]
        next_active = active | {key}
        acc: Set[str] = set(summary.non_scaffold_calls)
        for callee in summary.callees:
            acc.update(_transitive_targets(callee, next_active))
        res = frozenset(acc)
        if key not in active:
            memo_targets[key] = res
        return res

    helper_has_real_call: Dict[Tuple[str, ...], bool] = {
        key: len(_transitive_targets(key, set())) > 0 for key in callables
    }

    # 4. Build `_TestNodeMetrics` for each discovered `test_*` function/method
    results: List[_TestNodeMetrics] = []
    for tkey in test_keys:
        summary = callables[tkey]
        fn_node = summary.node
        cscope = summary.class_scope
        qualname = ".".join(tkey)
        node_id = f"{rel_posix}::{'::'.join(tkey)}"
        strong, weak = _transitive_counts(tkey, set())
        targets = _transitive_targets(tkey, set())

        # Determine line span covering preceding comment line, decorators, header, and body
        first_line = min([fn_node.lineno, *(d.lineno for d in fn_node.decorator_list)])
        end_line = getattr(fn_node, "end_lineno", fn_node.lineno) or fn_node.lineno

        rule0_ok_hit: Optional[Tuple[int, str]] = None
        for ln in range(max(1, first_line - 1), end_line + 1):
            if ln in comments.valid_rule0_ok:
                rule0_ok_hit = (ln, comments.valid_rule0_ok[ln])
                break
        has_bare = any(ln in comments.bare_rule0_ok for ln in range(max(1, first_line - 1), end_line + 1))

        # Collect skip decorators (class + function) and body skip calls
        skips: List[Tuple[int, str]] = list(class_skip_decorators.get(cscope, ()))
        for dec in fn_node.decorator_list:
            sk = _detect_decorator_skip(dec, imp)
            if sk is not None:
                skips.append((dec.lineno, sk))
        for sub in _walk_executable_stmts(fn_node.body):
            if isinstance(sub, ast.Call):
                bsk = _detect_body_skip_call(sub, imp)
                if bsk is not None:
                    skips.append((sub.lineno, bsk))

        mock_targets, is_tautology = _analyze_mock_usage_in_test(
            fn_node,
            class_decorators=class_raw_decorators.get(cscope, ()),
            is_method=bool(cscope),
            imp=imp,
            helper_has_real_call=helper_has_real_call,
            resolve_callee_fn=_resolve_callee,
            owner_key=tkey,
            class_scope=cscope,
        )

        results.append(
            _TestNodeMetrics(
                rel_posix=rel_posix,
                qualname=qualname,
                node_id=node_id,
                fn_name=fn_node.name,
                lineno=fn_node.lineno,
                end_lineno=end_line,
                effective_assertions=strong + weak,
                strong_assertions=strong,
                weak_assertions=weak,
                skip_markers=tuple(skips),
                rule0_ok=rule0_ok_hit,
                has_bare_rule0_ok=has_bare,
                called_targets=targets,
                mock_targets=mock_targets,
                is_mock_tautology=is_tautology,
            )
        )

    return results, comments


def _iter_test_py_files(
    root: Path,
    test_dirs: Sequence[str],
    skip_dirs: Sequence[str],
) -> List[Tuple[Path, str]]:
    eff_skip = set(skip_dirs)
    discovered: List[Tuple[Path, str]] = []
    seen_rels: Set[str] = set()
    for rel_dir in test_dirs:
        base = (root / rel_dir).resolve()
        if not base.is_dir():
            raise FileNotFoundError(f"Test directory does not exist: {base}")
        for cur_root, dirs, files in os.walk(base):
            cur_dir = Path(cur_root)
            dirs[:] = sorted(d for d in dirs if d not in eff_skip and not (cur_dir / d).is_symlink())
            for fname in sorted(files):
                if not fname.endswith(".py"):
                    continue
                fp = cur_dir / fname
                if fp.is_symlink():
                    continue
                rel = fp.relative_to(root).as_posix()
                if rel not in seen_rels:
                    seen_rels.add(rel)
                    discovered.append((fp, rel))
    return discovered


def audit_test_quality_static(
    repo_root: Path,
    *,
    test_dirs: Sequence[str] = ("tests",),
    skip_dirs: Sequence[str] = DEFAULT_SKIP_DIRS,
    strict_src_dirs: Sequence[str] = ("src",),
    scan_dirs: Sequence[str] = ("src", "scripts"),
    check_no_assertions: bool = True,
    check_mock_tautology: bool = True,
) -> Dict[str, Any]:
    """Run static AST `[TestNoAssertion]`, `[TestMockTautology]`, and hotspot extraction across `test_dirs`."""
    root = Path(repo_root).resolve()
    src_pkgs = _discover_src_root_packages(root, strict_src_dirs, scan_dirs, test_dirs)
    files = _iter_test_py_files(root, test_dirs, skip_dirs)

    violations: List[str] = []
    no_assertion_records: List[Dict[str, Any]] = []
    mock_tautology_records: List[Dict[str, Any]] = []
    rule0_ok_exemptions: List[Dict[str, Any]] = []
    skipped_tests: List[Dict[str, Any]] = []
    mock_targets: List[Dict[str, Any]] = []
    attention_hotspots: List[Dict[str, Any]] = []
    total_tests = 0

    for fp, rel in files:
        try:
            source = fp.read_text(encoding="utf-8-sig", errors="replace")
            metrics_list, comments = _analyze_module_ast(source, rel, src_root_packages=src_pkgs)
        except (OSError, SyntaxError) as exc:
            violations.append(f"[TestAuditParseError] {rel}: {exc}")
            continue

        # Record all valid `# rule0-ok: <reason>` comments in the test file (linking enclosing test symbol if any)
        line_to_symbol: Dict[int, str] = {}
        for tm in metrics_list:
            for ln in range(max(1, tm.lineno - 1), tm.end_lineno + 1):
                line_to_symbol.setdefault(ln, tm.qualname)
        for ln, reason in sorted(comments.valid_rule0_ok.items()):
            sym = line_to_symbol.get(ln)
            rule0_ok_exemptions.append(
                {"path": rel, "line": ln, "symbol": sym, "reason": reason, "scope": "static"}
            )
            attention_hotspots.append(
                {
                    "kind": "rule0_ok_exemption",
                    "path": rel,
                    "line": ln,
                    "symbol": sym,
                    "detail": f"# rule0-ok: {reason}",
                }
            )

        for tm in metrics_list:
            total_tests += 1
            if tm.skip_markers:
                markers = [m for _ln, m in tm.skip_markers]
                first_skip_ln = tm.skip_markers[0][0]
                skipped_tests.append(
                    {
                        "path": rel,
                        "line": first_skip_ln,
                        "symbol": tm.qualname,
                        "node_id": tm.node_id,
                        "markers": markers,
                        "scope": "static",
                    }
                )
                attention_hotspots.append(
                    {
                        "kind": "test_skipped",
                        "path": rel,
                        "line": first_skip_ln,
                        "symbol": tm.qualname,
                        "detail": f"Skipped via {', '.join(markers)}",
                    }
                )

            for mt_ln, mt_label in tm.mock_targets:
                mock_targets.append(
                    {"path": rel, "line": mt_ln, "symbol": tm.qualname, "target": mt_label}
                )
                attention_hotspots.append(
                    {
                        "kind": "mock_target",
                        "path": rel,
                        "line": mt_ln,
                        "symbol": tm.qualname,
                        "detail": f"Mocks `{mt_label}`",
                    }
                )

            bare_note = " (bare `# rule0-ok` missing `: <reason>` rejected)" if tm.has_bare_rule0_ok else ""

            if check_no_assertions and tm.effective_assertions == 0 and tm.rule0_ok is None:
                msg = (
                    f"[TestNoAssertion] {rel}:{tm.lineno} `{tm.qualname}` contains 0 effective assertions"
                    f"{bare_note}"
                )
                violations.append(msg)
                no_assertion_records.append(
                    {
                        "rule": "TestNoAssertion",
                        "path": rel,
                        "line": tm.lineno,
                        "symbol": tm.qualname,
                        "node_id": tm.node_id,
                        "message": msg,
                    }
                )

            if check_mock_tautology and tm.is_mock_tautology and tm.rule0_ok is None:
                mt_labels = [lbl for _ln, lbl in tm.mock_targets]
                msg = (
                    f"[TestMockTautology] {rel}:{tm.lineno} `{tm.qualname}` invokes/asserts only mock state "
                    f"({', '.join(mt_labels) or 'mock'}) without calling any real system-under-test target"
                    f"{bare_note}"
                )
                violations.append(msg)
                mock_tautology_records.append(
                    {
                        "rule": "TestMockTautology",
                        "path": rel,
                        "line": tm.lineno,
                        "symbol": tm.qualname,
                        "node_id": tm.node_id,
                        "mock_targets": mt_labels,
                        "message": msg,
                    }
                )

    return {
        "ok": len(violations) == 0,
        "violations": violations,
        "no_assertion_violations": no_assertion_records,
        "mock_tautology_violations": mock_tautology_records,
        "counts_by_rule": summarize_rule_counts(violations),
        "tests_scanned": total_tests,
        "hotspots": {
            "rule0_ok_exemptions": rule0_ok_exemptions,
            "skipped_tests": skipped_tests,
            "mock_targets": mock_targets,
            "attention_hotspots": attention_hotspots,
        },
    }


def run_git(root: Path, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            ["git", "-C", str(root), "-c", "core.quotepath=false", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15.0,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError(f"Git command failed ({' '.join(args[:2])}): {exc}") from exc


def resolve_git_merge_base(root: Path, base_ref: str) -> str:
    clean_ref = str(base_ref or "").strip()
    if not clean_ref or clean_ref.startswith("-"):
        raise ValueError(f"Invalid --base-ref value: {base_ref!r}")
    verify = run_git(root, ["rev-parse", "--verify", f"{clean_ref}^{{commit}}"])
    if verify.returncode != 0:
        detail = (verify.stderr or verify.stdout or "unknown ref").strip()
        raise ValueError(f"Cannot resolve --base-ref {clean_ref!r}: {detail}")
    mb = run_git(root, ["merge-base", clean_ref, "HEAD"])
    if mb.returncode != 0 or not mb.stdout.strip():
        detail = (mb.stderr or mb.stdout or "no common ancestor").strip()
        raise ValueError(f"Cannot compute git merge-base between {clean_ref!r} and HEAD: {detail}")
    return mb.stdout.strip()


def _git_show_blob(root: Path, rev: str, rel_posix: str) -> Optional[str]:
    proc = run_git(root, ["show", f"{rev}:{rel_posix}"])
    if proc.returncode != 0:
        return None
    return proc.stdout


def _is_under_test_dirs(rel_posix: str, norm_test_dirs: Sequence[str], skip_dirs: Set[str]) -> bool:
    if not rel_posix.endswith(".py"):
        return False
    parts = [p for p in rel_posix.split("/") if p]
    if any(p in skip_dirs for p in parts[:-1]):
        return False
    return any(td == "." or rel_posix == td or rel_posix.startswith(f"{td}/") for td in norm_test_dirs)


def audit_test_diff(
    repo_root: Path,
    *,
    base_ref: str,
    test_dirs: Sequence[str] = ("tests",),
    skip_dirs: Sequence[str] = DEFAULT_SKIP_DIRS,
    strict_src_dirs: Sequence[str] = ("src",),
    scan_dirs: Sequence[str] = ("src", "scripts"),
    allow_test_deletion: bool = False,
) -> Dict[str, Any]:
    """Compare test ASTs between `git merge-base <base_ref> HEAD` and the working tree (`DEC-013`)."""
    root = Path(repo_root).resolve()
    merge_base = resolve_git_merge_base(root, base_ref)
    eff_skip = set(skip_dirs)
    norm_test_dirs = [d.replace("\\", "/").strip("/") or "." for d in test_dirs if str(d).strip()]
    if not norm_test_dirs:
        raise ValueError("test_dirs must contain at least one directory")

    # Collect baseline test files under `test_dirs` at `merge_base`
    ls_proc = run_git(root, ["ls-tree", "-r", "--name-only", merge_base, "--", *norm_test_dirs])
    if ls_proc.returncode != 0:
        detail = (ls_proc.stderr or ls_proc.stdout or "").strip()
        raise ValueError(f"git ls-tree failed at {merge_base[:12]}: {detail}")
    base_files = {
        ln.strip().replace("\\", "/")
        for ln in ls_proc.stdout.splitlines()
        if ln.strip() and _is_under_test_dirs(ln.strip().replace("\\", "/"), norm_test_dirs, eff_skip)
    }

    # Verify configured `test_dirs` exist on disk (unless they existed at `merge_base` and were deleted)
    cur_disk_files: Dict[str, Path] = {}
    for td in norm_test_dirs:
        td_path = (root / td).resolve()
        if not td_path.is_dir():
            had_in_base = any(bf == td or bf.startswith(f"{td}/") for bf in base_files)
            if not had_in_base:
                raise FileNotFoundError(f"Test directory does not exist: {td_path}")
            continue
        for cur_root, dirs, files in os.walk(td_path):
            cur_dir = Path(cur_root)
            dirs[:] = sorted(d for d in dirs if d not in eff_skip and not (cur_dir / d).is_symlink())
            for fname in sorted(files):
                if not fname.endswith(".py"):
                    continue
                fp = cur_dir / fname
                if fp.is_symlink():
                    continue
                rel = fp.relative_to(root).as_posix()
                cur_disk_files[rel] = fp

    # Narrow analysis strictly to files changed, added, or deleted relative to `merge_base`
    diff_proc = run_git(root, ["diff", "--name-only", "--no-renames", merge_base, "--", *norm_test_dirs])
    if diff_proc.returncode != 0:
        detail = (diff_proc.stderr or diff_proc.stdout or "").strip()
        raise ValueError(f"git diff failed against {merge_base[:12]}: {detail}")
    tracked_changed = {
        ln.strip().replace("\\", "/")
        for ln in diff_proc.stdout.splitlines()
        if ln.strip() and _is_under_test_dirs(ln.strip().replace("\\", "/"), norm_test_dirs, eff_skip)
    }
    untracked_added = set(cur_disk_files.keys()) - base_files
    deleted_files = base_files - set(cur_disk_files.keys())
    candidate_rels = sorted(tracked_changed | untracked_added | deleted_files)

    src_pkgs = _discover_src_root_packages(root, strict_src_dirs, scan_dirs, test_dirs)

    old_tests_by_key: Dict[Tuple[str, str], _TestNodeMetrics] = {}
    new_tests_by_key: Dict[Tuple[str, str], _TestNodeMetrics] = {}
    file_added_rule0_ok: Dict[str, List[Tuple[int, str, Optional[str]]]] = {}
    added_rule0_ok_hotspots: List[Dict[str, Any]] = []
    diff_mock_targets: List[Dict[str, Any]] = []
    attention_hotspots: List[Dict[str, Any]] = []

    for rel in candidate_rels:
        old_src = _git_show_blob(root, merge_base, rel) if rel in base_files else None
        new_fp = cur_disk_files.get(rel)
        new_src: Optional[str] = None
        if new_fp is not None:
            try:
                new_src = new_fp.read_text(encoding="utf-8-sig", errors="replace")
            except OSError as exc:
                raise ValueError(f"Failed reading {rel}: {exc}") from exc

        if old_src == new_src:
            continue

        old_metrics: List[_TestNodeMetrics] = []
        old_comments = _CommentMap(valid_rule0_ok={}, bare_rule0_ok=set())
        if old_src is not None:
            try:
                old_metrics, old_comments = _analyze_module_ast(old_src, rel, src_root_packages=src_pkgs)
            except SyntaxError as exc:
                raise ValueError(
                    f"[TestAuditParseError] SyntaxError in {merge_base[:12]}:{rel}:{exc.lineno}: {exc.msg}"
                ) from exc
            for tm in old_metrics:
                old_tests_by_key[(rel, tm.qualname)] = tm

        new_metrics: List[_TestNodeMetrics] = []
        new_comments = _CommentMap(valid_rule0_ok={}, bare_rule0_ok=set())
        if new_src is not None:
            try:
                new_metrics, new_comments = _analyze_module_ast(new_src, rel, src_root_packages=src_pkgs)
            except SyntaxError as exc:
                raise ValueError(
                    f"[TestAuditParseError] SyntaxError in {rel}:{exc.lineno}: {exc.msg}"
                ) from exc
            for tm in new_metrics:
                new_tests_by_key[(rel, tm.qualname)] = tm

        # Detect newly added `# rule0-ok: <reason>` lines in `new_src` vs `old_src`
        old_lines = old_src.splitlines() if old_src is not None else []
        new_lines = new_src.splitlines() if new_src is not None else []
        added_line_numbers: Set[int] = set()
        matcher = difflib.SequenceMatcher(a=old_lines, b=new_lines, autojunk=False)
        for tag, _i1, _i2, j1, j2 in matcher.get_opcodes():
            if tag in ("insert", "replace"):
                for j_idx in range(j1, j2):
                    added_line_numbers.add(j_idx + 1)

        line_to_sym: Dict[int, str] = {}
        for tm in new_metrics:
            for ln in range(max(1, tm.lineno - 1), tm.end_lineno + 1):
                line_to_sym.setdefault(ln, tm.qualname)

        old_reasons_multiset: Dict[str, int] = {}
        for r in old_comments.valid_rule0_ok.values():
            old_reasons_multiset[r] = old_reasons_multiset.get(r, 0) + 1

        file_new_ok: List[Tuple[int, str, Optional[str]]] = []
        for ln, reason in sorted(new_comments.valid_rule0_ok.items()):
            if ln in added_line_numbers:
                sym = line_to_sym.get(ln)
                file_new_ok.append((ln, reason, sym))
                added_rule0_ok_hotspots.append(
                    {"path": rel, "line": ln, "symbol": sym, "reason": reason, "scope": "diff_added"}
                )
                attention_hotspots.append(
                    {
                        "kind": "rule0_ok_exemption",
                        "path": rel,
                        "line": ln,
                        "symbol": sym,
                        "detail": f"Added `# rule0-ok: {reason}`",
                    }
                )
        file_added_rule0_ok[rel] = file_new_ok

        # Record mock targets in newly added or modified test functions
        old_mt_set = {(tm.qualname, lbl) for tm in old_metrics for _ln, lbl in tm.mock_targets}
        for tm in new_metrics:
            for mt_ln, mt_lbl in tm.mock_targets:
                if (tm.qualname, mt_lbl) not in old_mt_set or (rel, tm.qualname) not in old_tests_by_key:
                    diff_mock_targets.append(
                        {"path": rel, "line": mt_ln, "symbol": tm.qualname, "target": mt_lbl}
                    )
                    attention_hotspots.append(
                        {
                            "kind": "mock_target",
                            "path": rel,
                            "line": mt_ln,
                            "symbol": tm.qualname,
                            "detail": f"Mocks `{mt_lbl}`",
                        }
                    )

    violations: List[str] = []
    weakened_records: List[Dict[str, Any]] = []
    deleted_test_hotspots: List[Dict[str, Any]] = []
    newly_skipped_hotspots: List[Dict[str, Any]] = []
    assertion_deltas: List[Dict[str, Any]] = []

    missing_keys = sorted(set(old_tests_by_key.keys()) - set(new_tests_by_key.keys()))
    added_keys = sorted(set(new_tests_by_key.keys()) - set(old_tests_by_key.keys()))
    unmatched_added: Set[Tuple[str, str]] = set(added_keys)

    # Match moved / renamed tests (1-to-1) that preserve >= effective & strong assertions and add no skips
    paired_renames: Dict[Tuple[str, str], Tuple[str, str]] = {}
    # Pass 1: exact `fn_name` move across classes or files
    for mkey in missing_keys:
        old_tm = old_tests_by_key[mkey]
        for akey in sorted(unmatched_added):
            new_tm = new_tests_by_key[akey]
            if (
                new_tm.fn_name == old_tm.fn_name
                and new_tm.effective_assertions >= old_tm.effective_assertions
                and new_tm.strong_assertions >= old_tm.strong_assertions
                and (bool(old_tm.skip_markers) or not new_tm.skip_markers)
            ):
                paired_renames[mkey] = akey
                unmatched_added.remove(akey)
                break

    # Pass 2: explicit rename sharing at least one non-scaffold called target and >= assertion strength
    for mkey in missing_keys:
        if mkey in paired_renames:
            continue
        old_tm = old_tests_by_key[mkey]
        if not old_tm.called_targets:
            continue
        for akey in sorted(unmatched_added):
            new_tm = new_tests_by_key[akey]
            if (
                bool(old_tm.called_targets & new_tm.called_targets)
                and new_tm.effective_assertions >= old_tm.effective_assertions
                and new_tm.strong_assertions >= old_tm.strong_assertions
                and (bool(old_tm.skip_markers) or not new_tm.skip_markers)
            ):
                paired_renames[mkey] = akey
                unmatched_added.remove(akey)
                break

    # (a) Check deleted tests not matched by move/rename
    for mkey in missing_keys:
        if mkey in paired_renames:
            continue
        old_tm = old_tests_by_key[mkey]
        rel = old_tm.rel_posix
        # Allow file-level newly added `# rule0-ok: <reason>` (unattached to another remaining test, or naming the deleted test)
        file_exempt = any(
            (sym is None or old_tm.fn_name in reason or old_tm.qualname in reason)
            for _ln, reason, sym in file_added_rule0_ok.get(rel, ())
        )
        is_exempted = bool(allow_test_deletion or file_exempt)
        deleted_test_hotspots.append(
            {
                "path": rel,
                "line": old_tm.lineno,
                "symbol": old_tm.qualname,
                "node_id": old_tm.node_id,
                "prior_assertions": old_tm.effective_assertions,
                "exempted": is_exempted,
            }
        )
        attention_hotspots.append(
            {
                "kind": "test_deleted",
                "path": rel,
                "line": old_tm.lineno,
                "symbol": old_tm.qualname,
                "detail": (
                    f"Deleted `{old_tm.qualname}` (had {old_tm.effective_assertions} assertion(s))"
                    + (" [exempted]" if is_exempted else "")
                ),
            }
        )
        assertion_deltas.append(
            {
                "path": rel,
                "line": old_tm.lineno,
                "symbol": old_tm.qualname,
                "node_id": old_tm.node_id,
                "before_count": old_tm.effective_assertions,
                "after_count": 0,
                "delta": -old_tm.effective_assertions,
                "before_strong": old_tm.strong_assertions,
                "after_strong": 0,
            }
        )
        if not is_exempted:
            msg = (
                f"[TestAssertionWeakened] {rel}:{old_tm.lineno} deleted existing test `{old_tm.qualname}` "
                f"(had {old_tm.effective_assertions} effective assertion(s) at {base_ref})"
            )
            violations.append(msg)
            weakened_records.append(
                {
                    "rule": "TestAssertionWeakened",
                    "subkind": "deleted",
                    "path": rel,
                    "line": old_tm.lineno,
                    "symbol": old_tm.qualname,
                    "node_id": old_tm.node_id,
                    "before_assertions": old_tm.effective_assertions,
                    "after_assertions": 0,
                    "message": msg,
                }
            )

    # (b) Check newly added skips on brand-new tests in the diff
    for akey in sorted(added_keys):
        new_tm = new_tests_by_key[akey]
        if akey not in paired_renames.values():
            if new_tm.effective_assertions > 0:
                assertion_deltas.append(
                    {
                        "path": new_tm.rel_posix,
                        "line": new_tm.lineno,
                        "symbol": new_tm.qualname,
                        "node_id": new_tm.node_id,
                        "before_count": 0,
                        "after_count": new_tm.effective_assertions,
                        "delta": new_tm.effective_assertions,
                        "before_strong": 0,
                        "after_strong": new_tm.strong_assertions,
                    }
                )
        if new_tm.skip_markers:
            markers = [m for _ln, m in new_tm.skip_markers]
            first_ln = new_tm.skip_markers[0][0]
            newly_skipped_hotspots.append(
                {
                    "path": new_tm.rel_posix,
                    "line": first_ln,
                    "symbol": new_tm.qualname,
                    "node_id": new_tm.node_id,
                    "markers": markers,
                    "scope": "diff_added",
                }
            )
            attention_hotspots.append(
                {
                    "kind": "test_skipped",
                    "path": new_tm.rel_posix,
                    "line": first_ln,
                    "symbol": new_tm.qualname,
                    "detail": f"Added skip `{', '.join(markers)}` on `{new_tm.qualname}`",
                }
            )
            if new_tm.rule0_ok is None:
                bare_note = (
                    " (bare `# rule0-ok` missing `: <reason>` rejected)" if new_tm.has_bare_rule0_ok else ""
                )
                msg = (
                    f"[TestAssertionWeakened] {new_tm.rel_posix}:{first_ln} `{new_tm.qualname}` newly adds skip "
                    f"({', '.join(markers)}){bare_note}"
                )
                violations.append(msg)
                weakened_records.append(
                    {
                        "rule": "TestAssertionWeakened",
                        "subkind": "skipped",
                        "path": new_tm.rel_posix,
                        "line": first_ln,
                        "symbol": new_tm.qualname,
                        "node_id": new_tm.node_id,
                        "before_assertions": 0,
                        "after_assertions": new_tm.effective_assertions,
                        "message": msg,
                    }
                )

    # (b, c, d) Compare existing tests present at both `merge_base` and current tree
    shared_keys = sorted(set(old_tests_by_key.keys()) & set(new_tests_by_key.keys()))
    for skey in shared_keys:
        old_tm = old_tests_by_key[skey]
        new_tm = new_tests_by_key[skey]
        rel = new_tm.rel_posix
        bare_note = " (bare `# rule0-ok` missing `: <reason>` rejected)" if new_tm.has_bare_rule0_ok else ""

        if (
            new_tm.effective_assertions != old_tm.effective_assertions
            or new_tm.strong_assertions != old_tm.strong_assertions
        ):
            assertion_deltas.append(
                {
                    "path": rel,
                    "line": new_tm.lineno,
                    "symbol": new_tm.qualname,
                    "node_id": new_tm.node_id,
                    "before_count": old_tm.effective_assertions,
                    "after_count": new_tm.effective_assertions,
                    "delta": new_tm.effective_assertions - old_tm.effective_assertions,
                    "before_strong": old_tm.strong_assertions,
                    "after_strong": new_tm.strong_assertions,
                }
            )

        # (b) Newly added skip decorator or skipTest call on existing test
        old_skip_names = {m for _ln, m in old_tm.skip_markers}
        added_skips = [(ln, m) for ln, m in new_tm.skip_markers if m not in old_skip_names]
        if not added_skips and len(new_tm.skip_markers) > len(old_tm.skip_markers):
            added_skips = list(new_tm.skip_markers[len(old_tm.skip_markers) :])
        if added_skips:
            markers = [m for _ln, m in added_skips]
            first_ln = added_skips[0][0]
            newly_skipped_hotspots.append(
                {
                    "path": rel,
                    "line": first_ln,
                    "symbol": new_tm.qualname,
                    "node_id": new_tm.node_id,
                    "markers": markers,
                    "scope": "diff_added",
                }
            )
            attention_hotspots.append(
                {
                    "kind": "test_skipped",
                    "path": rel,
                    "line": first_ln,
                    "symbol": new_tm.qualname,
                    "detail": f"Added skip `{', '.join(markers)}` on `{new_tm.qualname}`",
                }
            )
            if new_tm.rule0_ok is None:
                msg = (
                    f"[TestAssertionWeakened] {rel}:{first_ln} `{new_tm.qualname}` newly adds skip "
                    f"({', '.join(markers)}){bare_note}"
                )
                violations.append(msg)
                weakened_records.append(
                    {
                        "rule": "TestAssertionWeakened",
                        "subkind": "skipped",
                        "path": rel,
                        "line": first_ln,
                        "symbol": new_tm.qualname,
                        "node_id": new_tm.node_id,
                        "before_assertions": old_tm.effective_assertions,
                        "after_assertions": new_tm.effective_assertions,
                        "message": msg,
                    }
                )

        # (c) Effective assertion count strictly reduced
        if new_tm.effective_assertions < old_tm.effective_assertions:
            detail = (
                f"Assertion count reduced from {old_tm.effective_assertions} to {new_tm.effective_assertions} "
                f"in `{new_tm.qualname}`"
            )
            attention_hotspots.append(
                {
                    "kind": "test_assertion_weakened",
                    "path": rel,
                    "line": new_tm.lineno,
                    "symbol": new_tm.qualname,
                    "detail": detail,
                }
            )
            if new_tm.rule0_ok is None:
                msg = (
                    f"[TestAssertionWeakened] {rel}:{new_tm.lineno} `{new_tm.qualname}` reduced effective "
                    f"assertions from {old_tm.effective_assertions} to {new_tm.effective_assertions}{bare_note}"
                )
                violations.append(msg)
                weakened_records.append(
                    {
                        "rule": "TestAssertionWeakened",
                        "subkind": "count_reduced",
                        "path": rel,
                        "line": new_tm.lineno,
                        "symbol": new_tm.qualname,
                        "node_id": new_tm.node_id,
                        "before_assertions": old_tm.effective_assertions,
                        "after_assertions": new_tm.effective_assertions,
                        "message": msg,
                    }
                )

        # (d) Exact equality/exception assertion downgraded to weak truthiness/non-None check
        elif new_tm.strong_assertions < old_tm.strong_assertions and new_tm.weak_assertions > old_tm.weak_assertions:
            detail = (
                f"Strong assertions downgraded from {old_tm.strong_assertions} to {new_tm.strong_assertions} "
                f"(weak {old_tm.weak_assertions} -> {new_tm.weak_assertions}) in `{new_tm.qualname}`"
            )
            attention_hotspots.append(
                {
                    "kind": "test_assertion_weakened",
                    "path": rel,
                    "line": new_tm.lineno,
                    "symbol": new_tm.qualname,
                    "detail": detail,
                }
            )
            if new_tm.rule0_ok is None:
                msg = (
                    f"[TestAssertionWeakened] {rel}:{new_tm.lineno} `{new_tm.qualname}` downgraded strong "
                    f"assertions ({old_tm.strong_assertions} -> {new_tm.strong_assertions}) to weak "
                    f"truthiness/non-None check(s) ({old_tm.weak_assertions} -> {new_tm.weak_assertions})"
                    f"{bare_note}"
                )
                violations.append(msg)
                weakened_records.append(
                    {
                        "rule": "TestAssertionWeakened",
                        "subkind": "strength_downgraded",
                        "path": rel,
                        "line": new_tm.lineno,
                        "symbol": new_tm.qualname,
                        "node_id": new_tm.node_id,
                        "before_assertions": old_tm.effective_assertions,
                        "after_assertions": new_tm.effective_assertions,
                        "message": msg,
                    }
                )

    return {
        "ok": len(violations) == 0,
        "base_ref": base_ref,
        "merge_base": merge_base,
        "violations": violations,
        "assertion_weakened_violations": weakened_records,
        "counts_by_rule": summarize_rule_counts(violations),
        "hotspots": {
            "added_rule0_ok_exemptions": added_rule0_ok_hotspots,
            "deleted_tests": deleted_test_hotspots,
            "skipped_tests": newly_skipped_hotspots,
            "mock_targets": diff_mock_targets,
            "assertion_deltas": assertion_deltas,
            "attention_hotspots": attention_hotspots,
        },
    }


_CODE_DIFF_TEST_EXTS: frozenset[str] = frozenset(
    {
        ".py",
        ".ts",
        ".tsx",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".rs",
        ".go",
        ".java",
        ".kt",
        ".cs",
        ".cpp",
        ".cc",
        ".c",
        ".h",
        ".hpp",
        ".rb",
        ".swift",
        ".sh",
    }
)
_TEST_FILENAME_RE = re.compile(
    r"(?:^|/)tests?/|test_[^/]+\.py$|_test\.(?:py|ts|tsx|js|rs|go)$|\.(?:test|spec)\.(?:ts|tsx|js|jsx)$",
    re.IGNORECASE,
)
_CODE_DIFF_RULE0_OK_RE = re.compile(r"(?:#|//)\s*rule0-ok\s*:\s*\S+", re.IGNORECASE)


def _strip_dot_slash(raw: str) -> str:
    s = str(raw or "").strip().replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s


def _line_has_comment_rule0_ok(line: str, *, is_python: bool) -> bool:
    """Return True only when a real comment (not a string literal) contains `# rule0-ok: <reason>` or `// rule0-ok: <reason>`."""
    if is_python:
        try:
            for tok in tokenize.generate_tokens(io.StringIO(line).readline):
                if tok.type == tokenize.COMMENT and _DIRECTIVE_RULE0_OK_RE.search(tok.string):
                    return True
            return False
        except tokenize.TokenError:
            # Partial single diff line (e.g., multiline string/paren): only accept trailing `# rule0-ok:` outside quotes
            pass
    # Strip quoted strings before scanning for `# rule0-ok:` or `// rule0-ok:`
    stripped = re.sub(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|`(?:\\.|[^`\\])*`", "", line)
    return bool(_CODE_DIFF_RULE0_OK_RE.search(stripped))


def _match_exempt_glob(rel_posix: str, pattern: str) -> bool:
    norm_rel = _strip_dot_slash(rel_posix)
    norm_pat = _strip_dot_slash(pattern)
    if not norm_pat:
        return False
    if fnmatch.fnmatchcase(norm_rel, norm_pat):
        return True
    if norm_pat.startswith("**/") and fnmatch.fnmatchcase(norm_rel, norm_pat[3:]):
        return True
    if norm_pat.endswith("/**"):
        pref = norm_pat[:-3].rstrip("/")
        if norm_rel == pref or norm_rel.startswith(pref + "/"):
            return True
    return False


def _is_under_dir_list(rel_posix: str, dirs: Sequence[str]) -> bool:
    norm_rel = _strip_dot_slash(rel_posix)
    for raw_d in dirs:
        clean = _strip_dot_slash(raw_d).rstrip("/")
        if not clean:
            continue
        if clean == "." or norm_rel == clean or norm_rel.startswith(clean + "/"):
            return True
    return False


def _file_has_code_diff_rule0_ok(
    root: Path,
    rel_posix: str,
    *,
    base_ref: Optional[str],
    staged: bool,
) -> bool:
    """Return True if a modified/added code file carries a real `# rule0-ok: <reason>` or `// rule0-ok: <reason>` comment."""
    is_py = rel_posix.lower().endswith(".py")
    if staged:
        diff_args = ["diff", "--cached", "-U0", "--", rel_posix]
    elif base_ref:
        diff_args = ["diff", "-U0", base_ref, "--", rel_posix]
    else:
        diff_args = ["diff", "-U0", "HEAD", "--", rel_posix]
    proc = run_git(root, diff_args)
    if proc.returncode == 0 and proc.stdout:
        for line in proc.stdout.splitlines():
            if line.startswith("+") and not line.startswith("+++"):
                if _line_has_comment_rule0_ok(line[1:], is_python=is_py):
                    return True

    # Also check top 5 lines of the file (staged blob when staged=True; confined non-symlink disk file otherwise)
    head_lines: List[str] = []
    if staged:
        blob = run_git(root, ["show", f":{rel_posix}"])
        if blob.returncode == 0 and blob.stdout:
            head_lines = blob.stdout.splitlines()[:5]
    else:
        raw_fp = root / rel_posix
        if not raw_fp.is_symlink():
            try:
                resolved = raw_fp.resolve()
                if resolved.is_relative_to(root) and resolved.is_file():
                    head_lines = resolved.read_text(encoding="utf-8", errors="replace").splitlines()[:5]
            except OSError:
                head_lines = []
    if any(_line_has_comment_rule0_ok(ln, is_python=is_py) for ln in head_lines):
        return True
    return False


def find_untested_code_diff_files(
    repo_root: Path,
    cfg: ProjectConfig,
    *,
    base_ref: Optional[str] = None,
    staged: bool = False,
    diff_entries: Optional[Sequence[Tuple[str, Optional[str], str]]] = None,
) -> Tuple[List[str], List[str]]:
    """Return `(untested_code_files, diff_test_files)` for governed code changes lacking test updates."""
    root = Path(repo_root).resolve()
    skip_dirs = set(cfg.rule0.skip_dirs)
    test_dirs = cfg.test_audit.test_dirs
    code_dirs = tuple(dict.fromkeys([*cfg.rule0.scan_dirs, *cfg.rule0.strict_src_dirs]))
    exempt_globs = cfg.test_audit.code_diff_test_exempt_globs
    spec_dir_clean = _strip_dot_slash(cfg.spec.spec_dir or "spec").rstrip("/")

    eff_base: Optional[str] = base_ref
    if not staged and base_ref:
        eff_base = resolve_git_merge_base(root, base_ref)

    touched_paths: List[str] = []
    if diff_entries is not None:
        for status, _old_p, new_p in diff_entries:
            if str(status or "").upper().startswith("D"):
                continue
            rel = _strip_dot_slash(new_p)
            if rel:
                touched_paths.append(rel)
    else:
        if staged:
            cmd = ["diff", "--cached", "--name-only", "--diff-filter=ACMR"]
        elif eff_base:
            cmd = ["diff", "--name-only", "--diff-filter=ACMR", eff_base]
        else:
            cmd = ["diff", "--name-only", "--diff-filter=ACMR", "HEAD"]
        proc = run_git(root, cmd)
        if proc.returncode != 0:
            raise RuntimeError(f"git {' '.join(cmd)} failed: {(proc.stderr or proc.stdout).strip()}")
        for ln in proc.stdout.splitlines():
            rel = _strip_dot_slash(ln)
            if rel:
                touched_paths.append(rel)
        if not staged:
            untr = run_git(root, ["ls-files", "--others", "--exclude-standard"])
            if untr.returncode != 0:
                raise RuntimeError(f"git ls-files failed: {(untr.stderr or untr.stdout).strip()}")
            for ln in untr.stdout.splitlines():
                rel = _strip_dot_slash(ln)
                if rel:
                    touched_paths.append(rel)

    dedup_paths = sorted(set(touched_paths))
    diff_test_files: List[str] = []
    governed_code_files: List[str] = []

    for rel in dedup_paths:
        parts = Path(rel).parts
        if any(part in skip_dirs for part in parts[:-1]):
            continue
        is_test = _is_under_dir_list(rel, test_dirs) or bool(_TEST_FILENAME_RE.search(rel))
        if is_test:
            diff_test_files.append(rel)
            continue
        if spec_dir_clean and (rel == spec_dir_clean or rel.startswith(spec_dir_clean + "/")):
            continue
        if Path(rel).suffix.lower() not in _CODE_DIFF_TEST_EXTS:
            continue
        if not _is_under_dir_list(rel, code_dirs):
            continue
        if any(_match_exempt_glob(rel, pat) for pat in exempt_globs):
            continue
        if _file_has_code_diff_rule0_ok(root, rel, base_ref=eff_base, staged=staged):
            continue
        governed_code_files.append(rel)

    if diff_test_files:
        return [], diff_test_files
    return governed_code_files, []


def audit_code_diff_requires_tests(
    repo_root: Path,
    cfg: ProjectConfig,
    *,
    base_ref: Optional[str] = None,
    staged: bool = False,
    diff_entries: Optional[Sequence[Tuple[str, Optional[str], str]]] = None,
) -> List[str]:
    """Fail closed when `test_audit.code_diff_test_policy == 'enforce'` and code diffs lack test updates."""
    if cfg.test_audit.code_diff_test_policy != "enforce":
        return []
    untested, _tests = find_untested_code_diff_files(
        repo_root,
        cfg,
        base_ref=base_ref,
        staged=staged,
        diff_entries=diff_entries,
    )
    if not untested:
        return []
    listed = ", ".join(untested[:5])
    suffix = f" (+{len(untested) - 5} more)" if len(untested) > 5 else ""
    return [
        f"[Diff MissingTests] Governed code file(s) changed without accompanying test updates ({listed}{suffix}) — "
        "add/update a fast unit/smoke/invariant test (or annotate a pure formatting/constant refactor with "
        "'# rule0-ok: <reason>' / '// rule0-ok: <reason>')."
    ]
