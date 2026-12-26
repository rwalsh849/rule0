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
import io
import os
from pathlib import Path
import re
import tokenize
from typing import Any, Dict, Iterator, List, Optional, Sequence, Set, Tuple

from rule0._guard_ast import (
    BARE_RULE0_OK_RE as _BARE_RULE0_OK_RE,
    COMBINED_BARE_RULE0_OK_RE as _COMBINED_BARE_RULE0_OK_RE,
    COMBINED_LINTER_RULE0_OK_RE as _COMBINED_LINTER_RULE0_OK_RE,
    DIRECTIVE_RULE0_OK_RE as _DIRECTIVE_RULE0_OK_RE,
)
from rule0.config import DEFAULT_SKIP_DIRS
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



# Public helper aliases for sibling guard modules (#288)
CONTAINER_VALUE_METHODS = _CONTAINER_VALUE_METHODS
CommentMap = _CommentMap
MOCK_ADMIN_METHODS = _MOCK_ADMIN_METHODS
MOCK_CLASS_NAMES = _MOCK_CLASS_NAMES
ModuleImports = _ModuleImports
PURE_BUILTIN_CALLS = _PURE_BUILTIN_CALLS
STDLIB_SCAFFOLD_CALLS = _STDLIB_SCAFFOLD_CALLS
STRONG_MOCK_ASSERT_METHODS = _STRONG_MOCK_ASSERT_METHODS
TestNodeMetrics = _TestNodeMetrics
WEAK_MOCK_ASSERT_METHODS = _WEAK_MOCK_ASSERT_METHODS
analyze_module_ast = _analyze_module_ast
classify_direct_call_assertion = _classify_direct_call_assertion
detect_body_skip_call = _detect_body_skip_call
discover_src_root_packages = _discover_src_root_packages
dotted_name = _dotted_name
is_external_assertion_helper_call = _is_external_assertion_helper_call
walk_executable_stmts = _walk_executable_stmts


from rule0._guard_test_mocks import (  # noqa: E402
    analyze_mock_usage_in_test as _analyze_mock_usage_in_test,
    extract_patch_call_info as _extract_patch_call_info,
    is_mock_constructor_call as _is_mock_constructor_call,
)
from rule0._guard_test_diff import (  # noqa: E402
    audit_code_diff_requires_tests as audit_code_diff_requires_tests,
    audit_test_diff as audit_test_diff,
    find_untested_code_diff_files as find_untested_code_diff_files,
    resolve_git_merge_base as resolve_git_merge_base,
    run_git as run_git,
)
