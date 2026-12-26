"""AST mock-tautology and patch-alias analysis helpers for `rule0.test_audit` (`guard_engine`, `#288`)."""

from __future__ import annotations

import ast
from typing import Any, List, Mapping, Optional, Sequence, Set, Tuple

from rule0._guard_test_quality import (
    CONTAINER_VALUE_METHODS as _CONTAINER_VALUE_METHODS,
    MOCK_ADMIN_METHODS as _MOCK_ADMIN_METHODS,
    MOCK_CLASS_NAMES as _MOCK_CLASS_NAMES,
    PURE_BUILTIN_CALLS as _PURE_BUILTIN_CALLS,
    STDLIB_SCAFFOLD_CALLS as _STDLIB_SCAFFOLD_CALLS,
    STRONG_MOCK_ASSERT_METHODS as _STRONG_MOCK_ASSERT_METHODS,
    WEAK_MOCK_ASSERT_METHODS as _WEAK_MOCK_ASSERT_METHODS,
    ModuleImports as _ModuleImports,
    classify_direct_call_assertion as _classify_direct_call_assertion,
    detect_body_skip_call as _detect_body_skip_call,
    dotted_name as _dotted_name,
    is_external_assertion_helper_call as _is_external_assertion_helper_call,
    walk_executable_stmts as _walk_executable_stmts,
)


def is_mock_constructor_call(call: ast.Call, imp: _ModuleImports) -> bool:
    fn = call.func
    dotted = _dotted_name(fn)
    if isinstance(fn, ast.Name) and fn.id in imp.mock_cls_aliases:
        return True
    if "." in dotted:
        prefix, leaf = dotted.rsplit(".", 1)
        if prefix in imp.mock_mod_aliases and leaf in _MOCK_CLASS_NAMES:
            return True
    return False


def extract_patch_call_info(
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


def analyze_mock_usage_in_test(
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
        pinfo = extract_patch_call_info(dec, imp)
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
                    pinfo = extract_patch_call_info(item.context_expr, imp)
                    if pinfo is not None:
                        pkind, tlabel, _inj = pinfo
                        if tlabel:
                            mock_targets.append((item.context_expr.lineno, tlabel))
                            if pkind in ("patch", "patch.object"):
                                patched_callables.update(_patched_callable_aliases(tlabel, imp))
                        if pkind in ("patch", "patch.object") and isinstance(item.optional_vars, ast.Name):
                            bound_mocks.add(item.optional_vars.id)
        elif isinstance(node, ast.Call) and is_mock_constructor_call(node, imp):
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
                if is_mock_constructor_call(val, imp):
                    bound_mocks.update(assigned)
                else:
                    pinfo = extract_patch_call_info(val, imp)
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
        if is_mock_constructor_call(call, imp):
            return "mock_setup"
        if extract_patch_call_info(call, imp) is not None:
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
