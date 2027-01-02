"""Pure-stdlib Python AST scanning helpers for `rule0.guard`.

Kept separate from `rule0/guard.py` so AST rule tightening stays isolated, readable,
and under `rule0.max_module_lines`.
"""

from __future__ import annotations

import ast
import builtins
from pathlib import Path
import re
from typing import Any, Dict, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

from rule0.config import ProjectConfig

RULE0_OK_RE = re.compile(r"#\s*rule0-ok\s*:\s*\S+", re.IGNORECASE)
DIRECTIVE_RULE0_OK_RE = re.compile(r"^#\s*rule0-ok\s*:\s*(\S.*)$", re.IGNORECASE)
COMBINED_LINTER_RULE0_OK_RE = re.compile(
    r"^#\s*(?:noqa|type\s*:|pragma\s*:|pylint\s*:|pyright\s*:|fmt\s*:).*?#\s*rule0-ok\s*:\s*(\S.*)$",
    re.IGNORECASE,
)
BARE_RULE0_OK_RE = re.compile(r"^#\s*rule0-ok(?:\s*:?\s*)$", re.IGNORECASE)
COMBINED_BARE_RULE0_OK_RE = re.compile(
    r"^#\s*(?:noqa|type\s*:|pragma\s*:|pylint\s*:|pyright\s*:|fmt\s*:).*?#\s*rule0-ok(?:\s*:?\s*)$",
    re.IGNORECASE,
)
ABS_PATH_RE = re.compile(r"(?:(?<![A-Za-z0-9_])[A-Za-z]:\\|(?:/Users/|/home/)[^\s/\"']+)")  # rule0-ok: rule0 absolute-path detector regex
_HTTP_URL_PREFIX_RE = re.compile(r"^https?://", re.IGNORECASE)


def is_hardcoded_local_path_literal(value: str) -> bool:
    """Return True if a string literal embeds a local OS/user path (not an HTTP URL or bare route)."""
    stripped = value.strip()
    if not stripped or _HTTP_URL_PREFIX_RE.match(stripped):
        return False
    return bool(ABS_PATH_RE.search(value))
VOCAB_WORD_RE = re.compile(r"^[A-Za-z][A-Za-z0-9 '&-]{1,40}$")

# `Popen.__init__` does not accept `timeout=`; check the blocking execution helpers only.
SUBPROCESS_TIMEOUT_FUNCS: frozenset[str] = frozenset({"run", "call", "check_call", "check_output"})

_CAMEL_ACRONYM_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")
_CAMEL_LOWER_RE = re.compile(r"([a-z0-9])([A-Z])")
_ALPHA_TOKEN_RE = re.compile(r"[A-Za-z]+")

ERROR_TRACKING_KEYWORDS: frozenset[str] = frozenset(  # rule0-ok: canonical AST error-tracking word vocabulary
    {
        "err",
        "errs",
        "erred",
        "erring",
        "error",
        "errors",
        "errno",
        "stderr",
        "warn",
        "warns",
        "warned",
        "warning",
        "warnings",
        "fail",
        "fails",
        "failed",
        "failing",
        "failure",
        "failures",
        "bad",
        "badly",
        "drop",
        "drops",
        "dropped",
        "dropping",
        "skip",
        "skips",
        "skipped",
        "skipping",
        "miss",
        "misses",
        "missed",
        "missing",
        "invalid",
        "invalids",
        "invalidate",
        "invalidated",
        "invalidating",
        "corrupt",
        "corrupts",
        "corrupted",
        "corrupting",
        "corruption",
        "corruptions",
        "reject",
        "rejects",
        "rejected",
        "rejecting",
        "rejection",
        "rejections",
        "issue",
        "issues",
        "violate",
        "violates",
        "violated",
        "violating",
        "violation",
        "violations",
        "status",
        "statuses",
        "ok",
        "okay",
    }
)

_LOG_OR_HTTP_ATTRS: frozenset[str] = frozenset(  # rule0-ok: canonical AST logging/HTTP method vocabulary
    {
        "warning",
        "warn",
        "error",
        "exception",
        "critical",
        "send_error",
        "send_response",
        "send_json",
        "_send_json",
    }
)
_LOGGER_ONLY_ATTRS: frozenset[str] = frozenset({"debug", "info", "log"})
_LOGGER_RECEIVER_WORDS: frozenset[str] = frozenset({"log", "logger", "logging"})
_STDERR_ATTR_NAMES: frozenset[str] = frozenset({"stderr", "__stderr__"})

_BROAD_EXCEPTION_NAMES: frozenset[str] = frozenset(  # rule0-ok: canonical broad exception type names
    {
        "Exception",
        "BaseException",
        "builtins.Exception",
        "builtins.BaseException",
        "__builtins__.Exception",
        "__builtins__.BaseException",
    }
)

_TERMINATING_BARE_CALLS: frozenset[str] = frozenset({"exit", "quit"})
_TERMINATING_QUALIFIED_CALLS: frozenset[str] = frozenset(  # rule0-ok: canonical terminating call names
    {
        "sys.exit",
        "os._exit",
        "os.abort",
        "flask.abort",
        "werkzeug.exceptions.abort",
        "builtins.exit",
        "builtins.quit",
        "pytest.exit",
        "pytest.fail",
    }
)
_JSON_DECODE_EXCEPTION_NAMES: frozenset[str] = frozenset(
    {"JSONDecodeError", "json.JSONDecodeError", "json.decoder.JSONDecodeError"}
)
_VALUE_ERROR_EXCEPTION_NAMES: frozenset[str] = frozenset(
    {"ValueError", "builtins.ValueError", "__builtins__.ValueError"}
)
_JSON_LOAD_FUNCS: frozenset[str] = frozenset({"load", "loads"})


def has_rule0_ok(lines: Sequence[str], lineno: int, extra_linenos: Sequence[int] = ()) -> bool:
    """Return True when ``lineno``, the preceding line, or any extra line carries `# rule0-ok: <reason>`."""
    check_nums: Set[int] = {lineno, lineno - 1}
    check_nums.update(extra_linenos)
    for ln in check_nums:
        if 1 <= ln <= len(lines) and RULE0_OK_RE.search(lines[ln - 1]):
            return True
    return False


def except_type_names(handler: ast.ExceptHandler) -> Set[str]:
    names: Set[str] = set()
    if handler.type is None:
        return names

    def _collect(expr: ast.AST) -> None:
        if isinstance(expr, ast.Name):
            names.add(expr.id)
        elif isinstance(expr, ast.Attribute):
            parts: List[str] = [expr.attr]
            cur = expr.value
            while isinstance(cur, ast.Attribute):
                parts.append(cur.attr)
                cur = cur.value
            if isinstance(cur, ast.Name):
                parts.append(cur.id)
            names.add(".".join(reversed(parts)))
        elif isinstance(expr, ast.Tuple):
            for elt in expr.elts:
                _collect(elt)

    _collect(handler.type)
    return names


def _dotted_expr_name(expr: ast.AST) -> Optional[str]:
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
    return None


def is_broad_exception_handler(handler: ast.ExceptHandler) -> bool:
    if handler.type is None:
        return True
    names = except_type_names(handler)
    return bool(names & _BROAD_EXCEPTION_NAMES)


def _walk_no_nested_defs(stmts: Sequence[ast.stmt]) -> Iterator[ast.AST]:
    stack: List[ast.AST] = list(reversed(stmts))
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        yield cur
        children = list(ast.iter_child_nodes(cur))
        if children:
            stack.extend(reversed(children))


def _call_terminates(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    fn = node.func
    if isinstance(fn, ast.Name):
        return fn.id in _TERMINATING_BARE_CALLS
    if isinstance(fn, ast.Attribute):
        dotted = _dotted_expr_name(fn)
        return dotted is not None and dotted in _TERMINATING_QUALIFIED_CALLS
    return False


def _may_exit_loop_or_return(stmts: Sequence[ast.stmt]) -> bool:
    for node in _walk_no_nested_defs(stmts):
        if isinstance(node, (ast.Return, ast.Break, ast.Continue, ast.Yield, ast.YieldFrom)):
            return True
    return False


def _expr_contains_yield(expr: Optional[ast.AST]) -> bool:
    if expr is None:
        return False
    stack: List[ast.AST] = [expr]
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.Yield, ast.YieldFrom)):
            return True
        if isinstance(cur, ast.Lambda):
            stack.extend(d for d in cur.args.defaults if d is not None)
            stack.extend(d for d in cur.args.kw_defaults if d is not None)
            continue
        if isinstance(cur, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            if cur.generators:
                stack.append(cur.generators[0].iter)
            continue
        stack.extend(ast.iter_child_nodes(cur))
    return False


def _stmt_header_contains_yield(stmt: ast.stmt) -> bool:
    if isinstance(stmt, ast.If):
        return _expr_contains_yield(stmt.test)
    if isinstance(stmt, ast.While):
        return _expr_contains_yield(stmt.test)
    if isinstance(stmt, (ast.For, ast.AsyncFor)):
        return _expr_contains_yield(stmt.target) or _expr_contains_yield(stmt.iter)
    if isinstance(stmt, (ast.With, ast.AsyncWith)):
        return any(
            _expr_contains_yield(item.context_expr) or _expr_contains_yield(item.optional_vars)
            for item in stmt.items
        )
    if isinstance(stmt, ast.Match):
        return _expr_contains_yield(stmt.subject) or any(
            _expr_contains_yield(case.guard) for case in stmt.cases
        )
    if isinstance(stmt, ast.Try) or (hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar)):
        return any(_expr_contains_yield(h.type) for h in stmt.handlers)
    return False


def _stmts_may_yield(stmts: Sequence[ast.stmt]) -> bool:
    for node in _walk_no_nested_defs(stmts):
        if isinstance(node, (ast.Yield, ast.YieldFrom)):
            return True
        if isinstance(node, ast.stmt) and _stmt_header_contains_yield(node):
            return True
        if isinstance(
            node,
            (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Expr, ast.Return, ast.Raise, ast.Assert, ast.Delete),
        ):
            if any(_expr_contains_yield(child) for child in ast.iter_child_nodes(node) if isinstance(child, ast.expr)):
                return True
    return False


def _stmt_always_exits(stmt: ast.stmt) -> bool:
    if _stmt_header_contains_yield(stmt):
        return False
    if isinstance(stmt, ast.Raise):
        return not (_expr_contains_yield(stmt.exc) or _expr_contains_yield(stmt.cause))
    if isinstance(stmt, ast.Expr) and _call_terminates(stmt.value):
        return not _expr_contains_yield(stmt.value)
    if isinstance(stmt, ast.If):
        return (
            bool(stmt.body)
            and bool(stmt.orelse)
            and _stmts_always_exit(stmt.body)
            and _stmts_always_exit(stmt.orelse)
        )
    if isinstance(stmt, (ast.With, ast.AsyncWith)):
        return _stmts_always_exit(stmt.body)
    if isinstance(stmt, ast.Try) or (hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar)):
        pre_finally_has_yield = (
            _stmts_may_yield(stmt.body)
            or any(_stmts_may_yield(h.body) for h in stmt.handlers)
            or _stmts_may_yield(stmt.orelse)
        )
        if stmt.finalbody and not pre_finally_has_yield and _stmts_always_exit(stmt.finalbody):
            return True
        body_or_else_exits = _stmts_always_exit(stmt.body) or (
            bool(stmt.orelse) and not _may_exit_loop_or_return(stmt.body) and _stmts_always_exit(stmt.orelse)
        )
        return body_or_else_exits and all(_stmts_always_exit(h.body) for h in stmt.handlers)
    if isinstance(stmt, ast.Match):
        if not stmt.cases:
            return False
        has_catchall = any(
            case.guard is None and isinstance(case.pattern, ast.MatchAs) and case.pattern.pattern is None
            for case in stmt.cases
        )
        return has_catchall and all(_stmts_always_exit(case.body) for case in stmt.cases)
    return False


def _stmt_may_escape_without_exit(stmt: ast.stmt, *, inside_loop: bool = False) -> bool:
    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return False
    if _stmt_header_contains_yield(stmt):
        return True
    if isinstance(stmt, ast.Return):
        return True
    if isinstance(stmt, ast.Raise):
        return _expr_contains_yield(stmt.exc) or _expr_contains_yield(stmt.cause)
    if isinstance(stmt, ast.Expr) and _expr_contains_yield(stmt.value):
        return True
    if isinstance(stmt, ast.Assign):
        return _expr_contains_yield(stmt.value) or any(_expr_contains_yield(t) for t in stmt.targets)
    if isinstance(stmt, ast.AnnAssign):
        return (
            _expr_contains_yield(stmt.value)
            or _expr_contains_yield(stmt.target)
            or _expr_contains_yield(stmt.annotation)
        )
    if isinstance(stmt, ast.AugAssign):
        return _expr_contains_yield(stmt.value) or _expr_contains_yield(stmt.target)
    if isinstance(stmt, ast.Assert):
        return _expr_contains_yield(stmt.test) or _expr_contains_yield(stmt.msg)
    if isinstance(stmt, ast.Delete):
        return any(_expr_contains_yield(t) for t in stmt.targets)
    if isinstance(stmt, (ast.Break, ast.Continue)):
        return not inside_loop
    if isinstance(stmt, ast.If):
        return any(_stmt_may_escape_without_exit(s, inside_loop=inside_loop) for s in stmt.body) or any(
            _stmt_may_escape_without_exit(s, inside_loop=inside_loop) for s in stmt.orelse
        )
    if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
        return any(_stmt_may_escape_without_exit(s, inside_loop=True) for s in stmt.body) or any(
            _stmt_may_escape_without_exit(s, inside_loop=inside_loop) for s in stmt.orelse
        )
    if isinstance(stmt, (ast.With, ast.AsyncWith)):
        return any(_stmt_may_escape_without_exit(s, inside_loop=inside_loop) for s in stmt.body)
    if isinstance(stmt, ast.Try) or (hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar)):
        return (
            any(_stmt_may_escape_without_exit(s, inside_loop=inside_loop) for s in stmt.body)
            or any(_stmt_may_escape_without_exit(s, inside_loop=inside_loop) for s in stmt.orelse)
            or any(
                _stmt_may_escape_without_exit(s, inside_loop=inside_loop)
                for h in stmt.handlers
                for s in h.body
            )
            or any(_stmt_may_escape_without_exit(s, inside_loop=inside_loop) for s in stmt.finalbody)
        )
    if isinstance(stmt, ast.Match):
        return any(
            _stmt_may_escape_without_exit(s, inside_loop=inside_loop)
            for case in stmt.cases
            for s in case.body
        )
    return False


def _stmts_always_exit(stmts: Sequence[ast.stmt]) -> bool:
    for stmt in stmts:
        if _stmt_always_exits(stmt):
            return True
        if _stmt_may_escape_without_exit(stmt):
            return False
    return False


def handler_raises_or_exits(handler: ast.ExceptHandler) -> bool:
    """Return True only when every control-flow path out of ``handler.body`` raises or exits."""
    return _stmts_always_exit(handler.body)


def _tokenize_identifier_words(text: str) -> List[str]:
    split_acronyms = _CAMEL_ACRONYM_RE.sub(r"\1 \2", text)
    split_camel = _CAMEL_LOWER_RE.sub(r"\1 \2", split_acronyms)
    return [m.group(0).lower() for m in _ALPHA_TOKEN_RE.finditer(split_camel)]


def _text_has_error_keyword(text: str) -> bool:
    return any(word in ERROR_TRACKING_KEYWORDS for word in _tokenize_identifier_words(text))


def _is_logger_receiver(expr: ast.AST) -> bool:
    cur: ast.AST = expr
    while True:
        if isinstance(cur, ast.Name):
            return any(w in _LOGGER_RECEIVER_WORDS for w in _tokenize_identifier_words(cur.id))
        if isinstance(cur, ast.Attribute):
            return any(w in _LOGGER_RECEIVER_WORDS for w in _tokenize_identifier_words(cur.attr))
        if isinstance(cur, ast.Call):
            fn = cur.func
            if isinstance(fn, ast.Name):
                return any(w in _LOGGER_RECEIVER_WORDS for w in _tokenize_identifier_words(fn.id))
            if isinstance(fn, ast.Attribute):
                if any(w in _LOGGER_RECEIVER_WORDS for w in _tokenize_identifier_words(fn.attr)):
                    return True
                cur = fn.value
                continue
        return False


def _is_stderr_receiver(expr: ast.AST) -> bool:
    if isinstance(expr, ast.Name):
        return expr.id in _STDERR_ATTR_NAMES
    if isinstance(expr, ast.Attribute):
        return expr.attr in _STDERR_ATTR_NAMES
    return False


def _call_has_nonempty_payload(call: ast.Call) -> bool:
    if not call.args and not call.keywords:
        return False
    if len(call.args) == 1 and not call.keywords and isinstance(call.args[0], ast.Constant):
        val = call.args[0].value
        if isinstance(val, (str, bytes)):
            return bool(val.strip())
    return True


def _is_logging_or_http_call(call: ast.Call) -> bool:
    fn = call.func
    if not isinstance(fn, ast.Attribute):
        return False
    if fn.attr in _LOG_OR_HTTP_ATTRS:
        return True
    if fn.attr in _LOGGER_ONLY_ATTRS:
        return _is_logger_receiver(fn.value) and _call_has_nonempty_payload(call)
    if fn.attr == "write":
        return _is_stderr_receiver(fn.value) and _call_has_nonempty_payload(call)
    return False


def handler_records_or_logs(handler: ast.ExceptHandler) -> bool:
    """Return True when ``handler.body`` visibly logs, returns HTTP error, or records the error."""
    exc_name = handler.name
    for node in _walk_no_nested_defs(handler.body):
        if isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Attribute):
                if _is_logging_or_http_call(node):
                    return True
                if fn.attr in {"append", "add"}:
                    recv_txt = ast.unparse(fn.value) if hasattr(ast, "unparse") else ""
                    if _text_has_error_keyword(recv_txt):
                        return True
                    if exc_name:
                        arg_exprs = list(node.args) + [kw.value for kw in node.keywords]
                        if any(
                            isinstance(sub, ast.Name) and sub.id == exc_name
                            for expr in arg_exprs
                            for sub in ast.walk(expr)
                        ):
                            return True
            elif isinstance(fn, ast.Name) and fn.id in {"print", "warn"}:
                return True
        elif isinstance(node, ast.AugAssign):
            tgt_txt = ast.unparse(node.target) if hasattr(ast, "unparse") else ""
            if _text_has_error_keyword(tgt_txt):
                return True
        elif isinstance(node, ast.Assign):
            for tgt in node.targets:
                txt = ast.unparse(tgt) if hasattr(ast, "unparse") else ""
                if _text_has_error_keyword(txt):
                    return True
    return False


def body_preview(handler: ast.ExceptHandler, lines: Sequence[str]) -> str:
    if not handler.body:
        return ""
    ln = getattr(handler.body[0], "lineno", handler.lineno)
    if 1 <= ln <= len(lines):
        return lines[ln - 1].strip()[:120]
    return ""


def handler_label(handler: ast.ExceptHandler) -> str:
    if handler.type is None:
        return "except:"
    names = sorted(except_type_names(handler))
    if not names:
        raw = ast.unparse(handler.type) if hasattr(ast, "unparse") else "<expr>"
        return f"except {raw}:"
    return f"except ({', '.join(names)}):" if len(names) > 1 else f"except {names[0]}:"


def extract_vocab_strings(expr: ast.AST) -> List[str]:
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.BitOr, ast.Add)):
        return extract_vocab_strings(expr.left) + extract_vocab_strings(expr.right)
    if isinstance(expr, ast.Call):
        if (
            isinstance(expr.func, ast.Name)
            and expr.func.id in {"frozenset", "set", "tuple", "list"}
            and len(expr.args) == 1
        ):
            return extract_vocab_strings(expr.args[0])
        if isinstance(expr.func, ast.Attribute) and expr.func.attr == "union":
            words: List[str] = extract_vocab_strings(expr.func.value)
            for arg in expr.args:
                words.extend(extract_vocab_strings(arg))
            return words
        return []
    if not isinstance(expr, (ast.Set, ast.List, ast.Tuple, ast.Dict)):
        return []
    elts = list(expr.keys) if isinstance(expr, ast.Dict) else list(expr.elts)
    words = []
    for elt in elts:
        if isinstance(elt, ast.Starred):
            words.extend(extract_vocab_strings(elt.value))
        elif isinstance(elt, ast.Constant) and isinstance(elt.value, str):
            val = elt.value.strip()
            if VOCAB_WORD_RE.match(val):
                words.append(val)
    return words


def _collect_subprocess_aliases(tree: ast.AST) -> tuple[Set[str], Dict[str, str]]:
    mod_aliases: Set[str] = set()
    fn_aliases: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "subprocess":
                    mod_aliases.add(alias.asname or "subprocess")
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == "subprocess":
            for alias in node.names:
                if alias.name in SUBPROCESS_TIMEOUT_FUNCS:
                    fn_aliases[alias.asname or alias.name] = alias.name
    return mod_aliases, fn_aliases


def _collect_json_aliases(tree: ast.AST) -> tuple[Set[str], Set[str]]:
    mod_aliases: Set[str] = {"json"}
    fn_aliases: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "json":
                    mod_aliases.add(alias.asname or "json")
                elif (alias.asname or alias.name) == "json":
                    mod_aliases.discard("json")
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            if node.module == "json":
                for alias in node.names:
                    if alias.name in _JSON_LOAD_FUNCS:
                        fn_aliases.add(alias.asname or alias.name)
            else:
                for alias in node.names:
                    if (alias.asname or alias.name) == "json":
                        mod_aliases.discard("json")
    return mod_aliases, fn_aliases


def _is_json_load_call(node: ast.AST, json_mod_aliases: Set[str], json_fn_aliases: Set[str]) -> bool:
    if not isinstance(node, ast.Call):
        return False
    fn = node.func
    if isinstance(fn, ast.Attribute) and fn.attr in _JSON_LOAD_FUNCS:
        return isinstance(fn.value, ast.Name) and fn.value.id in json_mod_aliases
    if isinstance(fn, ast.Name):
        return fn.id in json_fn_aliases
    return False


def _stmts_have_uncaught_json_load(
    stmts: Sequence[ast.stmt],
    json_mod_aliases: Set[str],
    json_fn_aliases: Set[str],
) -> bool:
    stack: List[ast.AST] = list(reversed(stmts))
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(cur, ast.Try) or (hasattr(ast, "TryStar") and isinstance(cur, ast.TryStar)):
            for h in cur.handlers:
                if h.type is not None:
                    stack.append(h.type)
                stack.extend(reversed(h.body))
            stack.extend(reversed(cur.orelse))
            stack.extend(reversed(cur.finalbody))
            catches_json = False
            for h in cur.handlers:
                h_names = except_type_names(h)
                if is_broad_exception_handler(h) or (
                    h_names & (_JSON_DECODE_EXCEPTION_NAMES | _VALUE_ERROR_EXCEPTION_NAMES)
                ):
                    has_reraise = any(isinstance(n, ast.Raise) for n in _walk_no_nested_defs(h.body))
                    if not has_reraise:
                        catches_json = True
                    break
            if not catches_json:
                stack.extend(reversed(cur.body))
            continue
        if _is_json_load_call(cur, json_mod_aliases, json_fn_aliases):
            return True
        children = list(ast.iter_child_nodes(cur))
        if children:
            stack.extend(reversed(children))
    return False


def _collect_json_value_error_handlers(
    tree: ast.AST,
    json_mod_aliases: Set[str],
    json_fn_aliases: Set[str],
) -> Set[ast.ExceptHandler]:
    flagged: Set[ast.ExceptHandler] = set()
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Try) or (hasattr(ast, "TryStar") and isinstance(node, ast.TryStar))):
            continue
        if not any(except_type_names(h) & _VALUE_ERROR_EXCEPTION_NAMES for h in node.handlers):
            continue
        if not _stmts_have_uncaught_json_load(node.body, json_mod_aliases, json_fn_aliases):
            continue
        for h in node.handlers:
            h_names = except_type_names(h)
            if h_names & _VALUE_ERROR_EXCEPTION_NAMES:
                flagged.add(h)
                break
            if is_broad_exception_handler(h) or (h_names & _JSON_DECODE_EXCEPTION_NAMES):
                break
    return flagged


def _is_type_checking_guard(test: ast.expr) -> bool:
    if isinstance(test, ast.Name) and test.id == "TYPE_CHECKING":
        return True
    if isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING":
        return True
    return False


def _collect_type_checking_import_nodes(tree: ast.AST) -> Set[ast.AST]:
    """Collect `ast.ImportFrom` descendants inside `if [mod.]TYPE_CHECKING:` bodies (excluding `else:`)."""
    tc_imports: Set[ast.AST] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and _is_type_checking_guard(node.test):
            for stmt in node.body:
                for sub in ast.walk(stmt):
                    if isinstance(sub, ast.ImportFrom):
                        tc_imports.add(sub)
    return tc_imports


def _resolve_top_level_package(py_path: Path, rel_posix: str) -> Optional[str]:
    """Return the outermost Python package segment owning ``rel_posix`` (handles PEP 517 ``src/``)."""
    rel_parts = [p for p in rel_posix.replace("\\", "/").split("/") if p]
    rel_dirs = rel_parts[:-1]
    if not rel_dirs:
        return None
    if len(py_path.parents) > len(rel_dirs):
        repo_root = py_path.parents[len(rel_dirs)]
        cur = repo_root
        for part in rel_dirs:
            cur = cur / part
            if (cur / "__init__.py").is_file():
                return part
    if rel_dirs[0] == "src" and len(rel_dirs) >= 2:
        return rel_dirs[1]
    return rel_dirs[0]


def scan_python_file(
    py_path: Path,
    rel_posix: str,
    *,
    in_strict_src: bool,
    cfg: ProjectConfig,
    source_override: Optional[str] = None,
) -> Dict[str, List[Dict[str, Any]]]:
    """Scan a single Python source file for Rule 0 AST findings."""
    text = (
        source_override
        if source_override is not None
        else py_path.read_text(encoding="utf-8-sig", errors="replace")
    )
    lines = text.splitlines()
    tree = ast.parse(text, filename=rel_posix)

    r0 = cfg.rule0
    auto_params = set(r0.auto_param_names)
    data_excs = set(r0.data_corruption_exceptions)
    broad: List[Dict[str, Any]] = []
    data_swallow: List[Dict[str, Any]] = []
    auto_defaults: List[Dict[str, Any]] = []
    priv_imports: List[Dict[str, Any]] = []
    hardcoded_paths: List[Dict[str, Any]] = []
    runtime_airgap: List[Dict[str, Any]] = []
    inline_vocabs: List[Dict[str, Any]] = []
    subprocess_timeouts: List[Dict[str, Any]] = []
    http_timeouts: List[Dict[str, Any]] = []
    nan_equalities: List[Dict[str, Any]] = []
    non_atomic_state_writes: List[Dict[str, Any]] = []
    unsafe_path_strips: List[Dict[str, Any]] = []
    signal_handler_exceptions: List[Dict[str, Any]] = []
    magic_numbers: List[Dict[str, Any]] = []
    unguarded_env_casts: List[Dict[str, Any]] = []

    parent_map: Dict[ast.AST, ast.AST] = {}
    for pnode in ast.walk(tree):
        for child in ast.iter_child_nodes(pnode):
            parent_map[child] = pnode

    subprocess_mod_aliases, subprocess_fn_aliases = _collect_subprocess_aliases(tree)
    requests_mod_aliases, urllib_req_mod_aliases, urlopen_fn_aliases = _collect_http_timeout_aliases(tree)
    json_mod_aliases, json_fn_aliases = _collect_json_aliases(tree)
    json_value_error_handlers = (
        _collect_json_value_error_handlers(tree, json_mod_aliases, json_fn_aliases)
        if (data_excs & _JSON_DECODE_EXCEPTION_NAMES)
        else set()
    )
    type_checking_imports = _collect_type_checking_import_nodes(tree)
    top_pkg = (
        _resolve_top_level_package(py_path, rel_posix)
        if r0.allow_intra_package_private_imports
        else None
    )

    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            extra_lns = [getattr(stmt, "lineno", node.lineno) for stmt in node.body[:2]]
            if has_rule0_ok(lines, node.lineno, extra_lns):
                continue
            raises_or_exits = handler_raises_or_exits(node)
            if is_broad_exception_handler(node) and not raises_or_exits:
                broad.append(
                    {
                        "file": rel_posix,
                        "line": node.lineno,
                        "handler": handler_label(node),
                        "body_preview": body_preview(node, lines),
                    }
                )
            exc_names = except_type_names(node)
            is_data_exc = bool(exc_names & data_excs) or (node in json_value_error_handlers)
            if is_data_exc and not raises_or_exits and not handler_records_or_logs(node):
                data_swallow.append(
                    {
                        "file": rel_posix,
                        "line": node.lineno,
                        "handler": handler_label(node),
                        "body_preview": body_preview(node, lines),
                    }
                )

        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            pos_args = list(node.args.posonlyargs) + list(node.args.args)
            pos_defaults = list(node.args.defaults)
            offset = len(pos_args) - len(pos_defaults)
            for idx, default_expr in enumerate(pos_defaults):
                arg = pos_args[offset + idx]
                if (
                    arg.arg in auto_params
                    and isinstance(default_expr, ast.Constant)
                    and isinstance(default_expr.value, str)
                    and default_expr.value.strip().lower() == "auto"
                    and not has_rule0_ok(lines, getattr(default_expr, "lineno", node.lineno), (node.lineno,))
                ):
                    auto_defaults.append(
                        {
                            "file": rel_posix,
                            "line": getattr(default_expr, "lineno", node.lineno),
                            "func": node.name,
                            "param": arg.arg,
                        }
                    )
            for kwarg, default_expr in zip(node.args.kwonlyargs, node.args.kw_defaults):
                if (
                    default_expr is not None
                    and kwarg.arg in auto_params
                    and isinstance(default_expr, ast.Constant)
                    and isinstance(default_expr.value, str)
                    and default_expr.value.strip().lower() == "auto"
                    and not has_rule0_ok(lines, getattr(default_expr, "lineno", node.lineno), (node.lineno,))
                ):
                    auto_defaults.append(
                        {
                            "file": rel_posix,
                            "line": getattr(default_expr, "lineno", node.lineno),
                            "func": node.name,
                            "param": kwarg.arg,
                        }
                    )

        elif isinstance(node, ast.Import):
            if in_strict_src and not has_rule0_ok(lines, node.lineno):
                for alias in node.names:
                    if alias.name == "rule0" or alias.name.startswith("rule0."):
                        runtime_airgap.append({"file": rel_posix, "line": node.lineno, "stmt": f"import {alias.name}"})

        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            lvl = int(getattr(node, "level", 0) or 0)
            disp_mod = ("." * lvl + mod) if lvl > 0 else mod
            if in_strict_src and lvl == 0 and (mod == "rule0" or mod.startswith("rule0.")) and not has_rule0_ok(lines, node.lineno):
                runtime_airgap.append({"file": rel_posix, "line": node.lineno, "stmt": f"from {mod} import ..."})
            if disp_mod and node not in type_checking_imports and not has_rule0_ok(lines, node.lineno):
                is_intra_pkg = r0.allow_intra_package_private_imports and (
                    lvl > 0
                    or (
                        top_pkg is not None
                        and (mod == top_pkg or mod.startswith(f"{top_pkg}."))
                    )
                )
                if not is_intra_pkg:
                    for alias in node.names:
                        sym = alias.name
                        if sym.startswith("_") and not (sym.startswith("__") and sym.endswith("__")):
                            priv_imports.append(
                                {
                                    "file": rel_posix,
                                    "line": node.lineno,
                                    "module": disp_mod,
                                    "symbol": sym,
                                }
                            )

        elif in_strict_src and isinstance(node, ast.Constant) and isinstance(node.value, str):
            parent = parent_map.get(node)
            if isinstance(parent, ast.Expr):
                continue
            if is_hardcoded_local_path_literal(node.value) and not has_rule0_ok(lines, node.lineno):
                hardcoded_paths.append(
                    {
                        "file": rel_posix,
                        "line": node.lineno,
                        "literal": node.value[:80],
                    }
                )

        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            val_expr = node.value
            end_ln = int(getattr(node, "end_lineno", None) or node.lineno)
            if val_expr is not None and not has_rule0_ok(lines, node.lineno, (end_ln,)):
                words = extract_vocab_strings(val_expr)
                if len(words) >= r0.inline_vocab_min_items:
                    target_name = "<expr>"
                    if isinstance(node, ast.Assign) and node.targets and isinstance(node.targets[0], ast.Name):
                        target_name = node.targets[0].id
                    elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                        target_name = node.target.id
                    inline_vocabs.append(
                        {
                            "file": rel_posix,
                            "line": node.lineno,
                            "end_line": end_ln,
                            "target": target_name,
                            "count": len(words),
                        }
                    )

        elif isinstance(node, ast.Call):
            call_label: Optional[str] = None
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr in SUBPROCESS_TIMEOUT_FUNCS
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in subprocess_mod_aliases
            ):
                call_label = f"subprocess.{node.func.attr}"
            elif isinstance(node.func, ast.Name) and node.func.id in subprocess_fn_aliases:
                call_label = f"subprocess.{subprocess_fn_aliases[node.func.id]}"
            if call_label is not None:
                has_kwargs_unpack = any(k.arg is None for k in node.keywords)
                timeout_kw = next((k for k in node.keywords if k.arg == "timeout"), None)
                missing_timeout = timeout_kw is None or (
                    isinstance(timeout_kw.value, ast.Constant) and timeout_kw.value.value is None
                )
                if not has_kwargs_unpack and missing_timeout and not has_rule0_ok(lines, node.lineno):
                    subprocess_timeouts.append({"file": rel_posix, "line": node.lineno, "call": call_label})

            http_label = _match_http_timeout_call(
                node, requests_mod_aliases, urllib_req_mod_aliases, urlopen_fn_aliases
            )
            if http_label is not None:
                has_kwargs_unpack = any(k.arg is None for k in node.keywords)
                timeout_kw = next((k for k in node.keywords if k.arg == "timeout"), None)
                has_positional_timeout = (
                    http_label == "urllib.request.urlopen"
                    and len(node.args) >= 3
                    and not (isinstance(node.args[2], ast.Constant) and node.args[2].value is None)
                )
                missing_timeout = not has_positional_timeout and (
                    timeout_kw is None
                    or (isinstance(timeout_kw.value, ast.Constant) and timeout_kw.value.value is None)
                )
                if not has_kwargs_unpack and missing_timeout and not has_rule0_ok(lines, node.lineno):
                    http_timeouts.append({"file": rel_posix, "line": node.lineno, "call": http_label})

            state_write_target = _match_non_atomic_state_write(node)
            if state_write_target is not None and not has_rule0_ok(lines, node.lineno):
                non_atomic_state_writes.append(
                    {
                        "file": rel_posix,
                        "line": node.lineno,
                        "method": node.func.attr,
                        "target": state_write_target,
                    }
                )

        elif isinstance(node, ast.Compare):
            if _is_direct_nan_equality(node) and not has_rule0_ok(lines, node.lineno):
                nan_equalities.append({"file": rel_posix, "line": node.lineno})

        if (
            r0.check_unsafe_path_strip
            and isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in ("lstrip", "strip")
            and len(node.args) == 1
            and not node.keywords
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
            and "." in node.args[0].value
            and ("/" in node.args[0].value or "\\" in node.args[0].value)
            and not has_rule0_ok(lines, node.lineno)
        ):
            unsafe_path_strips.append(
                {"file": rel_posix, "line": node.lineno, "method": node.func.attr, "chars": node.args[0].value}
            )

    if r0.check_signal_handler_base_exception:
        signal_handler_exceptions = scan_signal_handler_base_exceptions(
            tree,
            lines=lines,
            rel_posix=rel_posix,
            parent_map=parent_map,
        )

    if in_strict_src and r0.check_magic_numbers_in_diff:
        magic_numbers, unguarded_env_casts = _scan_magic_numbers_and_env_casts(
            tree,
            lines=lines,
            rel_posix=rel_posix,
            parent_map=parent_map,
            exempt_literals=r0.magic_number_exempt_literals,
        )

    is_guard_mod = matches_any_posix_glob(rel_posix, r0.guard_module_globs)
    eff_max_fn_lines = (
        r0.guard_max_function_lines
        if (is_guard_mod and r0.guard_max_function_lines is not None)
        else (r0.max_function_lines if (in_strict_src or is_guard_mod) else None)
    )
    eff_max_cc = (
        r0.guard_max_cyclomatic_complexity
        if (is_guard_mod and r0.guard_max_cyclomatic_complexity is not None)
        else (r0.max_cyclomatic_complexity if (in_strict_src or is_guard_mod) else None)
    )
    function_complexity: List[Dict[str, Any]] = []
    if eff_max_fn_lines is not None or eff_max_cc is not None:
        function_complexity = scan_function_complexity(
            tree,
            lines=lines,
            rel_posix=rel_posix,
            max_lines=eff_max_fn_lines,
            max_complexity=eff_max_cc,
            is_guard_module=is_guard_mod,
        )

    return {
        "broad": broad,
        "data_swallow": data_swallow,
        "auto_defaults": auto_defaults,
        "priv_imports": priv_imports,
        "hardcoded_paths": hardcoded_paths,
        "runtime_airgap": runtime_airgap,
        "inline_vocabs": inline_vocabs,
        "subprocess_timeouts": subprocess_timeouts,
        "http_timeouts": http_timeouts,
        "nan_equalities": nan_equalities,
        "non_atomic_state_writes": non_atomic_state_writes,
        "unsafe_path_strips": unsafe_path_strips,
        "signal_handler_exceptions": signal_handler_exceptions,
        "magic_numbers": magic_numbers,
        "unguarded_env_casts": unguarded_env_casts,
        "function_complexity": function_complexity,
    }


_UPPER_CONST_RE = re.compile(r"^_?[A-Z][A-Z0-9_]*$")
_ENUM_BASE_SUFFIXES: Tuple[str, ...] = ("Enum", "Flag")
_HTTP_REQUESTS_METHODS: frozenset[str] = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "request"}
)
_NAN_MODULE_NAMES: frozenset[str] = frozenset({"math", "np", "numpy", "cmath"})
_STATE_WRITE_KEYWORDS: Tuple[str, ...] = (
    "cache",
    "state",
    "stamp",
    "checkpoint",
    "manifest",
    "baseline",
    "lockfile",
    "index",
)
_TEMP_PATH_HINTS: Tuple[str, ...] = ("tmp", "temp")
_STATIC_DOC_OR_WEB_EXTS: Tuple[str, ...] = (".html", ".htm", ".md", ".markdown", ".ts", ".tsx", ".js", ".jsx", ".css")
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_WORD_TOKEN_RE = re.compile(r"[a-z0-9]+")


def _collect_http_timeout_aliases(tree: ast.AST) -> Tuple[Set[str], Set[str], Set[str]]:
    requests_mods: Set[str] = set()
    urllib_req_mods: Set[str] = set()
    urlopen_fns: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name
                if alias.name == "requests":
                    requests_mods.add(bound)
                elif alias.name == "urllib.request":
                    urllib_req_mods.add(bound)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                bound = alias.asname or alias.name
                if mod == "urllib" and alias.name == "request":
                    urllib_req_mods.add(bound)
                elif mod == "urllib.request" and alias.name == "urlopen":
                    urlopen_fns.add(bound)
    return requests_mods, urllib_req_mods, urlopen_fns


def _match_http_timeout_call(
    node: ast.Call,
    requests_mods: Set[str],
    urllib_req_mods: Set[str],
    urlopen_fns: Set[str],
) -> Optional[str]:
    func = node.func
    if isinstance(func, ast.Name) and func.id in urlopen_fns:
        return "urllib.request.urlopen"
    if isinstance(func, ast.Attribute):
        if func.attr in _HTTP_REQUESTS_METHODS and isinstance(func.value, ast.Name) and func.value.id in requests_mods:
            return f"requests.{func.attr}"
        if func.attr == "urlopen":
            if isinstance(func.value, ast.Name) and func.value.id in urllib_req_mods:
                return "urllib.request.urlopen"
            if (
                isinstance(func.value, ast.Attribute)
                and func.value.attr == "request"
                and isinstance(func.value.value, ast.Name)
                and func.value.value.id == "urllib"
            ):
                return "urllib.request.urlopen"
    return None


def _is_nan_expr(expr: ast.AST) -> bool:
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Name)
        and expr.func.id == "float"
        and len(expr.args) == 1
        and not expr.keywords
        and isinstance(expr.args[0], ast.Constant)
        and isinstance(expr.args[0].value, str)
        and expr.args[0].value.strip().lower() in ("nan", "+nan", "-nan")
    ):
        return True
    if (
        isinstance(expr, ast.Attribute)
        and expr.attr == "nan"
        and isinstance(expr.value, ast.Name)
        and expr.value.id in _NAN_MODULE_NAMES
    ):
        return True
    return False


def _is_direct_nan_equality(node: ast.Compare) -> bool:
    operands = [node.left, *node.comparators]
    for op, lhs, rhs in zip(node.ops, operands, operands[1:], strict=False):
        if isinstance(op, (ast.Eq, ast.NotEq)) and (_is_nan_expr(lhs) or _is_nan_expr(rhs)):
            return True
    return False


def _match_non_atomic_state_write(node: ast.Call) -> Optional[str]:
    if not (isinstance(node.func, ast.Attribute) and node.func.attr in ("write_text", "write_bytes")):
        return None
    recv = node.func.value
    raw_parts: List[str] = []
    str_literals: List[str] = []
    for sub in ast.walk(recv):
        if isinstance(sub, ast.Name):
            raw_parts.append(sub.id)
        elif isinstance(sub, ast.Attribute):
            raw_parts.append(sub.attr)
        elif isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            raw_parts.append(sub.value)
            str_literals.append(sub.value.lower())
    word_tokens: Set[str] = set()
    for part in raw_parts:
        normalized = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", part).lower()
        word_tokens.update(_WORD_TOKEN_RE.findall(normalized))
    if any(t in word_tokens for t in _TEMP_PATH_HINTS):
        return None
    matched_kws = [kw for kw in _STATE_WRITE_KEYWORDS if kw in word_tokens]
    if not matched_kws:
        return None
    if matched_kws == ["index"] and any(lit.endswith(_STATIC_DOC_OR_WEB_EXTS) for lit in str_literals):
        return None
    try:
        return ast.unparse(recv)
    except (AttributeError, ValueError):
        return " ".join(raw_parts)[:40]


def _is_enum_class(cls_node: ast.ClassDef) -> bool:
    for base in cls_node.bases:
        if isinstance(base, ast.Name) and base.id.endswith(_ENUM_BASE_SUFFIXES):
            return True
        if isinstance(base, ast.Attribute) and base.attr.endswith(_ENUM_BASE_SUFFIXES):
            return True
    return False


def _is_named_upper_const_assign(stmt: ast.AST, parent_map: Dict[ast.AST, ast.AST]) -> bool:
    parent = parent_map.get(stmt)
    if not isinstance(parent, (ast.Module, ast.ClassDef)):
        return False
    if isinstance(stmt, ast.Assign):
        return bool(stmt.targets) and all(
            isinstance(t, ast.Name) and bool(_UPPER_CONST_RE.fullmatch(t.id)) for t in stmt.targets
        )
    if isinstance(stmt, ast.AnnAssign):
        return isinstance(stmt.target, ast.Name) and bool(_UPPER_CONST_RE.fullmatch(stmt.target.id))
    return False


def _is_inside_exempt_const_or_enum(node: ast.AST, parent_map: Dict[ast.AST, ast.AST]) -> bool:
    cur: Optional[ast.AST] = node
    while cur is not None:
        if isinstance(cur, (ast.Assign, ast.AnnAssign)) and _is_named_upper_const_assign(cur, parent_map):
            return True
        if isinstance(cur, ast.ClassDef) and _is_enum_class(cur):
            return True
        cur = parent_map.get(cur)
    return False


def _is_test_relpath(rel_posix: str) -> bool:
    norm = rel_posix.replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    if any(p in ("tests", "test", "__tests__") for p in parts[:-1]):
        return True
    fname = parts[-1] if parts else ""
    return fname.startswith("test_") or fname.endswith("_test.py")


def _collect_os_env_aliases(tree: ast.AST) -> Tuple[Set[str], Set[str], Set[str]]:
    os_aliases: Set[str] = {"os"}
    getenv_aliases: Set[str] = set()
    environ_aliases: Set[str] = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for alias in n.names:
                if alias.name == "os":
                    os_aliases.add(alias.asname or "os")
        elif isinstance(n, ast.ImportFrom) and n.module == "os":
            for alias in n.names:
                if alias.name == "getenv":
                    getenv_aliases.add(alias.asname or "getenv")
                elif alias.name == "environ":
                    environ_aliases.add(alias.asname or "environ")
    return os_aliases, getenv_aliases, environ_aliases


def _is_env_lookup_expr(
    expr: ast.AST,
    os_aliases: Set[str],
    getenv_aliases: Set[str],
    environ_aliases: Set[str],
) -> bool:
    if isinstance(expr, ast.BoolOp):
        return any(_is_env_lookup_expr(v, os_aliases, getenv_aliases, environ_aliases) for v in expr.values)
    if isinstance(expr, ast.IfExp):
        return _is_env_lookup_expr(expr.body, os_aliases, getenv_aliases, environ_aliases) or _is_env_lookup_expr(
            expr.orelse, os_aliases, getenv_aliases, environ_aliases
        )
    if isinstance(expr, ast.Call):
        fn = expr.func
        if isinstance(fn, ast.Name) and fn.id in getenv_aliases:
            return True
        if isinstance(fn, ast.Attribute):
            if fn.attr == "getenv" and isinstance(fn.value, ast.Name) and fn.value.id in os_aliases:
                return True
            if fn.attr == "get":
                if isinstance(fn.value, ast.Name) and fn.value.id in environ_aliases:
                    return True
                if (
                    isinstance(fn.value, ast.Attribute)
                    and fn.value.attr == "environ"
                    and isinstance(fn.value.value, ast.Name)
                    and fn.value.value.id in os_aliases
                ):
                    return True
    if isinstance(expr, ast.Subscript):
        if isinstance(expr.value, ast.Name) and expr.value.id in environ_aliases:
            return True
        if (
            isinstance(expr.value, ast.Attribute)
            and expr.value.attr == "environ"
            and isinstance(expr.value.value, ast.Name)
            and expr.value.value.id in os_aliases
        ):
            return True
    return False


def _stmt_bounds_var(stmt: ast.stmt, var_name: str) -> bool:
    for sub in ast.walk(stmt):
        if isinstance(sub, ast.Compare) and any(isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE)) for op in sub.ops):
            if any(isinstance(n, ast.Name) and n.id == var_name for n in ast.walk(sub)):
                return True
        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id in ("min", "max"):
            if any(isinstance(n, ast.Name) and n.id == var_name for arg in sub.args for n in ast.walk(arg)):
                return True
    return False


def _following_siblings(stmt: ast.stmt, parent_map: Dict[ast.AST, ast.AST]) -> List[ast.stmt]:
    block_owner = parent_map.get(stmt)
    if block_owner is None:
        return []
    for attr in ("body", "orelse", "finalbody"):
        seq = getattr(block_owner, attr, None)
        if isinstance(seq, list):
            for i, item in enumerate(seq):
                if item is stmt:
                    return list(seq[i + 1 : i + 7])
    return []


def _is_env_cast_clamped_or_validated(call_node: ast.Call, parent_map: Dict[ast.AST, ast.AST]) -> bool:
    # 1. Directly wrapped inside min(...) / max(...) clamping expression
    cur: Optional[ast.AST] = parent_map.get(call_node)
    depth = 0
    while cur is not None and depth < 4:
        if isinstance(cur, ast.Call) and isinstance(cur.func, ast.Name) and cur.func.id in ("min", "max"):
            return True
        if isinstance(cur, ast.stmt):
            break
        cur = parent_map.get(cur)
        depth += 1

    # 2. Assigned to a variable validated/clamped in following sibling statements (or immediately after enclosing `try:`)
    stmt: Optional[ast.AST] = call_node
    while stmt is not None and not isinstance(stmt, ast.stmt):
        stmt = parent_map.get(stmt)
    if not isinstance(stmt, ast.stmt):
        return False
    assigned_name: Optional[str] = None
    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
        assigned_name = stmt.targets[0].id
    elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
        assigned_name = stmt.target.id
    if not assigned_name:
        return False

    candidates = _following_siblings(stmt, parent_map)
    enclosing = parent_map.get(stmt)
    if isinstance(enclosing, ast.Try):
        candidates.extend(_following_siblings(enclosing, parent_map))

    return any(_stmt_bounds_var(follow, assigned_name) for follow in candidates)


def _scan_magic_numbers_and_env_casts(
    tree: ast.AST,
    *,
    lines: Sequence[str],
    rel_posix: str,
    parent_map: Dict[ast.AST, ast.AST],
    exempt_literals: Sequence[int | float],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    if _is_test_relpath(rel_posix):
        return [], []
    exempt_set: Set[int | float] = set(exempt_literals)
    os_aliases, getenv_aliases, environ_aliases = _collect_os_env_aliases(tree)
    magic_numbers: List[Dict[str, Any]] = []
    unguarded_env_casts: List[Dict[str, Any]] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub) and isinstance(node.operand, ast.Constant):
            raw_val = node.operand.value
            if isinstance(raw_val, (int, float)) and not isinstance(raw_val, bool):
                signed_val = -raw_val
                if (
                    not _is_inside_exempt_const_or_enum(node, parent_map)
                    and signed_val not in exempt_set
                    and not has_rule0_ok(lines, node.lineno)
                ):
                    magic_numbers.append({"file": rel_posix, "line": node.lineno, "value": repr(signed_val)})
        elif isinstance(node, ast.Constant):
            val = node.value
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                parent = parent_map.get(node)
                if isinstance(parent, ast.UnaryOp) and isinstance(parent.op, ast.USub) and parent.operand is node:
                    continue
                if (
                    not _is_inside_exempt_const_or_enum(node, parent_map)
                    and val not in exempt_set
                    and not has_rule0_ok(lines, node.lineno)
                ):
                    magic_numbers.append({"file": rel_posix, "line": node.lineno, "value": repr(val)})
        elif isinstance(node, ast.Call):
            if (
                isinstance(node.func, ast.Name)
                and node.func.id in ("int", "float")
                and node.args
                and _is_env_lookup_expr(node.args[0], os_aliases, getenv_aliases, environ_aliases)
                and not _is_env_cast_clamped_or_validated(node, parent_map)
                and not has_rule0_ok(lines, node.lineno)
            ):
                unguarded_env_casts.append(
                    {"file": rel_posix, "line": node.lineno, "expr": f"{node.func.id}(os.getenv(...))"}
                )

    return magic_numbers, unguarded_env_casts


def _posix_glob_to_regex(pattern: str) -> re.Pattern[str]:
    norm = pattern.replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    out: List[str] = ["^"]
    i = 0
    n = len(norm)
    while i < n:
        if norm[i : i + 3] == "**/":
            out.append("(?:.*/)?")
            i += 3
        elif norm[i : i + 2] == "**":
            out.append(".*")
            i += 2
        elif norm[i] == "*":
            out.append("[^/]*")
            i += 1
        elif norm[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(norm[i]))
            i += 1
    out.append("$")
    return re.compile("".join(out))


def matches_any_posix_glob(rel_posix: str, patterns: Sequence[str]) -> bool:
    norm = rel_posix.replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    for pat in patterns:
        p = pat.replace("\\", "/").strip()
        while p.startswith("./"):
            p = p[2:]
        if not p:
            continue
        if _posix_glob_to_regex(p).match(norm):
            return True
    return False


def _is_wildcard_match_case(case: Any) -> bool:
    if getattr(case, "guard", None) is not None:
        return False
    pat = getattr(case, "pattern", None)
    return isinstance(pat, getattr(ast, "MatchAs", ())) and getattr(pat, "pattern", None) is None


def compute_function_cyclomatic_complexity(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    """Compute McCabe cyclomatic complexity for a Python function without double-counting nested defs."""
    complexity = 1
    for node in _walk_no_nested_defs(fn_node.body):
        if isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp)):
            complexity += 1
        elif isinstance(node, ast.BoolOp):
            complexity += max(0, len(node.values) - 1)
        elif isinstance(node, ast.comprehension):
            complexity += len(node.ifs)
        elif hasattr(ast, "Match") and isinstance(node, ast.Match):
            for case in node.cases:
                if not _is_wildcard_match_case(case):
                    complexity += 1
    return complexity


def compute_function_lines(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    """Compute inclusive source line span of a Python function definition."""
    end_ln = getattr(fn_node, "end_lineno", None) or fn_node.lineno
    return max(1, int(end_ln) - int(fn_node.lineno) + 1)


def scan_function_complexity(
    tree: ast.AST,
    *,
    lines: Sequence[str],
    rel_posix: str,
    max_lines: Optional[int],
    max_complexity: Optional[int],
    is_guard_module: bool = False,
) -> List[Dict[str, Any]]:
    """Scan Python functions/methods for per-function LOC and cyclomatic-complexity ceilings (#400)."""
    if _is_test_relpath(rel_posix):
        return []
    if max_lines is None and max_complexity is None:
        return []

    findings: List[Dict[str, Any]] = []

    def _visit_node(node: ast.AST, scope: Tuple[str, ...]) -> None:
        if isinstance(node, ast.ClassDef):
            next_scope = (*scope, node.name)
            for child in node.body:
                _visit_node(child, next_scope)
            return
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            qual = ".".join((*scope, node.name))
            fn_lines = compute_function_lines(node)
            fn_cc = compute_function_cyclomatic_complexity(node)
            over_lines = max_lines is not None and fn_lines > max_lines
            over_cc = max_complexity is not None and fn_cc > max_complexity
            if over_lines or over_cc:
                dec_lines = [int(getattr(d, "lineno", node.lineno)) for d in node.decorator_list]
                if not has_rule0_ok(lines, node.lineno, dec_lines):
                    span_start = min(dec_lines, default=int(node.lineno))
                    findings.append(
                        {
                            "file": rel_posix,
                            "line": int(node.lineno),
                            "span_start": span_start,
                            "end_line": int(getattr(node, "end_lineno", None) or node.lineno),
                            "func": qual,
                            "lines": fn_lines,
                            "max_lines": max_lines,
                            "complexity": fn_cc,
                            "max_complexity": max_complexity,
                            "is_guard_module": bool(is_guard_module),
                        }
                    )
            next_scope = (*scope, node.name, "<locals>")
            for child in node.body:
                _visit_node(child, next_scope)
            return
        for child in ast.iter_child_nodes(node):
            _visit_node(child, scope)

    _visit_node(tree, ())
    return findings


def format_function_complexity_violation(item: Mapping[str, Any], *, prefix: str = "[FunctionComplexity]") -> str:
    """Format a deterministic per-function LOC/complexity violation message."""
    breaches: List[str] = []
    max_lines = item.get("max_lines")
    fn_lines = int(item.get("lines", 0))
    if isinstance(max_lines, int) and fn_lines > max_lines:
        breaches.append(f"{fn_lines} lines > {max_lines}")
    max_cc = item.get("max_complexity")
    fn_cc = int(item.get("complexity", 0))
    if isinstance(max_cc, int) and fn_cc > max_cc:
        breaches.append(f"cyclomatic={fn_cc} > {max_cc}")
    detail = ", ".join(breaches) if breaches else f"{fn_lines} lines, cyclomatic={fn_cc}"
    hint = (
        "prefer a Trusted Choke-Point / Gateway helper + narrow AST ban over bespoke CFG complexity"
        if item.get("is_guard_module")
        else "decompose into cohesive helpers or a simpler structural pattern"
    )
    return f"{prefix} {item['file']}:{item['line']} `{item['func']}()` exceeds complexity ceiling ({detail}; {hint})"


def _collect_signal_aliases(tree: ast.AST) -> Tuple[Set[str], Set[str], Set[str], Set[str]]:
    """Collect aliases for `signal`, `signal.signal`, `functools`, and `functools.partial`."""
    sig_mod_aliases: Set[str] = set()
    sig_fn_aliases: Set[str] = set()
    ft_mod_aliases: Set[str] = set()
    partial_fn_aliases: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "signal":
                    sig_mod_aliases.add(alias.asname or "signal")
                elif alias.name == "functools":
                    ft_mod_aliases.add(alias.asname or "functools")
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            if node.module == "signal":
                for alias in node.names:
                    if alias.name == "signal":
                        sig_fn_aliases.add(alias.asname or "signal")
            elif node.module == "functools":
                for alias in node.names:
                    if alias.name == "partial":
                        partial_fn_aliases.add(alias.asname or "partial")
    return sig_mod_aliases, sig_fn_aliases, ft_mod_aliases, partial_fn_aliases


def _is_partial_call(
    node: ast.Call,
    ft_mod_aliases: Set[str],
    partial_fn_aliases: Set[str],
) -> bool:
    if isinstance(node.func, ast.Name) and node.func.id in partial_fn_aliases:
        return True
    if (
        isinstance(node.func, ast.Attribute)
        and node.func.attr == "partial"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id in ft_mod_aliases
    ):
        return True
    return False


def _is_signal_register_call(
    node: ast.Call,
    signal_mod_aliases: Set[str],
    signal_fn_aliases: Set[str],
) -> bool:
    if isinstance(node.func, ast.Name) and node.func.id in signal_fn_aliases:
        return True
    if (
        isinstance(node.func, ast.Attribute)
        and node.func.attr == "signal"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id in signal_mod_aliases
    ):
        return True
    return False


def _collect_scope_func_defs(stmts: Sequence[ast.stmt]) -> Dict[str, List[ast.FunctionDef | ast.AsyncFunctionDef]]:
    """Collect function defs in the current lexical scope (including inside if/try/with/loops) without entering nested defs/classes."""
    found: Dict[str, List[ast.FunctionDef | ast.AsyncFunctionDef]] = {}
    stack: List[ast.AST] = list(reversed(stmts))
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
            found.setdefault(cur.name, []).append(cur)
            continue
        if isinstance(cur, ast.ClassDef):
            continue
        for child in reversed(list(ast.iter_child_nodes(cur))):
            if isinstance(child, (ast.stmt, ast.excepthandler, ast.match_case)):
                stack.append(child)
    return found


def _collect_scope_class_defs(stmts: Sequence[ast.stmt]) -> Dict[str, List[ast.ClassDef]]:
    """Collect class defs in the current lexical scope without descending into nested defs/classes."""
    found: Dict[str, List[ast.ClassDef]] = {}
    stack: List[ast.AST] = list(reversed(stmts))
    while stack:
        cur = stack.pop()
        if isinstance(cur, ast.ClassDef):
            found.setdefault(cur.name, []).append(cur)
            continue
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for child in reversed(list(ast.iter_child_nodes(cur))):
            if isinstance(child, (ast.stmt, ast.excepthandler, ast.match_case)):
                stack.append(child)
    return found


def _resolve_enclosing_scopes(node: ast.AST, parent_map: Mapping[ast.AST, ast.AST]) -> List[ast.AST]:
    scopes: List[ast.AST] = []
    cur: Optional[ast.AST] = node
    while cur is not None:
        cur = parent_map.get(cur)
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Module)):
            scopes.append(cur)
    return scopes


def _resolve_legb_scopes(
    node: ast.AST,
    parent_map: Mapping[ast.AST, ast.AST],
    *,
    include_self: bool = False,
) -> List[ast.AST]:
    """Return Python LEGB lexical scopes (functions + module, skipping enclosing `ClassDef` bodies)."""
    scopes: List[ast.AST] = []
    if include_self and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module)):
        scopes.append(node)
    for sc in _resolve_enclosing_scopes(node, parent_map):
        if not isinstance(sc, ast.ClassDef):
            scopes.append(sc)
    return scopes


def _pick_nearest_def(
    defs: Sequence[ast.FunctionDef | ast.AsyncFunctionDef],
    before_line: int,
) -> ast.FunctionDef | ast.AsyncFunctionDef:
    prior = [d for d in defs if d.lineno <= before_line]
    return prior[-1] if prior else defs[-1]


def _resolve_signal_handler_def(
    handler_expr: ast.AST,
    call_node: ast.Call,
    parent_map: Mapping[ast.AST, ast.AST],
    scope_fn_cache: Dict[ast.AST, Dict[str, List[ast.FunctionDef | ast.AsyncFunctionDef]]],
    ft_mod_aliases: Set[str],
    partial_fn_aliases: Set[str],
) -> Optional[ast.FunctionDef | ast.AsyncFunctionDef]:
    target = handler_expr
    if isinstance(target, ast.Call) and _is_partial_call(target, ft_mod_aliases, partial_fn_aliases) and target.args:
        target = target.args[0]

    scopes = _resolve_enclosing_scopes(call_node, parent_map)
    if isinstance(target, ast.Name):
        fn_name = target.id
        for sc in scopes:
            if isinstance(sc, ast.ClassDef):
                continue
            fn_map = scope_fn_cache.get(sc)
            if fn_map is None:
                fn_map = _collect_scope_func_defs(getattr(sc, "body", ()))
                scope_fn_cache[sc] = fn_map
            if fn_name in fn_map:
                return _pick_nearest_def(fn_map[fn_name], call_node.lineno)
        return None

    if (
        isinstance(target, ast.Attribute)
        and isinstance(target.value, ast.Name)
        and target.value.id in ("self", "cls")
    ):
        method_name = target.attr
        for sc in scopes:
            if isinstance(sc, ast.ClassDef):
                fn_map = scope_fn_cache.get(sc)
                if fn_map is None:
                    fn_map = _collect_scope_func_defs(sc.body)
                    scope_fn_cache[sc] = fn_map
                if method_name in fn_map:
                    return _pick_nearest_def(fn_map[method_name], call_node.lineno)
                break
    return None


def _classify_exception_name(
    exc_name: str,
    *,
    lookup_scopes: Sequence[ast.AST],
    parent_map: Mapping[ast.AST, ast.AST],
    scope_cls_cache: Dict[ast.AST, Dict[str, List[ast.ClassDef]]],
    module_classes: Mapping[str, List[ast.ClassDef]],
    visited: Optional[Set[str]] = None,
) -> Tuple[str, List[int]]:
    """Return ``('exception' | 'base_exception' | 'unknown', def_linenos)`` for an exception symbol."""
    seen = set(visited) if visited is not None else set()
    clean = exc_name.strip()
    if not clean or clean in seen:
        return "unknown", []
    seen.add(clean)

    bare = clean
    is_builtin_qualified = False
    for pref in ("builtins.", "__builtins__."):
        if clean.startswith(pref):
            bare = clean[len(pref) :]
            is_builtin_qualified = True
            break

    if not is_builtin_qualified and "." not in clean:
        cls_def: Optional[ast.ClassDef] = None
        for sc in lookup_scopes:
            if isinstance(sc, ast.ClassDef):
                continue
            cls_map = scope_cls_cache.get(sc)
            if cls_map is None:
                cls_map = _collect_scope_class_defs(getattr(sc, "body", ()))
                scope_cls_cache[sc] = cls_map
            if bare in cls_map:
                cls_def = cls_map[bare][-1]
                break
        if cls_def is None and bare in module_classes:
            cls_def = module_classes[bare][-1]
        if cls_def is not None:
            base_scopes = _resolve_legb_scopes(cls_def, parent_map, include_self=False)
            saw_base_exc = False
            exc_chain_lines: List[int] = []
            for base_expr in cls_def.bases:
                base_name = _dotted_expr_name(base_expr)
                if not base_name:
                    continue
                kind, anc_lines = _classify_exception_name(
                    base_name,
                    lookup_scopes=base_scopes,
                    parent_map=parent_map,
                    scope_cls_cache=scope_cls_cache,
                    module_classes=module_classes,
                    visited=seen,
                )
                if kind == "exception":
                    b_start = getattr(base_expr, "lineno", cls_def.lineno)
                    b_end = getattr(base_expr, "end_lineno", None) or b_start
                    for ln in (cls_def.lineno, *range(b_start, b_end + 1), *anc_lines):
                        if ln not in exc_chain_lines:
                            exc_chain_lines.append(ln)
                elif kind == "base_exception":
                    saw_base_exc = True
            if exc_chain_lines:
                return "exception", exc_chain_lines
            return ("base_exception" if saw_base_exc else "unknown"), [cls_def.lineno]

    if is_builtin_qualified or "." not in clean:
        builtin_obj = getattr(builtins, bare, None)
        if isinstance(builtin_obj, type):
            if issubclass(builtin_obj, Exception):
                return "exception", []
            if issubclass(builtin_obj, BaseException):
                return "base_exception", []

    return "unknown", []


def scan_signal_handler_base_exceptions(
    tree: ast.AST,
    *,
    lines: Sequence[str],
    rel_posix: str,
    parent_map: Optional[Mapping[ast.AST, ast.AST]] = None,
) -> List[Dict[str, Any]]:
    """Flag `signal.signal(...)` handlers that raise `Exception` subclasses instead of `BaseException`."""
    signal_mod_aliases, signal_fn_aliases, ft_mod_aliases, partial_fn_aliases = _collect_signal_aliases(tree)
    if not signal_mod_aliases and not signal_fn_aliases:
        return []

    eff_parents: Mapping[ast.AST, ast.AST]
    if parent_map is not None:
        eff_parents = parent_map
    else:
        built: Dict[ast.AST, ast.AST] = {}
        for pnode in ast.walk(tree):
            for child in ast.iter_child_nodes(pnode):
                built[child] = pnode
        eff_parents = built

    module_classes = _collect_scope_class_defs(getattr(tree, "body", ()))
    scope_fn_cache: Dict[ast.AST, Dict[str, List[ast.FunctionDef | ast.AsyncFunctionDef]]] = {}
    scope_cls_cache: Dict[ast.AST, Dict[str, List[ast.ClassDef]]] = {}

    findings_by_key: Dict[Tuple[int, str], Dict[str, Any]] = {}

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if not _is_signal_register_call(node, signal_mod_aliases, signal_fn_aliases):
            continue
        handler_expr: Optional[ast.AST] = None
        if len(node.args) >= 2:
            handler_expr = node.args[1]
        else:
            for kw in node.keywords:
                if kw.arg == "handler":
                    handler_expr = kw.value
                    break
        if handler_expr is None:
            continue

        handler_def = _resolve_signal_handler_def(
            handler_expr,
            node,
            eff_parents,
            scope_fn_cache,
            ft_mod_aliases,
            partial_fn_aliases,
        )
        if handler_def is None:
            continue
        handler_legb_scopes = _resolve_legb_scopes(handler_def, eff_parents, include_self=True)

        for inner in _walk_no_nested_defs(handler_def.body):
            if not isinstance(inner, ast.Raise) or inner.exc is None:
                continue
            exc_target = inner.exc.func if isinstance(inner.exc, ast.Call) else inner.exc
            exc_name = _dotted_expr_name(exc_target)
            if not exc_name:
                continue
            kind, exc_def_lines = _classify_exception_name(
                exc_name,
                lookup_scopes=handler_legb_scopes,
                parent_map=eff_parents,
                scope_cls_cache=scope_cls_cache,
                module_classes=module_classes,
            )
            if kind != "exception":
                continue
            reg_end = getattr(node, "end_lineno", None) or node.lineno
            reg_span = list(range(node.lineno, reg_end + 1))
            raise_end = getattr(inner, "end_lineno", None) or inner.lineno
            raise_span = list(range(inner.lineno, raise_end + 1))
            extra_lns = [*raise_span, *reg_span, handler_def.lineno, *exc_def_lines]
            if has_rule0_ok(lines, inner.lineno, extra_lns):
                continue
            dedup_key = (inner.lineno, exc_name)
            existing = findings_by_key.get(dedup_key)
            if existing is not None:
                for rln in reg_span:
                    if rln not in existing["reg_lines"]:
                        existing["reg_lines"].append(rln)
                existing["reg_lines"].sort()
                existing["reg_line"] = existing["reg_lines"][0]
                continue
            findings_by_key[dedup_key] = {
                "file": rel_posix,
                "line": inner.lineno,
                "end_line": raise_end,
                "reg_line": node.lineno,
                "reg_lines": reg_span,
                "handler_line": handler_def.lineno,
                "exc_def_line": exc_def_lines[0] if exc_def_lines else None,
                "exc_def_lines": list(exc_def_lines),
                "handler": handler_def.name,
                "exception": exc_name,
            }

    findings = list(findings_by_key.values())
    findings.sort(key=lambda item: (int(item["line"]), str(item["exception"])))
    return findings


def format_signal_handler_exception_violation(
    item: Mapping[str, Any],
    *,
    prefix: str = "[SignalHandlerException]",
) -> str:
    """Format a deterministic signal-handler `Exception` inheritance violation message."""
    return (
        f"{prefix} {item['file']}:{item['line']} signal handler `{item['handler']}()` "
        f"(registered at line {item['reg_line']}) raises `{item['exception']}` which inherits from "
        f"`Exception` and can be swallowed by callee/forked-worker `except Exception:` handlers — "
        f"inherit from `BaseException` instead (or annotate `# rule0-ok:`)"
    )
