"""Declarative multi-stack Cascading Layer Gravity enforcement engine (`guard_engine`, `#260`).

Pure Python standard library (`0s` startup). Enforces repo-defined multi-stack architectural
layering across Python (AST/tokenize), JavaScript/TypeScript, and Rust (comment-stripped lexing):
  1. `forbidden_imports_above_layer` (per-stack cascading upward)
  2. `forbidden_patterns_above_layer` (comment/docstring-aware, per-stack cascading upward)
  3. `cross_stack_rules` (explicit forbidden import edges across distinct stacks)
  4. `layer_complexity_ratchet` (one-way mutable-global, handler LOC/branch, and file LOC caps)
"""

from __future__ import annotations

import ast
import io
import os
from pathlib import Path
import re
import subprocess
import tokenize
from typing import Dict, List, Optional, Sequence, Set, Tuple

from rule0._guard_advise import is_link_or_junction
from rule0.config import (
    LayerDef,
    LayerGravityConfig,
    ProjectConfig,
)

_RULE0_OK_COMMENT_RE = re.compile(r"\brule0-ok\s*:\s*\S+", re.IGNORECASE)
_JS_TS_EXTS: frozenset[str] = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
_RUST_EXTS: frozenset[str] = frozenset({".rs"})
_PYTHON_EXTS: frozenset[str] = frozenset({".py"})
_SUPPORTED_SOURCE_EXTS: frozenset[str] = _PYTHON_EXTS | _JS_TS_EXTS | _RUST_EXTS

_JS_REGEX_PREV_CHARS: frozenset[str] = frozenset("([{:;,=!&|^~+-*%<>?")
_JS_REGEX_PREV_KEYWORDS: frozenset[str] = frozenset(
    {"return", "case", "throw", "in", "of", "typeof", "void", "delete", "await", "yield", "new", "else", "do"}
)

_JS_IMPORT_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"""\b(?:import|export)\b[^;]*?\bfrom\s*['"]([^'"\n]+)['"]""", re.DOTALL),
    re.compile(r"""\bimport\s+['"]([^'"\n]+)['"]"""),
    re.compile(r"""\brequire\s*\(\s*['"]([^'"\n]+)['"]\s*\)""", re.DOTALL),
    re.compile(r"""\bimport\s*\(\s*['"]([^'"\n]+)['"]\s*\)""", re.DOTALL),
)
_RUST_USE_RE = re.compile(r"""\b(?:pub(?:\([^)]*\))?\s+)?use\s+([^;]+);""", re.DOTALL)
_RUST_EXTERN_CRATE_RE = re.compile(r"""\bextern\s+crate\s+([A-Za-z_][A-Za-z0-9_]*)""")
_RUST_MOD_DECL_RE = re.compile(r"""\b(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;""")

_UPPER_SNAKE_RE = re.compile(r"^_?[A-Z][A-Z0-9_]*$")
_JS_TOP_MUTABLE_RE = re.compile(r"""^\s*(?:export\s+)?(?:let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)""")
_RUST_STATIC_MUT_RE = re.compile(r"""^\s*(?:pub(?:\([^)]*\))?\s+)?static\s+mut\s+([A-Za-z_][A-Za-z0-9_]*)""")
_JS_NAMED_FUNC_RE = re.compile(
    r"""^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>]*>)?\s*\("""
)
_JS_ARROW_FUNC_RE = re.compile(
    r"""^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*:\s*[^=]+)?\s*=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)(?:\s*:\s*[^={]+)?\s*=>"""
)
_RUST_FN_START_RE = re.compile(
    r"""^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+(?:"[^"]*"\s+)?)?fn\s+([A-Za-z_][A-Za-z0-9_]*)"""
)
_BRACE_BRANCH_RE = re.compile(r"""\b(?:else\s+if|if|for|while|switch|match|catch)\b""")


def _strip_dot_slash(raw: str) -> str:
    """Normalize path separators and strip only leading `./` segments, preserving dot-directories."""
    s = raw.replace("\\", "/").strip()
    while s.startswith("./"):
        s = s[2:]
    return s


def _normalize_newlines(source: str) -> str:
    return source.replace("\r\n", "\n").replace("\r", "\n")


def _split_lf_lines(norm_source: str) -> List[str]:
    """Split strictly on `\\n` so line indices stay 1:1 with AST/tokenize and never split on `\\f`/`\\u2028`."""
    if not norm_source:
        return []
    if norm_source.endswith("\n"):
        return norm_source[:-1].split("\n")
    return norm_source.split("\n")


def _compile_path_glob(pattern: str) -> re.Pattern[str]:
    """Compile a POSIX glob (`**`, `*`, `?`, `[...]`) into a full-match regex."""
    norm = _strip_dot_slash(pattern)
    parts: List[str] = ["^"]
    i = 0
    n = len(norm)
    while i < n:
        ch = norm[i]
        if ch == "*":
            if i + 1 < n and norm[i + 1] == "*":
                if i + 2 < n and norm[i + 2] == "/":
                    parts.append("(?:.*/)?")
                    i += 3
                else:
                    parts.append(".*")
                    i += 2
            else:
                parts.append("[^/]*")
                i += 1
        elif ch == "?":
            parts.append("[^/]")
            i += 1
        elif ch == "[":
            j = i + 1
            if j < n and norm[j] in ("!", "^"):
                j += 1
            if j < n and norm[j] == "]":
                j += 1
            while j < n and norm[j] != "]" and norm[j] != "/":
                j += 1
            if j < n and norm[j] == "]":
                inner = norm[i + 1 : j]
                neg = inner.startswith("!") or inner.startswith("^")
                body = inner[1:] if neg else inner
                # Escape backslashes and inner brackets cleanly
                safe_body = body.replace("\\", "\\\\").replace("[", "\\[")
                parts.append(f"[{'^' if neg else ''}{safe_body}]")
                i = j + 1
            else:
                parts.append(re.escape(ch))
                i += 1
        else:
            parts.append(re.escape(ch))
            i += 1
    parts.append("$")
    return re.compile("".join(parts))


def match_layer_glob(rel_posix: str, pattern: str) -> bool:
    """Match a repo-relative POSIX file path against a layer glob or exact directory/file path."""
    norm_rel = _strip_dot_slash(rel_posix)
    norm_pat = _strip_dot_slash(pattern).rstrip("/")
    if not norm_pat:
        return False
    if norm_pat == ".":
        return bool(norm_rel)
    if norm_rel == norm_pat or norm_rel.startswith(norm_pat + "/"):
        return True
    if not any(ch in norm_pat for ch in ("*", "?", "[")):
        return False
    return bool(_compile_path_glob(norm_pat).match(norm_rel))


def _resolve_stack_layer_members(
    lg: LayerGravityConfig,
    spec: str,
) -> List[Tuple[str, int, LayerDef]]:
    """Expand `<stack>.<layer>` or `<stack>.*` into matching `(stack_name, layer_idx, LayerDef)` tuples."""
    if "." not in spec:
        return []
    stack_name, layer_part = spec.split(".", 1)
    layers = lg.stacks.get(stack_name)
    if not layers:
        return []
    if layer_part == "*":
        return [(stack_name, idx, ldef) for idx, ldef in enumerate(layers)]
    return [(stack_name, idx, ldef) for idx, ldef in enumerate(layers) if ldef.name == layer_part]


def _classify_file_layers(
    rel_posix: str,
    lg: LayerGravityConfig,
) -> List[Tuple[str, int, str]]:
    """Return all `(stack_name, layer_idx, layer_name)` entries owning `rel_posix`."""
    hits: List[Tuple[str, int, str]] = []
    for stack_name, layers in sorted(lg.stacks.items()):
        for idx, ldef in enumerate(layers):
            if any(match_layer_glob(rel_posix, pat) for pat in ldef.paths):
                hits.append((stack_name, idx, ldef.name))
    return hits


def _walk_layer_gravity_files(
    root: Path,
    lg: LayerGravityConfig,
    skip_dirs: Set[str],
) -> List[Tuple[Path, str, List[Tuple[str, int, str]]]]:
    """Walk repo files matching any layer in `lg.stacks`, respecting `skip_dirs` and link confinement."""
    root_res = root.resolve()
    search_roots: Set[Path] = set()
    all_pats: List[str] = [
        pat for layers in lg.stacks.values() for ldef in layers for pat in ldef.paths
    ]
    for raw_pat in all_pats:
        norm = _strip_dot_slash(raw_pat).rstrip("/")
        if norm == ".":
            search_roots.add(root_res)
            continue
        static_parts: List[str] = []
        for part in norm.split("/"):
            if not part or any(ch in part for ch in ("*", "?", "[")):
                break
            static_parts.append(part)
        cand = root_res.joinpath(*static_parts) if static_parts else root_res
        if is_link_or_junction(cand):
            continue
        try:
            cand_res = cand.resolve()
            cand_res.relative_to(root_res)
        except (OSError, ValueError):
            continue
        if cand_res.exists():
            search_roots.add(cand_res)

    seen_files: Set[Path] = set()
    matched: List[Tuple[Path, str, List[Tuple[str, int, str]]]] = []

    def _consider(fp: Path) -> None:
        if is_link_or_junction(fp) or not fp.is_file():
            return
        try:
            fp_res = fp.resolve()
            rel = fp_res.relative_to(root_res).as_posix()
        except (OSError, ValueError):
            return
        if fp_res in seen_files:
            return
        if any(part in skip_dirs for part in Path(rel).parts):
            return
        seen_files.add(fp_res)
        owners = _classify_file_layers(rel, lg)
        if owners:
            matched.append((fp_res, rel, owners))

    for sroot in sorted(search_roots):
        if sroot.is_file():
            _consider(sroot)
        elif sroot.is_dir():
            for dirpath, dirnames, filenames in os.walk(sroot, followlinks=False):
                cur = Path(dirpath)
                dirnames[:] = sorted(
                    d for d in dirnames if d not in skip_dirs and not is_link_or_junction(cur / d)
                )
                for fn in sorted(filenames):
                    _consider(cur / fn)

    matched.sort(key=lambda item: item[1])
    return matched


def _line_has_rule0_ok(comment_lines: Sequence[str], lineno: int) -> bool:
    if 1 <= lineno <= len(comment_lines):
        return bool(_RULE0_OK_COMMENT_RE.search(comment_lines[lineno - 1]))
    return False


def _rust_raw_string_prefix_end(source: str, idx: int) -> Optional[Tuple[int, int]]:
    """If `source[idx:]` starts a Rust raw string (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`), return `(quote_idx, hashes)`."""
    n = len(source)
    if idx > 0 and (source[idx - 1].isalnum() or source[idx - 1] == "_"):
        return None
    j = idx
    if source[j] in ("b", "c") and j + 1 < n and source[j + 1] == "r":
        j += 2
    elif source[j] == "r":
        j += 1
    else:
        return None
    hashes = 0
    while j < n and source[j] == "#":
        hashes += 1
        j += 1
    if j < n and source[j] == '"':
        return j, hashes
    return None


def _rust_char_literal_end(source: str, quote_idx: int) -> Optional[int]:
    """If `source[quote_idx]` opens a valid Rust char/byte literal (`'a'`, `'\\n'`, `'\\x7f'`, `'\\u{...}'`), return closing quote idx."""
    n = len(source)
    if quote_idx + 2 >= n:
        return None
    nxt = source[quote_idx + 1]
    if nxt == "\n" or nxt == "'":
        return None
    if nxt == "\\":
        j = quote_idx + 2
        if j >= n:
            return None
        esc = source[j]
        if esc in ("n", "r", "t", "\\", "'", '"', "0"):
            return j + 1 if (j + 1 < n and source[j + 1] == "'") else None
        if esc == "x" and j + 3 < n and source[j + 3] == "'":
            return j + 3
        if esc == "u" and j + 1 < n and source[j + 1] == "{":
            close_brace = source.find("}", j + 2)
            if close_brace != -1 and close_brace + 1 < n and source[close_brace + 1] == "'":
                return close_brace + 1
        return None
    if source[quote_idx + 2] == "'":
        return quote_idx + 2
    return None


def _js_prev_allows_regex(code_chars: Sequence[str]) -> bool:
    """Return True if the last non-whitespace token in `code_chars` permits a JS/TS regex literal."""
    k = len(code_chars) - 1
    while k >= 0 and code_chars[k] in (" ", "\t", "\n"):
        k -= 1
    if k < 0:
        return True
    last_ch = code_chars[k]
    if last_ch in _JS_REGEX_PREV_CHARS:
        return True
    if last_ch.isalnum() or last_ch in ("_", "$"):
        start = k
        while start > 0 and (code_chars[start - 1].isalnum() or code_chars[start - 1] in ("_", "$")):
            start -= 1
        word = "".join(code_chars[start : k + 1])
        return word in _JS_REGEX_PREV_KEYWORDS
    return False


def _strip_c_style_comments_preserving_lines(
    norm_source: str,
    *,
    is_rust: bool = False,
) -> Tuple[str, str, str, List[str]]:
    """Return `(both_text, code_text, str_text, comment_lines)` with exact 1:1 `\\n` line alignment."""
    both_chars: List[str] = []
    code_chars: List[str] = []
    str_chars: List[str] = []
    comment_chars: List[str] = []

    i = 0
    n = len(norm_source)
    in_str = False
    str_ch = ""

    def _emit_newline() -> None:
        both_chars.append("\n")
        code_chars.append("\n")
        str_chars.append("\n")
        comment_chars.append("\n")

    while i < n:
        ch = norm_source[i]
        nxt = norm_source[i + 1] if i + 1 < n else ""

        if in_str:
            if ch == "\n":
                _emit_newline()
                i += 1
                continue
            both_chars.append(ch)
            code_chars.append(" ")
            str_chars.append(ch)
            comment_chars.append(" ")
            if ch == "\\" and i + 1 < n:
                esc_nxt = norm_source[i + 1]
                if esc_nxt == "\n":
                    _emit_newline()
                else:
                    both_chars.append(esc_nxt)
                    code_chars.append(" ")
                    str_chars.append(esc_nxt)
                    comment_chars.append(" ")
                i += 2
                continue
            if ch == str_ch:
                in_str = False
            i += 1
            continue

        # Rust raw strings: r"...", r#"..."#, br#"..."#, cr#"..."#
        if is_rust and ch in ("r", "b", "c"):
            raw_info = _rust_raw_string_prefix_end(norm_source, i)
            if raw_info is not None:
                q_idx, hashes = raw_info
                # Emit prefix + opening quote
                for k in range(i, q_idx + 1):
                    c = norm_source[k]
                    both_chars.append(c)
                    code_chars.append(" ")
                    str_chars.append(c)
                    comment_chars.append(" ")
                i = q_idx + 1
                closing = '"' + ("#" * hashes)
                clen = len(closing)
                while i < n:
                    if norm_source[i : i + clen] == closing:
                        for c in closing:
                            both_chars.append(c)
                            code_chars.append(" ")
                            str_chars.append(c)
                            comment_chars.append(" ")
                        i += clen
                        break
                    c = norm_source[i]
                    if c == "\n":
                        _emit_newline()
                    else:
                        both_chars.append(c)
                        code_chars.append(" ")
                        str_chars.append(c)
                        comment_chars.append(" ")
                    i += 1
                continue

        # Rust char/byte literals vs lifetimes ('a, 'static, '_)
        if is_rust and ch == "'":
            end_q = _rust_char_literal_end(norm_source, i)
            if end_q is not None:
                for k in range(i, end_q + 1):
                    c = norm_source[k]
                    both_chars.append(c)
                    code_chars.append(" ")
                    str_chars.append(c)
                    comment_chars.append(" ")
                i = end_q + 1
                continue
            # Lifetime token: keep as code
            both_chars.append(ch)
            code_chars.append(ch)
            str_chars.append(" ")
            comment_chars.append(" ")
            i += 1
            continue

        # Standard string literals
        if ch == '"' or (not is_rust and ch in ("'", "`")):
            in_str = True
            str_ch = ch
            both_chars.append(ch)
            code_chars.append(" ")
            str_chars.append(ch)
            comment_chars.append(" ")
            i += 1
            continue

        # Line comment //
        if ch == "/" and nxt == "/":
            i += 2
            both_chars.extend((" ", " "))
            code_chars.extend((" ", " "))
            str_chars.extend((" ", " "))
            comment_chars.extend((" ", " "))
            while i < n and norm_source[i] != "\n":
                both_chars.append(" ")
                code_chars.append(" ")
                str_chars.append(" ")
                comment_chars.append(norm_source[i])
                i += 1
            continue

        # Block comment /* ... */ (nested in Rust)
        if ch == "/" and nxt == "*":
            depth = 1
            i += 2
            both_chars.extend((" ", " "))
            code_chars.extend((" ", " "))
            str_chars.extend((" ", " "))
            comment_chars.extend((" ", " "))
            while i < n and depth > 0:
                if is_rust and norm_source[i : i + 2] == "/*":
                    depth += 1
                    both_chars.extend((" ", " "))
                    code_chars.extend((" ", " "))
                    str_chars.extend((" ", " "))
                    comment_chars.extend((" ", " "))
                    i += 2
                elif norm_source[i : i + 2] == "*/":
                    depth -= 1
                    both_chars.extend((" ", " "))
                    code_chars.extend((" ", " "))
                    str_chars.extend((" ", " "))
                    comment_chars.extend((" ", " "))
                    i += 2
                else:
                    c = norm_source[i]
                    if c == "\n":
                        _emit_newline()
                    else:
                        both_chars.append(" ")
                        code_chars.append(" ")
                        str_chars.append(" ")
                        comment_chars.append(c)
                    i += 1
            continue

        # JS/TS regex literal /.../flags
        if not is_rust and ch == "/" and _js_prev_allows_regex(code_chars):
            j = i + 1
            in_class = False
            closed = False
            while j < n and norm_source[j] != "\n":
                rc = norm_source[j]
                if rc == "\\" and j + 1 < n and norm_source[j + 1] != "\n":
                    j += 2
                    continue
                if rc == "[":
                    in_class = True
                elif rc == "]" and in_class:
                    in_class = False
                elif rc == "/" and not in_class:
                    closed = True
                    j += 1
                    while j < n and norm_source[j].isalpha():
                        j += 1
                    break
                j += 1
            if closed:
                for k in range(i, j):
                    c = norm_source[k]
                    both_chars.append(c)
                    code_chars.append(" ")
                    str_chars.append(c)
                    comment_chars.append(" ")
                i = j
                continue

        if ch == "\n":
            _emit_newline()
        else:
            both_chars.append(ch)
            code_chars.append(ch)
            str_chars.append(" ")
            comment_chars.append(" ")
        i += 1

    return (
        "".join(both_chars),
        "".join(code_chars),
        "".join(str_chars),
        _split_lf_lines("".join(comment_chars)),
    )


def _python_docstring_spans(tree: ast.AST) -> List[Tuple[int, int, int, int]]:
    """Collect `(lineno, col_offset, end_lineno, end_col_offset)` spans of docstrings."""
    spans: List[Tuple[int, int, int, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.body:
                first = node.body[0]
                if (
                    isinstance(first, ast.Expr)
                    and isinstance(first.value, ast.Constant)
                    and isinstance(first.value.value, str)
                ):
                    v = first.value
                    erow = int(getattr(v, "end_lineno", v.lineno) or v.lineno)
                    ecol = int(getattr(v, "end_col_offset", v.col_offset) or v.col_offset)
                    spans.append((v.lineno, v.col_offset, erow, ecol))
    return spans


def _token_in_doc_spans(
    srow: int,
    scol: int,
    doc_spans: Sequence[Tuple[int, int, int, int]],
) -> bool:
    for dr0, dc0, dr1, dc1 in doc_spans:
        if (dr0, dc0) <= (srow, scol) <= (dr1, dc1):
            return True
    return False


def _strip_python_comments_and_docstrings(
    norm_source: str,
    tree: ast.AST,
) -> Tuple[List[str], List[str], List[str], List[str]]:
    """Return `(both_lines, code_lines, str_lines, comment_lines)` skipping comments and docstrings."""
    raw_lines = _split_lf_lines(norm_source)
    if not raw_lines:
        return [], [], [], []
    both_chars: List[List[str]] = [list(ln) for ln in raw_lines]
    code_chars: List[List[str]] = [list(ln) for ln in raw_lines]
    str_chars: List[List[str]] = [[" "] * len(ln) for ln in raw_lines]
    comment_chars: List[List[str]] = [[" "] * len(ln) for ln in raw_lines]
    doc_spans = _python_docstring_spans(tree)

    fstr_types: Set[int] = set()
    for attr in ("FSTRING_START", "FSTRING_MIDDLE", "FSTRING_END"):
        tval = getattr(tokenize, attr, None)
        if isinstance(tval, int):
            fstr_types.add(tval)

    def _blank_span(buf: List[List[str]], srow: int, scol: int, erow: int, ecol: int) -> None:
        for r in range(srow, erow + 1):
            idx = r - 1
            if not (0 <= idx < len(buf)):
                continue
            row_buf = buf[idx]
            c0 = scol if r == srow else 0
            c1 = ecol if r == erow else len(row_buf)
            for c in range(max(0, c0), min(len(row_buf), c1)):
                row_buf[c] = " "

    def _copy_span(dst: List[List[str]], srow: int, scol: int, erow: int, ecol: int) -> None:
        for r in range(srow, erow + 1):
            idx = r - 1
            if not (0 <= idx < len(dst)):
                continue
            src_ln = raw_lines[idx]
            dst_buf = dst[idx]
            c0 = scol if r == srow else 0
            c1 = ecol if r == erow else len(src_ln)
            for c in range(max(0, c0), min(len(src_ln), c1)):
                dst_buf[c] = src_ln[c]

    try:
        for tok in tokenize.generate_tokens(io.StringIO(norm_source).readline):
            ttype, _tstr, (srow, scol), (erow, ecol), _line = tok
            if ttype == tokenize.COMMENT:
                _blank_span(both_chars, srow, scol, erow, ecol)
                _blank_span(code_chars, srow, scol, erow, ecol)
                _copy_span(comment_chars, srow, scol, erow, ecol)
            elif ttype == tokenize.STRING:
                if _token_in_doc_spans(srow, scol, doc_spans):
                    _blank_span(both_chars, srow, scol, erow, ecol)
                    _blank_span(code_chars, srow, scol, erow, ecol)
                else:
                    _blank_span(code_chars, srow, scol, erow, ecol)
                    _copy_span(str_chars, srow, scol, erow, ecol)
            elif ttype in fstr_types:
                _blank_span(code_chars, srow, scol, erow, ecol)
                _copy_span(str_chars, srow, scol, erow, ecol)
    except (tokenize.TokenError, IndentationError):
        return raw_lines, raw_lines, ["" for _ in raw_lines], ["" for _ in raw_lines]

    return (
        ["".join(row) for row in both_chars],
        ["".join(row) for row in code_chars],
        ["".join(row) for row in str_chars],
        ["".join(row) for row in comment_chars],
    )


def _resolve_python_relative_import(file_rel_posix: str, level: int, module: Optional[str]) -> str:
    parts = file_rel_posix.replace("\\", "/").split("/")
    if not parts:
        return module or ""
    pkg_parts = parts[:-1]
    if level > 1:
        trim = level - 1
        pkg_parts = pkg_parts[:-trim] if trim <= len(pkg_parts) else []
    if module:
        return ".".join([*pkg_parts, module]) if pkg_parts else module
    return ".".join(pkg_parts)


def _extract_python_imports(
    tree: ast.AST,
    rel_posix: str,
) -> List[Tuple[int, str, Tuple[str, ...]]]:
    """Return `(lineno, display_mod, candidate_relpaths)` for every import in a Python AST."""
    found: List[Tuple[int, str, Tuple[str, ...]]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod = alias.name
                alias_ln = int(getattr(alias, "lineno", node.lineno) or node.lineno)
                joined = mod.replace(".", "/")
                found.append((alias_ln, mod, (f"{joined}.py", f"{joined}/__init__.py")))
        elif isinstance(node, ast.ImportFrom):
            lvl = int(getattr(node, "level", 0) or 0)
            base_mod = (
                _resolve_python_relative_import(rel_posix, lvl, node.module)
                if lvl > 0
                else (node.module or "")
            )
            if base_mod:
                joined = base_mod.replace(".", "/")
                cands = (f"{joined}.py", f"{joined}/__init__.py")
                found.append((node.lineno, base_mod, cands))
                for alias in node.names:
                    if alias.name != "*":
                        alias_ln = int(getattr(alias, "lineno", node.lineno) or node.lineno)
                        sub = f"{base_mod}.{alias.name}"
                        sub_j = sub.replace(".", "/")
                        found.append((alias_ln, sub, (f"{sub_j}.py", f"{sub_j}/__init__.py")))
                        if alias_ln != node.lineno:
                            found.append((alias_ln, base_mod, cands))
            else:
                for alias in node.names:
                    if alias.name != "*":
                        alias_ln = int(getattr(alias, "lineno", node.lineno) or node.lineno)
                        sub = alias.name
                        sub_j = sub.replace(".", "/")
                        found.append((alias_ln, sub, (f"{sub_j}.py", f"{sub_j}/__init__.py")))
    return found


def _resolve_js_import_relpaths(rel_posix: str, spec: str) -> Tuple[str, ...]:
    clean = spec.strip()
    if not clean:
        return ()
    if clean.startswith("."):
        base_dir = Path(rel_posix).parent
        joined = os.path.normpath((base_dir / clean).as_posix()).replace("\\", "/")
    else:
        joined = _strip_dot_slash(clean)
    if Path(joined).suffix.lower() in _JS_TS_EXTS:
        return (joined,)
    return (
        f"{joined}.ts",
        f"{joined}.tsx",
        f"{joined}.js",
        f"{joined}.jsx",
        f"{joined}.mjs",
        f"{joined}.cjs",
        f"{joined}/index.ts",
        f"{joined}/index.tsx",
        f"{joined}/index.js",
        f"{joined}/index.jsx",
        f"{joined}/index.mjs",
        f"{joined}/index.cjs",
    )


def _extract_js_imports(
    both_text: str,
    code_text: str,
    rel_posix: str,
) -> List[Tuple[int, str, Tuple[str, ...]]]:
    found: List[Tuple[int, str, Tuple[str, ...]]] = []
    seen: Set[Tuple[int, str]] = set()
    for pat in _JS_IMPORT_PATTERNS:
        for m in pat.finditer(both_text):
            # Ignore matches whose keyword starts inside a string/regex literal
            if m.start() >= len(code_text) or code_text[m.start()] == " ":
                continue
            spec = m.group(1).strip()
            if not spec:
                continue
            spec_ln = both_text.count("\n", 0, m.start(1)) + 1
            stmt_ln = both_text.count("\n", 0, m.start()) + 1
            cands = _resolve_js_import_relpaths(rel_posix, spec)
            if (spec_ln, spec) not in seen:
                seen.add((spec_ln, spec))
                found.append((spec_ln, spec, cands))
            if stmt_ln != spec_ln and (stmt_ln, spec) not in seen:
                seen.add((stmt_ln, spec))
                found.append((stmt_ln, spec, cands))
    return found


def _split_top_level_commas(text: str) -> List[Tuple[int, str]]:
    """Split a Rust brace-group body on top-level commas, preserving relative offsets."""
    items: List[Tuple[int, str]] = []
    depth = 0
    start = 0
    for idx, ch in enumerate(text):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            items.append((start, text[start:idx]))
            start = idx + 1
    if start < len(text):
        items.append((start, text[start:]))
    return items


def _expand_rust_use_tree(prefix: str, expr: str, base_offset: int) -> List[Tuple[int, str]]:
    """Recursively expand Rust `use` trees (including nested `{a, b::{c, d as e}, self}`)."""
    stripped = expr.strip()
    if not stripped:
        return []
    lead_ws = len(expr) - len(expr.lstrip())
    cur_off = base_offset + lead_ws
    brace_idx = stripped.find("{")
    if brace_idx == -1:
        clean = stripped.split(" as ")[0].strip()
        if not clean:
            return []
        if clean == "self":
            return [(cur_off, prefix)] if prefix else []
        if clean == "*":
            return [(cur_off, prefix)] if prefix else []
        full = f"{prefix}::{clean}" if prefix else clean
        return [(cur_off, full)]

    close_idx = stripped.rfind("}")
    if close_idx <= brace_idx:
        return []
    head = stripped[:brace_idx].strip()
    if head.endswith("::"):
        head = head[:-2].strip()
    next_prefix = f"{prefix}::{head}" if (prefix and head) else (head or prefix)
    inner = stripped[brace_idx + 1 : close_idx]
    inner_base = cur_off + brace_idx + 1
    out: List[Tuple[int, str]] = []
    for rel_off, piece in _split_top_level_commas(inner):
        if piece.strip():
            out.extend(_expand_rust_use_tree(next_prefix, piece, inner_base + rel_off))
    return out


def _resolve_rust_import_relpaths(rel_posix: str, use_path: str) -> Tuple[str, ...]:
    clean = use_path.strip().split(" as ")[0].strip()
    parts = [p.strip() for p in clean.split("::") if p.strip() and p.strip() != "*"]
    if not parts:
        return ()
    cands: List[str] = []
    rel_parts = rel_posix.replace("\\", "/").split("/")
    src_root = ""
    if "src" in rel_parts:
        src_idx = rel_parts.index("src")
        src_root = "/".join(rel_parts[: src_idx + 1])

    def _add_path_and_parent(base: str, mod_parts: Sequence[str]) -> None:
        if not mod_parts:
            return
        sub = "/".join(mod_parts)
        pref = f"{base}/{sub}" if base else sub
        cands.extend((f"{pref}.rs", f"{pref}/mod.rs"))
        if len(mod_parts) >= 2:
            p_sub = "/".join(mod_parts[:-1])
            p_pref = f"{base}/{p_sub}" if base else p_sub
            cands.extend((f"{p_pref}.rs", f"{p_pref}/mod.rs"))

    if parts[0] == "crate" and len(parts) >= 2:
        _add_path_and_parent(src_root, parts[1:])
    elif parts[0] in ("self", "super"):
        # Determine current module directory
        file_stem = Path(rel_parts[-1]).stem if rel_parts else ""
        dir_parts = list(rel_parts[:-1])
        if file_stem not in ("mod", "lib", "main") and file_stem:
            cur_mod_parts = [*dir_parts, file_stem]
        else:
            cur_mod_parts = dir_parts
        idx = 0
        while idx < len(parts) and parts[idx] in ("self", "super"):
            if parts[idx] == "super" and cur_mod_parts:
                cur_mod_parts = cur_mod_parts[:-1]
            idx += 1
        rem = parts[idx:]
        base = "/".join(cur_mod_parts)
        _add_path_and_parent(base, rem)
    else:
        # External / workspace crate or local module
        _add_path_and_parent("", parts)
        if len(parts) >= 2:
            # Cargo workspace layout: `<crate_name>/src/<module>`
            _add_path_and_parent(f"{parts[0]}/src", parts[1:])
        if src_root:
            _add_path_and_parent(src_root, parts)

    # Deduplicate preserving order
    deduped: List[str] = []
    seen: Set[str] = set()
    for c in cands:
        if c not in seen:
            seen.add(c)
            deduped.append(c)
    return tuple(deduped)


def _extract_rust_imports(
    code_text: str,
    rel_posix: str,
) -> List[Tuple[int, str, Tuple[str, ...]]]:
    found: List[Tuple[int, str, Tuple[str, ...]]] = []
    seen: Set[Tuple[int, str]] = set()
    for m in _RUST_USE_RE.finditer(code_text):
        body = m.group(1)
        body_off = m.start(1)
        expanded = _expand_rust_use_tree("", body, body_off)
        for off, full_path in expanded:
            ln = code_text.count("\n", 0, off) + 1
            if (ln, full_path) not in seen:
                seen.add((ln, full_path))
                found.append((ln, full_path, _resolve_rust_import_relpaths(rel_posix, full_path)))
    for pat in (_RUST_EXTERN_CRATE_RE, _RUST_MOD_DECL_RE):
        for m in pat.finditer(code_text):
            raw_imp = m.group(1).strip()
            if not raw_imp:
                continue
            ln = code_text.count("\n", 0, m.start(1)) + 1
            if (ln, raw_imp) not in seen:
                seen.add((ln, raw_imp))
                found.append((ln, raw_imp, _resolve_rust_import_relpaths(rel_posix, raw_imp)))
    return found


def _import_matches_forbidden_spec(
    imp_name: str,
    candidate_relpaths: Sequence[str],
    forbidden_spec: str,
    *,
    source_roots: Sequence[str] = (),
) -> bool:
    """Return True if an import statement matches a forbidden module/package/path specification."""
    spec = forbidden_spec.strip()
    if not spec:
        return False
    norm_spec = _strip_dot_slash(spec)

    # Exact or prefix match on dotted Python / Rust `::` / slash JS imports (plus source_roots variants)
    imp_variants: List[str] = [imp_name]
    for sr in source_roots:
        sr_dot = sr.replace("/", ".")
        if imp_name.startswith(sr_dot + "."):
            imp_variants.append(imp_name[len(sr_dot) + 1 :])
        if imp_name.startswith(sr + "/"):
            imp_variants.append(imp_name[len(sr) + 1 :])

    for iv in imp_variants:
        if iv == spec:
            return True
        if iv.startswith(spec + ".") or iv.startswith(spec + "/") or iv.startswith(spec + "::"):
            return True
        if "/" in iv and (iv.endswith("/" + norm_spec) or norm_spec in iv.split("/")):
            if "/" in norm_spec or norm_spec == iv.rsplit("/", 1)[-1]:
                return True

    # Glob or path match against candidate relpaths (with optional source_roots prefix/strip)
    expanded_cands: List[str] = list(candidate_relpaths)
    for sr in source_roots:
        for c in candidate_relpaths:
            if not c.startswith(sr + "/"):
                expanded_cands.append(f"{sr}/{c}")
            else:
                expanded_cands.append(c[len(sr) + 1 :])

    if "/" in norm_spec or "*" in norm_spec or norm_spec.endswith((".py", ".js", ".ts", ".tsx", ".mjs", ".cjs", ".rs")):
        for cand in expanded_cands:
            if match_layer_glob(cand, norm_spec):
                return True
    else:
        spec_path = spec.replace(".", "/").replace("::", "/")
        for cand in expanded_cands:
            norm_c = _strip_dot_slash(cand)
            if (
                norm_c.startswith(spec_path + "/")
                or norm_c in (
                    f"{spec_path}.py",
                    f"{spec_path}/__init__.py",
                    f"{spec_path}.ts",
                    f"{spec_path}.tsx",
                    f"{spec_path}.js",
                    f"{spec_path}.jsx",
                    f"{spec_path}.mjs",
                    f"{spec_path}.cjs",
                    f"{spec_path}.rs",
                    f"{spec_path}/mod.rs",
                )
            ):
                return True
    return False


def _iter_assigned_names(target: ast.AST) -> List[str]:
    names: List[str] = []
    if isinstance(target, ast.Name):
        names.append(target.id)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            names.extend(_iter_assigned_names(elt))
    elif isinstance(target, ast.Starred):
        names.extend(_iter_assigned_names(target.value))
    return names


def _audit_python_complexity(
    tree: ast.Module,
    raw_lines: Sequence[str],
    comment_lines: Sequence[str],
    rel: str,
    stack_name: str,
    layer_name: str,
    *,
    max_mutable_globals: Optional[int],
    max_handler_lines: Optional[int],
    max_handler_branches: Optional[int],
    max_file_lines: Optional[int],
) -> List[Tuple[int, str]]:
    findings: List[Tuple[int, str]] = []
    if max_file_lines is not None and len(raw_lines) > max_file_lines:
        if not any(_line_has_rule0_ok(comment_lines, ln_i) for ln_i in range(1, min(6, len(comment_lines) + 1))):
            findings.append(
                (
                    1,
                    f"[LayerGravityComplexity] {rel}:1 ({stack_name}.{layer_name}) has {len(raw_lines)} lines "
                    f"(ratchet cap max_file_lines={max_file_lines})",
                )
            )

    if max_mutable_globals is not None:
        mut_names: List[Tuple[int, str]] = []
        for stmt in tree.body:
            if _line_has_rule0_ok(comment_lines, getattr(stmt, "lineno", 0)):
                continue
            if isinstance(stmt, ast.Assign):
                for tgt in stmt.targets:
                    for nm in _iter_assigned_names(tgt):
                        if not (nm.startswith("__") and nm.endswith("__")) and not _UPPER_SNAKE_RE.match(nm):
                            mut_names.append((stmt.lineno, nm))
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                nm = stmt.target.id
                ann_src = ast.unparse(stmt.annotation) if hasattr(ast, "unparse") else ""
                if (
                    not (nm.startswith("__") and nm.endswith("__"))
                    and not _UPPER_SNAKE_RE.match(nm)
                    and "Final" not in ann_src
                    and "TypeAlias" not in ann_src
                ):
                    mut_names.append((stmt.lineno, nm))
        if len(mut_names) > max_mutable_globals:
            first_ln = mut_names[0][0]
            sample = ", ".join(nm for _ln, nm in mut_names[:5])
            findings.append(
                (
                    first_ln,
                    f"[LayerGravityComplexity] {rel}:{first_ln} ({stack_name}.{layer_name}) declares "
                    f"{len(mut_names)} mutable module-level global(s) [{sample}] "
                    f"(ratchet cap max_mutable_globals={max_mutable_globals})",
                )
            )

    if max_handler_lines is not None or max_handler_branches is not None:
        branch_types: Tuple[type, ...] = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.IfExp)
        if hasattr(ast, "Match"):
            branch_types = (*branch_types, ast.Match)
        if hasattr(ast, "TryStar"):
            branch_types = (*branch_types, ast.TryStar)

        def _count_branches(body: Sequence[ast.stmt]) -> int:
            count = 0
            stack_nodes: List[ast.AST] = list(body)
            while stack_nodes:
                cur = stack_nodes.pop()
                if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                if isinstance(cur, branch_types):
                    count += 1
                if isinstance(cur, ast.comprehension):
                    count += len(cur.ifs)
                stack_nodes.extend(ast.iter_child_nodes(cur))
            return count

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if _line_has_rule0_ok(comment_lines, node.lineno):
                continue
            end_ln = int(getattr(node, "end_lineno", node.lineno) or node.lineno)
            span = end_ln - node.lineno + 1
            if max_handler_lines is not None and span > max_handler_lines:
                findings.append(
                    (
                        node.lineno,
                        f"[LayerGravityComplexity] {rel}:{node.lineno} ({stack_name}.{layer_name}) handler "
                        f"`{node.name}` spans {span} lines (ratchet cap max_handler_lines={max_handler_lines})",
                    )
                )
            if max_handler_branches is not None:
                branches = _count_branches(node.body)
                if branches > max_handler_branches:
                    findings.append(
                        (
                            node.lineno,
                            f"[LayerGravityComplexity] {rel}:{node.lineno} ({stack_name}.{layer_name}) handler "
                            f"`{node.name}` has {branches} branch(es) (ratchet cap max_handler_branches={max_handler_branches})",
                        )
                    )
    return findings


def _match_brace_fn_header(line: str, is_rust: bool) -> Optional[Tuple[str, int]]:
    """Return `(fn_name, match_end_col)` if `line` begins a JS/TS or Rust function header."""
    if is_rust:
        m = _RUST_FN_START_RE.match(line)
        return (m.group(1), m.end()) if m else None
    m1 = _JS_NAMED_FUNC_RE.match(line)
    if m1:
        return (m1.group(1), m1.end() - 1)  # keep `(` for paren tracking
    m2 = _JS_ARROW_FUNC_RE.match(line)
    if m2:
        return (m2.group(1), m2.end())
    return None


def _audit_brace_lang_complexity(
    code_only_lines: Sequence[str],
    raw_lines: Sequence[str],
    comment_lines: Sequence[str],
    rel: str,
    stack_name: str,
    layer_name: str,
    *,
    is_rust: bool,
    max_mutable_globals: Optional[int],
    max_handler_lines: Optional[int],
    max_handler_branches: Optional[int],
    max_file_lines: Optional[int],
) -> List[Tuple[int, str]]:
    findings: List[Tuple[int, str]] = []
    if max_file_lines is not None and len(raw_lines) > max_file_lines:
        if not any(_line_has_rule0_ok(comment_lines, ln_i) for ln_i in range(1, min(6, len(comment_lines) + 1))):
            findings.append(
                (
                    1,
                    f"[LayerGravityComplexity] {rel}:1 ({stack_name}.{layer_name}) has {len(raw_lines)} lines "
                    f"(ratchet cap max_file_lines={max_file_lines})",
                )
            )

    mut_re = _RUST_STATIC_MUT_RE if is_rust else _JS_TOP_MUTABLE_RE

    mut_hits: List[Tuple[int, str]] = []
    depth = 0
    # pending_fn: (start_ln, fname, entry_depth, paren_depth, seen_paren)
    pending_fn: Optional[Tuple[int, str, int, int, bool]] = None
    # active_fn: (start_ln, fname, entry_depth, branches)
    active_fn: Optional[Tuple[int, str, int, int]] = None

    for lineno, line in enumerate(code_only_lines, start=1):
        if depth == 0 and max_mutable_globals is not None and not _line_has_rule0_ok(comment_lines, lineno):
            mm = mut_re.match(line)
            if mm:
                mut_hits.append((lineno, mm.group(1)))

        scan_start_col = 0
        if active_fn is None and pending_fn is None and (max_handler_lines is not None or max_handler_branches is not None):
            if not _line_has_rule0_ok(comment_lines, lineno):
                hdr = _match_brace_fn_header(line, is_rust)
                if hdr is not None:
                    fname, col_start = hdr
                    pending_fn = (lineno, fname, depth, 0, False)
                    scan_start_col = col_start

        # Track character-level braces/parens for pending function header vs active body
        line_branches = len(_BRACE_BRANCH_RE.findall(line))
        counted_branch_on_line = False
        cur_depth = depth
        for idx, ch in enumerate(line):
            if pending_fn is not None and idx >= scan_start_col:
                p_start, p_name, p_entry, p_parens, p_seen_paren = pending_fn
                if ch == "(":
                    pending_fn = (p_start, p_name, p_entry, p_parens + 1, True)
                elif ch == ")":
                    pending_fn = (p_start, p_name, p_entry, max(0, p_parens - 1), p_seen_paren)
                elif ch == ";" and p_parens == 0:
                    # Forward declaration / trait method signature without body
                    pending_fn = None
                elif ch == "{" and p_parens == 0:
                    active_fn = (p_start, p_name, cur_depth, 0)
                    pending_fn = None
                    cur_depth += 1
                    continue
                elif ch == "{":
                    cur_depth += 1
                    continue
                elif ch == "}":
                    cur_depth = max(0, cur_depth - 1)
                    continue
                continue

            if ch == "{":
                cur_depth += 1
            elif ch == "}":
                cur_depth = max(0, cur_depth - 1)
                if active_fn is not None:
                    a_start, a_name, a_entry, a_branches = active_fn
                    if cur_depth <= a_entry:
                        if not counted_branch_on_line:
                            a_branches += line_branches
                            counted_branch_on_line = True
                        span = lineno - a_start + 1
                        if max_handler_lines is not None and span > max_handler_lines:
                            findings.append(
                                (
                                    a_start,
                                    f"[LayerGravityComplexity] {rel}:{a_start} ({stack_name}.{layer_name}) handler "
                                    f"`{a_name}` spans {span} lines (ratchet cap max_handler_lines={max_handler_lines})",
                                )
                            )
                        if max_handler_branches is not None and a_branches > max_handler_branches:
                            findings.append(
                                (
                                    a_start,
                                    f"[LayerGravityComplexity] {rel}:{a_start} ({stack_name}.{layer_name}) handler "
                                    f"`{a_name}` has {a_branches} branch(es) (ratchet cap max_handler_branches={max_handler_branches})",
                                )
                            )
                        active_fn = None

        if active_fn is not None and not counted_branch_on_line:
            a_start, a_name, a_entry, a_branches = active_fn
            active_fn = (a_start, a_name, a_entry, a_branches + line_branches)
        depth = cur_depth

    if max_mutable_globals is not None and len(mut_hits) > max_mutable_globals:
        first_ln = mut_hits[0][0]
        sample = ", ".join(nm for _ln, nm in mut_hits[:5])
        findings.append(
            (
                first_ln,
                f"[LayerGravityComplexity] {rel}:{first_ln} ({stack_name}.{layer_name}) declares "
                f"{len(mut_hits)} mutable top-level global(s) [{sample}] "
                f"(ratchet cap max_mutable_globals={max_mutable_globals})",
            )
        )
    return findings


def _audit_single_file_layer_gravity(
    fp: Path,
    rel: str,
    owners: Sequence[Tuple[str, int, str]],
    lg: LayerGravityConfig,
    *,
    source_roots: Sequence[str],
    source_override: Optional[str] = None,
) -> List[Tuple[int, str]]:
    """Audit one file against all 4 `LayerGravityConfig` primitives, returning `(lineno, message)` pairs."""
    suffix = Path(rel).suffix.lower()
    if suffix not in _SUPPORTED_SOURCE_EXTS:
        return []

    raw_source = source_override if source_override is not None else fp.read_text(encoding="utf-8-sig", errors="replace")
    norm_source = _normalize_newlines(raw_source)
    raw_lines = _split_lf_lines(norm_source)
    findings: List[Tuple[int, str]] = []

    py_tree: Optional[ast.Module] = None
    if suffix in _PYTHON_EXTS:
        try:
            py_tree = ast.parse(norm_source, filename=rel)
        except SyntaxError as exc:
            return [(int(exc.lineno or 1), f"[LayerGravitySyntaxError] {rel}:{exc.lineno}: {exc.msg}")]
        both_lines, code_lines, str_lines, comment_lines = _strip_python_comments_and_docstrings(norm_source, py_tree)
        extracted_imports = _extract_python_imports(py_tree, rel)
    elif suffix in _RUST_EXTS:
        both_text, code_text, str_text, comment_lines = _strip_c_style_comments_preserving_lines(
            norm_source, is_rust=True
        )
        both_lines = _split_lf_lines(both_text)
        code_lines = _split_lf_lines(code_text)
        str_lines = _split_lf_lines(str_text)
        extracted_imports = _extract_rust_imports(code_text, rel)
    else:
        both_text, code_text, str_text, comment_lines = _strip_c_style_comments_preserving_lines(
            norm_source, is_rust=False
        )
        both_lines = _split_lf_lines(both_text)
        code_lines = _split_lf_lines(code_text)
        str_lines = _split_lf_lines(str_text)
        extracted_imports = _extract_js_imports(both_text, code_text, rel)

    owner_map: Dict[str, List[Tuple[int, str]]] = {}
    for st_name, l_idx, l_name in owners:
        owner_map.setdefault(st_name, []).append((l_idx, l_name))

    # 1. Primitive 1: forbidden_imports_above_layer (per-stack cascading)
    for imp_rule in lg.forbidden_imports_above_layer:
        layers = lg.stacks.get(imp_rule.stack, ())
        owner_idx = next((i for i, ld in enumerate(layers) if ld.name == imp_rule.layer), -1)
        if owner_idx < 0:
            continue
        above_hits = [(idx, nm) for idx, nm in owner_map.get(imp_rule.stack, ()) if idx > owner_idx]
        if not above_hits:
            continue
        rationale_s = f" ({imp_rule.rationale})" if imp_rule.rationale else ""
        seen_imp_hits: Set[Tuple[int, str, str]] = set()
        for lineno, imp_name, cands in extracted_imports:
            if _line_has_rule0_ok(comment_lines, lineno):
                continue
            for forb_mod in imp_rule.modules:
                if _import_matches_forbidden_spec(imp_name, cands, forb_mod, source_roots=source_roots):
                    for _f_idx, f_layer in above_hits:
                        sig = (lineno, f_layer, forb_mod)
                        if sig in seen_imp_hits:
                            continue
                        seen_imp_hits.add(sig)
                        findings.append(
                            (
                                lineno,
                                f"[LayerGravityImport] {rel}:{lineno} ({imp_rule.stack}.{f_layer}) imports "
                                f"`{imp_name}` which is restricted to `{imp_rule.stack}.{imp_rule.layer}` or lower{rationale_s}",
                            )
                        )

    # 2. Primitive 2: forbidden_patterns_above_layer (comment/docstring-aware, per-stack cascading)
    for pat_rule in lg.forbidden_patterns_above_layer:
        layers = lg.stacks.get(pat_rule.stack, ())
        owner_idx = next((i for i, ld in enumerate(layers) if ld.name == pat_rule.layer), -1)
        if owner_idx < 0:
            continue
        above_hits = [(idx, nm) for idx, nm in owner_map.get(pat_rule.stack, ()) if idx > owner_idx]
        if not above_hits:
            continue
        if pat_rule.target == "code_only":
            scan_lines = code_lines
        elif pat_rule.target == "strings_only":
            scan_lines = str_lines
        else:
            scan_lines = both_lines
        flags = re.IGNORECASE if pat_rule.case_insensitive else 0
        compiled = [(raw_p, re.compile(raw_p, flags)) for raw_p in pat_rule.patterns]
        rationale_s = f" ({pat_rule.rationale})" if pat_rule.rationale else ""
        seen_pat_hits: Set[Tuple[int, str, str]] = set()
        for lineno, line_txt in enumerate(scan_lines, start=1):
            if not line_txt.strip() or _line_has_rule0_ok(comment_lines, lineno):
                continue
            for raw_p, regex in compiled:
                if regex.search(line_txt):
                    for _f_idx, f_layer in above_hits:
                        sig = (lineno, f_layer, raw_p)
                        if sig in seen_pat_hits:
                            continue
                        seen_pat_hits.add(sig)
                        findings.append(
                            (
                                lineno,
                                f"[LayerGravityPattern] {rel}:{lineno} ({pat_rule.stack}.{f_layer}) matches "
                                f"forbidden pattern `{raw_p}` restricted to `{pat_rule.stack}.{pat_rule.layer}` or lower{rationale_s}",
                            )
                        )

    # 3. Primitive 3: cross_stack_rules (explicit isolation between stacks)
    for cs_rule in lg.cross_stack_rules:
        src_members = _resolve_stack_layer_members(lg, cs_rule.source)
        src_set = {(s, ld.name) for s, _i, ld in src_members}
        matched_src = [(st, nm) for st, _idx, nm in owners if (st, nm) in src_set]
        if not matched_src:
            continue
        forbidden_targets: List[Tuple[str, LayerDef]] = []
        for forb_spec in cs_rule.forbid:
            for dst_st, _d_idx, dst_ld in _resolve_stack_layer_members(lg, forb_spec):
                forbidden_targets.append((dst_st, dst_ld))
        if not forbidden_targets:
            continue
        rationale_s = f" ({cs_rule.rationale})" if cs_rule.rationale else ""
        seen_cs_hits: Set[Tuple[int, str, str, str]] = set()
        for lineno, imp_name, cands in extracted_imports:
            if _line_has_rule0_ok(comment_lines, lineno):
                continue
            expanded_cands = list(cands)
            for sr in source_roots:
                for c in cands:
                    if not c.startswith(sr + "/"):
                        expanded_cands.append(f"{sr}/{c}")
                    else:
                        expanded_cands.append(c[len(sr) + 1 :])
            for dst_st, dst_ld in forbidden_targets:
                hit_dst = any(
                    match_layer_glob(cand, pat) for cand in expanded_cands for pat in dst_ld.paths
                )
                if not hit_dst:
                    continue
                for src_st, src_l in matched_src:
                    sig = (lineno, f"{src_st}.{src_l}", f"{dst_st}.{dst_ld.name}", imp_name)
                    if sig in seen_cs_hits:
                        continue
                    seen_cs_hits.add(sig)
                    findings.append(
                        (
                            lineno,
                            f"[LayerGravityCrossStack] {rel}:{lineno} ({src_st}.{src_l}) imports `{imp_name}` "
                            f"from forbidden cross-stack layer `{dst_st}.{dst_ld.name}`{rationale_s}",
                        )
                    )

    # 4. Primitive 4: layer_complexity_ratchet
    for cx_rule in lg.layer_complexity_ratchet:
        matched_cx = [nm for _idx, nm in owner_map.get(cx_rule.stack, ()) if nm == cx_rule.layer]
        if not matched_cx:
            continue
        if py_tree is not None:
            findings.extend(
                _audit_python_complexity(
                    py_tree,
                    raw_lines,
                    comment_lines,
                    rel,
                    cx_rule.stack,
                    cx_rule.layer,
                    max_mutable_globals=cx_rule.max_mutable_globals,
                    max_handler_lines=cx_rule.max_handler_lines,
                    max_handler_branches=cx_rule.max_handler_branches,
                    max_file_lines=cx_rule.max_file_lines,
                )
            )
        else:
            findings.extend(
                _audit_brace_lang_complexity(
                    code_lines,
                    raw_lines,
                    comment_lines,
                    rel,
                    cx_rule.stack,
                    cx_rule.layer,
                    is_rust=suffix in _RUST_EXTS,
                    max_mutable_globals=cx_rule.max_mutable_globals,
                    max_handler_lines=cx_rule.max_handler_lines,
                    max_handler_branches=cx_rule.max_handler_branches,
                    max_file_lines=cx_rule.max_file_lines,
                )
            )

    findings.sort(key=lambda item: (item[0], item[1]))
    return findings


def _compute_source_roots(root: Path, cfg: ProjectConfig) -> Tuple[str, ...]:
    roots: List[str] = []
    for raw_d in (*cfg.rule0.strict_src_dirs, *cfg.rule0.scan_dirs):
        norm = _strip_dot_slash(str(raw_d or "")).rstrip("/")
        if norm and norm != "." and norm not in roots:
            cand = root / norm
            if cand.is_dir() and not (cand / "__init__.py").is_file():
                roots.append(norm)
    return tuple(roots)


def audit_repo_layer_gravity(
    repo_root: Path,
    config: ProjectConfig,
) -> List[str]:
    """Run all configured `rule0.layer_gravity` structural invariants across `repo_root`."""
    lg = config.rule0.layer_gravity
    if lg is None:
        return []
    root = Path(repo_root).resolve()
    skip_dirs = set(config.rule0.skip_dirs)
    source_roots = _compute_source_roots(root, config)
    violations: List[str] = []
    for fp, rel, owners in _walk_layer_gravity_files(root, lg, skip_dirs):
        file_findings = _audit_single_file_layer_gravity(fp, rel, owners, lg, source_roots=source_roots)
        violations.extend(msg for _ln, msg in file_findings)
    return violations


def _run_git_text(cmd: Sequence[str], *, timeout: float, encoding: str = "utf-8", label: str) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding=encoding,
            errors="replace",
            check=False,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"{label} failed: {exc}") from exc


def _collect_diff_added_all_lines(
    root: Path,
    *,
    resolved_base: Optional[str],
    staged: bool,
) -> Dict[str, Set[int]]:
    if staged:
        diff_cmd = [
            "git",
            "-C",
            str(root),
            "-c",
            "core.quotepath=false",
            "-c",
            "diff.noprefix=false",
            "diff",
            "--cached",
            "--no-renames",
            "--unified=0",
        ]
        diff_label = "staged index"
    else:
        if resolved_base is None:
            return {}
        diff_cmd = [
            "git",
            "-C",
            str(root),
            "-c",
            "core.quotepath=false",
            "-c",
            "diff.noprefix=false",
            "diff",
            "--no-renames",
            "--unified=0",
            resolved_base,
        ]
        diff_label = resolved_base
    proc = _run_git_text(diff_cmd, timeout=30.0, label=f"git diff (layer_gravity against {diff_label})")
    if proc.returncode != 0:
        raise RuntimeError(f"git diff (layer_gravity) failed against {diff_label}: {proc.stderr.strip()}")

    added_map: Dict[str, Set[int]] = {}
    cur_file: Optional[str] = None
    cur_line = 0
    for raw in proc.stdout.splitlines():
        if raw.startswith("+++ b/"):
            cur_file = raw[6:].strip()
            added_map.setdefault(cur_file, set())
        elif raw.startswith("@@ "):
            m = re.search(r"\+(\d+)(?:,(\d+))?", raw)
            if m:
                cur_line = int(m.group(1))
        elif cur_file is not None and raw.startswith("+") and not raw.startswith("+++"):
            added_map[cur_file].add(cur_line)
            cur_line += 1
        elif cur_file is not None and not raw.startswith("-"):
            cur_line += 1
    return added_map


def audit_diff_layer_gravity(
    repo_root: Path,
    config: ProjectConfig,
    *,
    resolved_base: Optional[str],
    staged: bool = False,
) -> List[str]:
    """Audit touched/untracked files matching `rule0.layer_gravity` in the active diff or staged index."""
    lg = config.rule0.layer_gravity
    if lg is None:
        return []
    root = Path(repo_root).resolve()
    skip_dirs = set(config.rule0.skip_dirs)
    source_roots = _compute_source_roots(root, config)

    added_map = _collect_diff_added_all_lines(root, resolved_base=resolved_base, staged=staged)
    untracked: Set[str] = set()
    if not staged:
        st = _run_git_text(
            ["git", "-C", str(root), "-c", "core.quotepath=false", "ls-files", "--others", "--exclude-standard"],
            timeout=15.0,
            label="git ls-files (layer_gravity)",
        )
        if st.returncode != 0:
            raise RuntimeError(f"git ls-files (layer_gravity) failed: {st.stderr.strip()}")
        for ln in st.stdout.splitlines():
            clean = _strip_dot_slash(ln)
            if clean and not (set(Path(clean).parts) & skip_dirs):
                untracked.add(clean)

    touched = sorted(set(added_map.keys()) | untracked)
    violations: List[str] = []
    for rel in touched:
        norm_rel = _strip_dot_slash(rel)
        if any(part in skip_dirs for part in Path(norm_rel).parts):
            continue
        owners = _classify_file_layers(norm_rel, lg)
        if not owners:
            continue
        if Path(norm_rel).suffix.lower() not in _SUPPORTED_SOURCE_EXTS:
            continue
        raw_fp = root / norm_rel
        added_lns = added_map.get(rel) or added_map.get(norm_rel) or set()
        source_override: Optional[str] = None
        if staged:
            blob = _run_git_text(
                ["git", "-C", str(root), "show", f":{norm_rel}"],
                timeout=15.0,
                encoding="utf-8-sig",
                label=f"git show :{norm_rel}",
            )
            if blob.returncode != 0:
                if added_lns:
                    violations.append(
                        f"[Diff LayerGravityReadError] {norm_rel}:1 unable to read staged blob: {blob.stderr.strip()}"
                    )
                continue
            source_override = blob.stdout
            fp = raw_fp
        else:
            if is_link_or_junction(raw_fp):
                continue
            try:
                fp = raw_fp.resolve()
                fp.relative_to(root)
            except (OSError, ValueError):
                continue
            if not fp.is_file():
                continue

        file_findings = _audit_single_file_layer_gravity(
            fp, norm_rel, owners, lg, source_roots=source_roots, source_override=source_override
        )
        for lineno, msg in file_findings:
            # Complexity ratchets and syntax errors apply to any touched file;
            # import/pattern/cross-stack apply on touched lines or untracked files.
            if (
                "[LayerGravityComplexity]" in msg
                or "[LayerGravitySyntaxError]" in msg
                or norm_rel in untracked
                or lineno in added_lns
            ):
                violations.append(msg.replace("[LayerGravity", "[Diff LayerGravity", 1))
    return violations
