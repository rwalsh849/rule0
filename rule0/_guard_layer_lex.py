"""Comment/docstring lexing and multi-language import extraction for Layer Gravity (`guard_engine`, `#288`).

Pure Python standard library (`0s` startup). Supports Python (AST/tokenize),
JavaScript/TypeScript, Rust, and Java comment-stripped import extraction and forbidden-spec matching.
"""

from __future__ import annotations

import ast
import io
import os
from pathlib import Path
import re
import tokenize
from typing import List, Optional, Sequence, Set, Tuple

_JS_TS_EXTS: frozenset[str] = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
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
_JAVA_PACKAGE_RE = re.compile(
    r"""\bpackage\s+([A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*)\s*;"""
)
_JAVA_IMPORT_RE = re.compile(
    r"""\bimport\s+(static\s+)?([A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*(?:\s*\.\s*\*)?)\s*;"""
)
_JAVA_TYPE_STEM_RE = re.compile(r"^[A-Z][A-Za-z0-9_$]*$")


def _strip_dot_slash(raw: str) -> str:
    s = raw.replace("\\", "/").strip()
    while s.startswith("./"):
        s = s[2:]
    return s.rstrip("/")


def _split_lf_lines(text: str) -> List[str]:
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    if not norm:
        return []
    return norm.split("\n")


def match_layer_glob(rel_path: str, glob_pattern: str) -> bool:
    from rule0._guard_layer_gravity import match_layer_glob as _match_layer_glob
    return _match_layer_glob(rel_path, glob_pattern)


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


def strip_c_style_comments_preserving_lines(
    norm_source: str,
    *,
    is_rust: bool = False,
    is_java: bool = False,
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
                if is_java:
                    in_str = False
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

        # Java 15+ text blocks: """..."""
        if is_java and ch == '"' and norm_source[i : i + 3] == '"""':
            for _ in range(3):
                both_chars.append('"')
                code_chars.append(" ")
                str_chars.append('"')
                comment_chars.append(" ")
            i += 3
            while i < n:
                c = norm_source[i]
                if c == "\n":
                    _emit_newline()
                    i += 1
                    continue
                if c == "\\" and i + 1 < n:
                    esc_nxt = norm_source[i + 1]
                    both_chars.append(c)
                    code_chars.append(" ")
                    str_chars.append(c)
                    comment_chars.append(" ")
                    if esc_nxt == "\n":
                        _emit_newline()
                    else:
                        both_chars.append(esc_nxt)
                        code_chars.append(" ")
                        str_chars.append(esc_nxt)
                        comment_chars.append(" ")
                    i += 2
                    continue
                if c == '"' and norm_source[i : i + 3] == '"""':
                    while i + 3 < n and norm_source[i + 3] == '"':
                        both_chars.append('"')
                        code_chars.append(" ")
                        str_chars.append('"')
                        comment_chars.append(" ")
                        i += 1
                    for _ in range(3):
                        both_chars.append('"')
                        code_chars.append(" ")
                        str_chars.append('"')
                        comment_chars.append(" ")
                    i += 3
                    break
                both_chars.append(c)
                code_chars.append(" ")
                str_chars.append(c)
                comment_chars.append(" ")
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

        # Standard string/char literals (Java: "..." and '...'; JS/TS: "...", '...', `...`; Rust: "...")
        if ch == '"' or (is_java and ch == "'") or (not is_rust and not is_java and ch in ("'", "`")):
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
        if not is_rust and not is_java and ch == "/" and _js_prev_allows_regex(code_chars):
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


def strip_python_comments_and_docstrings(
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


def extract_python_imports(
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


def extract_js_imports(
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


def extract_rust_imports(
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


def extract_java_package(code_text: str) -> str:
    """Return normalized Java `package` declaration (e.g. `'com.acme.api'`) or `''`."""
    m = _JAVA_PACKAGE_RE.search(code_text)
    if not m:
        return ""
    return re.sub(r"\s+", "", m.group(1))


def _infer_java_source_root(rel_posix: str, pkg_name: str) -> str:
    """Infer repo-relative Java source root prefix (e.g. `'src/main/java'`) from file path & package."""
    norm_rel = _strip_dot_slash(rel_posix)
    parent = Path(norm_rel).parent.as_posix()
    if parent == ".":
        parent = ""
    if pkg_name:
        pkg_dir = pkg_name.replace(".", "/")
        if parent == pkg_dir:
            return ""
        if parent.endswith("/" + pkg_dir):
            return parent[: -(len(pkg_dir) + 1)]
    for marker in ("src/main/java", "src/test/java", "src/java"):
        if parent == marker or parent.startswith(marker + "/"):
            return marker
        idx = parent.find("/" + marker + "/")
        if idx != -1:
            return parent[: idx + 1 + len(marker)]
        if parent.endswith("/" + marker):
            return parent
    return ""


def _resolve_java_import_relpaths(
    rel_posix: str,
    imp_target: str,
    *,
    is_static: bool,
    pkg_name: str,
) -> Tuple[str, ...]:
    clean = re.sub(r"\s+", "", imp_target).strip()
    if not clean:
        return ()
    is_wildcard = clean.endswith(".*")
    base_spec = clean[:-2] if is_wildcard else clean
    parts = [p for p in base_spec.split(".") if p]
    if not parts:
        return ()

    java_src_root = _infer_java_source_root(rel_posix, pkg_name)
    prefixes: Tuple[str, ...] = (java_src_root, "") if java_src_root else ("",)

    cands: List[str] = []

    def _add_rel(subpath: str) -> None:
        for pref in prefixes:
            full = f"{pref}/{subpath}" if pref else subpath
            if full not in cands:
                cands.append(full)

    joined = "/".join(parts)
    if is_wildcard:
        # Wildcard package import (`import com.acme.db.*;`) or static wildcard (`import static com.acme.db.Repo.*;`)
        _add_rel(f"{joined}/*.java")
        if is_static:
            _add_rel(f"{joined}.java")
            if len(parts) >= 2:
                _add_rel(f"{'/'.join(parts[:-1])}.java")
    else:
        _add_rel(f"{joined}.java")
        # Static member import (`import static com.acme.db.Repo.find;`) or nested class (`Outer.Inner`)
        if len(parts) >= 2:
            _add_rel(f"{'/'.join(parts[:-1])}.java")
        if is_static and len(parts) >= 3:
            _add_rel(f"{'/'.join(parts[:-2])}.java")

    return tuple(cands)


def extract_java_imports(
    code_text: str,
    rel_posix: str,
    *,
    file_path: Optional[Path] = None,
    sibling_names: Optional[Sequence[str]] = None,
) -> List[Tuple[int, str, Tuple[str, ...]]]:
    """Extract Java `import [static] <fqcn|pkg.*>;` and intra-package sibling class references."""
    found: List[Tuple[int, str, Tuple[str, ...]]] = []
    seen: Set[Tuple[int, str]] = set()
    pkg_name = extract_java_package(code_text)

    # Track statement spans (`package ...;`, `import ...;`) and shadowed simple names imported from other packages
    header_spans: List[Tuple[int, int]] = []
    pkg_m = _JAVA_PACKAGE_RE.search(code_text)
    if pkg_m:
        header_spans.append((pkg_m.start(), pkg_m.end()))

    shadowed_simple_names: Set[str] = set()
    for m in _JAVA_IMPORT_RE.finditer(code_text):
        header_spans.append((m.start(), m.end()))
        is_static = bool(m.group(1))
        target = re.sub(r"\s+", "", m.group(2)).strip()
        if not target:
            continue
        ln = code_text.count("\n", 0, m.start(2)) + 1
        cands = _resolve_java_import_relpaths(rel_posix, target, is_static=is_static, pkg_name=pkg_name)
        if (ln, target) not in seen:
            seen.add((ln, target))
            found.append((ln, target, cands))
        if not is_static and not target.endswith(".*") and "." in target:
            imp_pkg, imp_simple = target.rsplit(".", 1)
            if imp_pkg != pkg_name:
                shadowed_simple_names.add(imp_simple)

    # Resolve intra-package sibling Java class references (same directory, no import required in Java)
    sibs: List[str] = []
    if sibling_names is not None:
        for raw_s in sibling_names:
            s = str(raw_s).strip()
            if _JAVA_TYPE_STEM_RE.match(s) and s not in shadowed_simple_names:
                sibs.append(s)
    elif file_path is not None and file_path.parent.is_dir():
        own_name = file_path.name
        try:
            entries = sorted(file_path.parent.iterdir(), key=lambda p: p.name)
        except OSError:
            entries = []
        for entry in entries:
            if entry.name == own_name or entry.suffix != ".java" or entry.is_symlink() or not entry.is_file():
                continue
            stem = entry.stem
            if _JAVA_TYPE_STEM_RE.match(stem) and stem not in shadowed_simple_names:
                sibs.append(stem)

    if sibs:
        parent_rel = Path(_strip_dot_slash(rel_posix)).parent.as_posix()
        pkg_dir = pkg_name.replace(".", "/") if pkg_name else ""
        sib_pat = re.compile(r"\b(" + "|".join(re.escape(s) for s in sorted(set(sibs), key=lambda x: (-len(x), x))) + r")\b")
        for m in sib_pat.finditer(code_text):
            start_off = m.start(1)
            if any(h0 <= start_off < h1 for h0, h1 in header_spans):
                continue
            # Skip member accesses like `obj.Sibling` or foreign FQCNs `other.pkg.Sibling`,
            # while allowing own-package FQCNs `<pkg_name>.Sibling`.
            k = start_off - 1
            while k >= 0 and code_text[k] in (" ", "\t"):
                k -= 1
            if k >= 0 and code_text[k] == ".":
                if not pkg_name:
                    continue
                prefix_slice = re.sub(r"\s+", "", code_text[max(0, k - len(pkg_name) - 16) : k])
                if not (prefix_slice == pkg_name or prefix_slice.endswith(pkg_name)):
                    continue
                # Ensure package prefix itself isn't part of a longer identifier (e.g. `mycom.acme`)
                if len(prefix_slice) > len(pkg_name):
                    prev_c = prefix_slice[-(len(pkg_name) + 1)]
                    if prev_c.isalnum() or prev_c in ("_", "$", "."):
                        continue
            sib_name = m.group(1)
            ln = code_text.count("\n", 0, start_off) + 1
            imp_display = f"{pkg_name}.{sib_name}" if pkg_name else sib_name
            sib_rel = f"{parent_rel}/{sib_name}.java" if parent_rel and parent_rel != "." else f"{sib_name}.java"
            cands_list: List[str] = [sib_rel]
            if pkg_dir:
                bare_sib = f"{pkg_dir}/{sib_name}.java"
                if bare_sib not in cands_list:
                    cands_list.append(bare_sib)
            if (ln, imp_display) not in seen:
                seen.add((ln, imp_display))
                found.append((ln, imp_display, tuple(cands_list)))

    return found


def import_matches_forbidden_spec(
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

    if "/" in norm_spec or "*" in norm_spec or norm_spec.endswith((".py", ".js", ".ts", ".tsx", ".mjs", ".cjs", ".rs", ".java")):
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
                    f"{spec_path}.java",
                )
            ):
                return True
    return False
