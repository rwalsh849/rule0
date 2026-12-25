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
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from rule0.config import (
    LayerDef,
    LayerGravityConfig,
    ProjectConfig,
)

_POLYGLOT_RULE0_OK_RE = re.compile(r"(?:#|//|/\*)\s*rule0-ok\s*:\s*\S+", re.IGNORECASE)
_JS_TS_EXTS: frozenset[str] = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
_RUST_EXTS: frozenset[str] = frozenset({".rs"})
_PYTHON_EXTS: frozenset[str] = frozenset({".py"})
_SUPPORTED_SOURCE_EXTS: frozenset[str] = _PYTHON_EXTS | _JS_TS_EXTS | _RUST_EXTS

_JS_IMPORT_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"""\b(?:import|export)\s+(?:[^'"]*\s+from\s+)?['"]([^'"]+)['"]"""),
    re.compile(r"""\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)"""),
    re.compile(r"""\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)"""),
)
_RUST_IMPORT_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"""^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+([^;]+);"""),
    re.compile(r"""^\s*extern\s+crate\s+([A-Za-z_][A-Za-z0-9_]*)"""),
    re.compile(r"""^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;"""),
)
_UPPER_SNAKE_RE = re.compile(r"^_?[A-Z][A-Z0-9_]*$")
_JS_TOP_MUTABLE_RE = re.compile(r"""^\s*(?:export\s+)?(?:let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)""")
_RUST_STATIC_MUT_RE = re.compile(r"""^\s*(?:pub(?:\([^)]*\))?\s+)?static\s+mut\s+([A-Za-z_][A-Za-z0-9_]*)""")
_JS_FUNC_START_RE = re.compile(
    r"""^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\("""
    r"""|^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>\s*\{"""
)
_RUST_FN_START_RE = re.compile(
    r"""^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)"""
)
_BRACE_BRANCH_RE = re.compile(r"""\b(?:else\s+if|if|for|while|switch|match|catch)\b""")


def _compile_path_glob(pattern: str) -> re.Pattern[str]:
    """Compile a POSIX glob (`**`, `*`, `?`) into a full-match regex."""
    norm = pattern.replace("\\", "/").strip().lstrip("./")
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
        else:
            parts.append(re.escape(ch))
            i += 1
    parts.append("$")
    return re.compile("".join(parts))


def match_layer_glob(rel_posix: str, pattern: str) -> bool:
    """Match a repo-relative POSIX file path against a layer glob or exact directory/file path."""
    norm_rel = rel_posix.replace("\\", "/").strip().lstrip("./")
    norm_pat = pattern.replace("\\", "/").strip().lstrip("./").rstrip("/")
    if not norm_pat:
        return False
    if not any(ch in norm_pat for ch in ("*", "?", "[")):
        return norm_rel == norm_pat or norm_rel.startswith(norm_pat + "/")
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
    """Walk repo files matching any layer in `lg.stacks`, respecting `skip_dirs` and symlink confinement."""
    root_res = root.resolve()
    search_roots: Set[Path] = set()
    all_pats: List[str] = [
        pat for layers in lg.stacks.values() for ldef in layers for pat in ldef.paths
    ]
    for raw_pat in all_pats:
        norm = raw_pat.replace("\\", "/").strip().lstrip("./")
        static_parts: List[str] = []
        for part in norm.split("/"):
            if not part or any(ch in part for ch in ("*", "?", "[")):
                break
            static_parts.append(part)
        cand = root_res.joinpath(*static_parts) if static_parts else root_res
        if cand.is_symlink():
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
        if fp.is_symlink() or not fp.is_file():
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
                    d for d in dirnames if d not in skip_dirs and not (cur / d).is_symlink()
                )
                for fn in sorted(filenames):
                    _consider(cur / fn)

    matched.sort(key=lambda item: item[1])
    return matched


def _line_has_rule0_ok(raw_lines: Sequence[str], lineno: int) -> bool:
    if 1 <= lineno <= len(raw_lines):
        return bool(_POLYGLOT_RULE0_OK_RE.search(raw_lines[lineno - 1]))
    return False


def _strip_c_style_comments_preserving_lines(
    source: str,
    *,
    nested_block_comments: bool = False,
) -> Tuple[List[str], List[str], List[str]]:
    """Return `(code_and_strings_lines, code_only_lines, strings_only_lines)` with 1:1 line alignment."""
    both_chars: List[str] = []
    code_chars: List[str] = []
    str_chars: List[str] = []

    i = 0
    n = len(source)
    in_str = False
    str_ch = ""
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if in_str:
            both_chars.append(ch)
            if ch == "\n":
                code_chars.append("\n")
                str_chars.append("\n")
            else:
                code_chars.append(" ")
                str_chars.append(ch)
            if ch == "\\" and i + 1 < n:
                esc_nxt = source[i + 1]
                both_chars.append(esc_nxt)
                code_chars.append("\n" if esc_nxt == "\n" else " ")
                str_chars.append(esc_nxt)
                i += 2
                continue
            if ch == str_ch:
                in_str = False
            i += 1
            continue

        if ch in ('"', "'", "`"):
            in_str = True
            str_ch = ch
            both_chars.append(ch)
            code_chars.append(" ")
            str_chars.append(ch)
            i += 1
            continue

        if ch == "/" and nxt == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue

        if ch == "/" and nxt == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if nested_block_comments and source[i : i + 2] == "/*":
                    depth += 1
                    i += 2
                elif source[i : i + 2] == "*/":
                    depth -= 1
                    i += 2
                else:
                    if source[i] == "\n":
                        both_chars.append("\n")
                        code_chars.append("\n")
                        str_chars.append("\n")
                    i += 1
            both_chars.append(" ")
            code_chars.append(" ")
            str_chars.append(" ")
            continue

        both_chars.append(ch)
        code_chars.append(ch)
        str_chars.append("\n" if ch == "\n" else " ")
        i += 1

    return (
        "".join(both_chars).splitlines(),
        "".join(code_chars).splitlines(),
        "".join(str_chars).splitlines(),
    )


def _python_docstring_spans(tree: ast.AST) -> Set[Tuple[int, int]]:
    """Collect `(lineno, col_offset)` starts of module/class/function docstring Expr constants."""
    spans: Set[Tuple[int, int]] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.body:
                first = node.body[0]
                if (
                    isinstance(first, ast.Expr)
                    and isinstance(first.value, ast.Constant)
                    and isinstance(first.value.value, str)
                ):
                    spans.add((first.value.lineno, first.value.col_offset))
    return spans


def _strip_python_comments_and_docstrings(
    source: str,
    tree: ast.AST,
) -> Tuple[List[str], List[str], List[str]]:
    """Return `(code_and_strings_lines, code_only_lines, strings_only_lines)` skipping comments and docstrings."""
    raw_lines = source.splitlines()
    if not raw_lines:
        return [], [], []
    both_chars: List[List[str]] = [list(ln) for ln in raw_lines]
    code_chars: List[List[str]] = [list(ln) for ln in raw_lines]
    str_chars: List[List[str]] = [[" "] * len(ln) for ln in raw_lines]
    doc_spans = _python_docstring_spans(tree)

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
        for tok in tokenize.generate_tokens(io.StringIO(source).readline):
            ttype, _tstr, (srow, scol), (erow, ecol), _line = tok
            if ttype == tokenize.COMMENT:
                _blank_span(both_chars, srow, scol, erow, ecol)
                _blank_span(code_chars, srow, scol, erow, ecol)
            elif ttype == tokenize.STRING:
                if (srow, scol) in doc_spans:
                    _blank_span(both_chars, srow, scol, erow, ecol)
                    _blank_span(code_chars, srow, scol, erow, ecol)
                else:
                    _blank_span(code_chars, srow, scol, erow, ecol)
                    _copy_span(str_chars, srow, scol, erow, ecol)
    except (tokenize.TokenError, IndentationError):
        return raw_lines, raw_lines, ["" for _ in raw_lines]

    return (
        ["".join(row) for row in both_chars],
        ["".join(row) for row in code_chars],
        ["".join(row) for row in str_chars],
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
                joined = mod.replace(".", "/")
                found.append((node.lineno, mod, (f"{joined}.py", f"{joined}/__init__.py")))
        elif isinstance(node, ast.ImportFrom):
            lvl = int(getattr(node, "level", 0) or 0)
            base_mod = (
                _resolve_python_relative_import(rel_posix, lvl, node.module)
                if lvl > 0
                else (node.module or "")
            )
            if base_mod:
                joined = base_mod.replace(".", "/")
                cands = [f"{joined}.py", f"{joined}/__init__.py"]
                found.append((node.lineno, base_mod, tuple(cands)))
                for alias in node.names:
                    if alias.name != "*":
                        sub = f"{base_mod}.{alias.name}"
                        sub_j = sub.replace(".", "/")
                        found.append((node.lineno, sub, (f"{sub_j}.py", f"{sub_j}/__init__.py")))
    return found


def _resolve_js_import_relpaths(rel_posix: str, spec: str) -> Tuple[str, ...]:
    clean = spec.strip()
    if not clean:
        return ()
    if clean.startswith("."):
        base_dir = Path(rel_posix).parent
        joined = os.path.normpath((base_dir / clean).as_posix()).replace("\\", "/")
    else:
        joined = clean.lstrip("./")
    if Path(joined).suffix:
        return (joined,)
    return (
        f"{joined}.ts",
        f"{joined}.tsx",
        f"{joined}.js",
        f"{joined}.jsx",
        f"{joined}/index.ts",
        f"{joined}/index.tsx",
        f"{joined}/index.js",
    )


def _extract_js_imports(
    stripped_lines: Sequence[str],
    rel_posix: str,
) -> List[Tuple[int, str, Tuple[str, ...]]]:
    found: List[Tuple[int, str, Tuple[str, ...]]] = []
    for lineno, line in enumerate(stripped_lines, start=1):
        for pat in _JS_IMPORT_PATTERNS:
            for m in pat.finditer(line):
                spec = m.group(1).strip()
                if spec:
                    found.append((lineno, spec, _resolve_js_import_relpaths(rel_posix, spec)))
    return found


def _resolve_rust_import_relpaths(rel_posix: str, use_path: str) -> Tuple[str, ...]:
    clean = use_path.strip().split(" as ")[0].strip()
    clean = re.sub(r"::\{.*\}$", "", clean).strip()
    parts = [p.strip() for p in clean.split("::") if p.strip() and p.strip() != "*"]
    if not parts:
        return ()
    cands: List[str] = []
    # Locate crate src/ root if file is inside <crate>/src/...
    rel_parts = rel_posix.replace("\\", "/").split("/")
    src_root = ""
    if "src" in rel_parts:
        src_idx = rel_parts.index("src")
        src_root = "/".join(rel_parts[: src_idx + 1])
    if parts[0] == "crate" and len(parts) >= 2:
        sub = "/".join(parts[1:])
        prefix = f"{src_root}/{sub}" if src_root else sub
        cands.extend((f"{prefix}.rs", f"{prefix}/mod.rs"))
        if len(parts) >= 3:
            parent_sub = "/".join(parts[1:-1])
            p_pref = f"{src_root}/{parent_sub}" if src_root else parent_sub
            cands.extend((f"{p_pref}.rs", f"{p_pref}/mod.rs"))
    else:
        sub = "/".join(parts)
        cands.extend((f"{sub}.rs", f"{sub}/mod.rs"))
        if src_root:
            cands.extend((f"{src_root}/{sub}.rs", f"{src_root}/{sub}/mod.rs"))
    return tuple(cands)


def _extract_rust_imports(
    stripped_lines: Sequence[str],
    rel_posix: str,
) -> List[Tuple[int, str, Tuple[str, ...]]]:
    found: List[Tuple[int, str, Tuple[str, ...]]] = []
    for lineno, line in enumerate(stripped_lines, start=1):
        for pat in _RUST_IMPORT_PATTERNS:
            m = pat.search(line)
            if m:
                raw_imp = m.group(1).strip()
                if raw_imp:
                    found.append((lineno, raw_imp, _resolve_rust_import_relpaths(rel_posix, raw_imp)))
                    break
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
    norm_spec = spec.replace("\\", "/").lstrip("./")

    # Exact or prefix match on dotted Python / Rust `::` / slash JS imports
    if imp_name == spec:
        return True
    if imp_name.startswith(spec + ".") or imp_name.startswith(spec + "/") or imp_name.startswith(spec + "::"):
        return True
    # Match bare JS/TS module suffix or relative import ending in `/<spec>`
    if "/" in imp_name and (imp_name.endswith("/" + norm_spec) or norm_spec in imp_name.split("/")):
        if "/" in norm_spec or norm_spec == imp_name.rsplit("/", 1)[-1]:
            return True

    # Glob or path match against candidate relpaths (with optional source_roots prefix)
    expanded_cands: List[str] = list(candidate_relpaths)
    for sr in source_roots:
        for c in candidate_relpaths:
            if not c.startswith(sr + "/"):
                expanded_cands.append(f"{sr}/{c}")

    if "/" in norm_spec or "*" in norm_spec or norm_spec.endswith((".py", ".js", ".ts", ".tsx", ".rs")):
        for cand in expanded_cands:
            if match_layer_glob(cand, norm_spec):
                return True
    else:
        spec_path = spec.replace(".", "/").replace("::", "/")
        for cand in expanded_cands:
            norm_c = cand.replace("\\", "/").lstrip("./")
            if (
                norm_c.startswith(spec_path + "/")
                or norm_c in (
                    f"{spec_path}.py",
                    f"{spec_path}/__init__.py",
                    f"{spec_path}.ts",
                    f"{spec_path}.tsx",
                    f"{spec_path}.js",
                    f"{spec_path}.rs",
                    f"{spec_path}/mod.rs",
                )
            ):
                return True
    return False


def _audit_python_complexity(
    tree: ast.Module,
    raw_lines: Sequence[str],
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
        if not any(_POLYGLOT_RULE0_OK_RE.search(ln) for ln in raw_lines[:5]):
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
            if _line_has_rule0_ok(raw_lines, getattr(stmt, "lineno", 0)):
                continue
            if isinstance(stmt, ast.Assign):
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        nm = tgt.id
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
            if _line_has_rule0_ok(raw_lines, node.lineno):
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


def _audit_brace_lang_complexity(
    code_only_lines: Sequence[str],
    raw_lines: Sequence[str],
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
        if not any(_POLYGLOT_RULE0_OK_RE.search(ln) for ln in raw_lines[:5]):
            findings.append(
                (
                    1,
                    f"[LayerGravityComplexity] {rel}:1 ({stack_name}.{layer_name}) has {len(raw_lines)} lines "
                    f"(ratchet cap max_file_lines={max_file_lines})",
                )
            )

    mut_re = _RUST_STATIC_MUT_RE if is_rust else _JS_TOP_MUTABLE_RE
    fn_re = _RUST_FN_START_RE if is_rust else _JS_FUNC_START_RE

    mut_hits: List[Tuple[int, str]] = []
    depth = 0
    active_fn: Optional[Tuple[int, str, int, int]] = None  # (start_ln, name, entry_depth, branches)
    for lineno, line in enumerate(code_only_lines, start=1):
        if depth == 0 and max_mutable_globals is not None and not _line_has_rule0_ok(raw_lines, lineno):
            mm = mut_re.match(line)
            if mm:
                mut_hits.append((lineno, mm.group(1)))

        if active_fn is None and (max_handler_lines is not None or max_handler_branches is not None):
            if not _line_has_rule0_ok(raw_lines, lineno):
                fm = fn_re.match(line)
                if fm and "{" in line:
                    fname = fm.group(1) or (fm.group(2) if fm.lastindex and fm.lastindex >= 2 else "handler")
                    active_fn = (lineno, str(fname), depth, 0)

        opens = line.count("{")
        closes = line.count("}")
        if active_fn is not None:
            start_ln, fname, entry_d, branches = active_fn
            branches += len(_BRACE_BRANCH_RE.findall(line))
            new_depth = depth + opens - closes
            if new_depth <= entry_d:
                span = lineno - start_ln + 1
                if max_handler_lines is not None and span > max_handler_lines:
                    findings.append(
                        (
                            start_ln,
                            f"[LayerGravityComplexity] {rel}:{start_ln} ({stack_name}.{layer_name}) handler "
                            f"`{fname}` spans {span} lines (ratchet cap max_handler_lines={max_handler_lines})",
                        )
                    )
                if max_handler_branches is not None and branches > max_handler_branches:
                    findings.append(
                        (
                            start_ln,
                            f"[LayerGravityComplexity] {rel}:{start_ln} ({stack_name}.{layer_name}) handler "
                            f"`{fname}` has {branches} branch(es) (ratchet cap max_handler_branches={max_handler_branches})",
                        )
                    )
                active_fn = None
            else:
                active_fn = (start_ln, fname, entry_d, branches)
        depth = max(0, depth + opens - closes)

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
    suffix = fp.suffix.lower()
    if suffix not in _SUPPORTED_SOURCE_EXTS:
        return []

    source = source_override if source_override is not None else fp.read_text(encoding="utf-8-sig", errors="replace")
    raw_lines = source.splitlines()
    findings: List[Tuple[int, str]] = []

    py_tree: Optional[ast.Module] = None
    if suffix in _PYTHON_EXTS:
        try:
            py_tree = ast.parse(source, filename=rel)
        except SyntaxError as exc:
            return [(int(exc.lineno or 1), f"[LayerGravitySyntaxError] {rel}:{exc.lineno}: {exc.msg}")]
        both_lines, code_lines, str_lines = _strip_python_comments_and_docstrings(source, py_tree)
        extracted_imports = _extract_python_imports(py_tree, rel)
    elif suffix in _RUST_EXTS:
        both_lines, code_lines, str_lines = _strip_c_style_comments_preserving_lines(
            source, nested_block_comments=True
        )
        extracted_imports = _extract_rust_imports(both_lines, rel)
    else:
        both_lines, code_lines, str_lines = _strip_c_style_comments_preserving_lines(
            source, nested_block_comments=False
        )
        extracted_imports = _extract_js_imports(both_lines, rel)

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
            if _line_has_rule0_ok(raw_lines, lineno):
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
            if not line_txt.strip() or _line_has_rule0_ok(raw_lines, lineno):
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
            if _line_has_rule0_ok(raw_lines, lineno):
                continue
            expanded_cands = list(cands)
            for sr in source_roots:
                for c in cands:
                    if not c.startswith(sr + "/"):
                        expanded_cands.append(f"{sr}/{c}")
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
        norm = str(raw_d or "").replace("\\", "/").strip().lstrip("./").rstrip("/")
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


def _collect_diff_added_all_lines(
    root: Path,
    *,
    resolved_base: Optional[str],
    staged: bool,
) -> Dict[str, Set[int]]:
    if staged:
        diff_cmd = ["git", "-C", str(root), "-c", "core.quotepath=false", "diff", "--cached", "--unified=0"]
        diff_label = "staged index"
    else:
        if resolved_base is None:
            return {}
        diff_cmd = ["git", "-C", str(root), "-c", "core.quotepath=false", "diff", "--unified=0", resolved_base]
        diff_label = resolved_base
    proc = subprocess.run(
        diff_cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=30.0,
    )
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
        st = subprocess.run(
            ["git", "-C", str(root), "-c", "core.quotepath=false", "ls-files", "--others", "--exclude-standard"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15.0,
        )
        if st.returncode != 0:
            raise RuntimeError(f"git ls-files (layer_gravity) failed: {st.stderr.strip()}")
        for ln in st.stdout.splitlines():
            clean = ln.strip().replace("\\", "/")
            if clean and not (set(Path(clean).parts) & skip_dirs):
                untracked.add(clean)

    touched = sorted(set(added_map.keys()) | untracked)
    violations: List[str] = []
    for rel in touched:
        norm_rel = rel.replace("\\", "/").lstrip("./")
        if any(part in skip_dirs for part in Path(norm_rel).parts):
            continue
        owners = _classify_file_layers(norm_rel, lg)
        if not owners:
            continue
        fp = (root / norm_rel).resolve()
        if fp.suffix.lower() not in _SUPPORTED_SOURCE_EXTS:
            continue
        source_override: Optional[str] = None
        if staged:
            blob = subprocess.run(
                ["git", "-C", str(root), "show", f":{norm_rel}"],
                capture_output=True,
                text=True,
                encoding="utf-8-sig",
                errors="replace",
                check=False,
                timeout=15.0,
            )
            if blob.returncode != 0:
                continue
            source_override = blob.stdout
        elif not fp.is_file():
            continue

        added_lns = added_map.get(rel) or added_map.get(norm_rel) or set()
        file_findings = _audit_single_file_layer_gravity(
            fp, norm_rel, owners, lg, source_roots=source_roots, source_override=source_override
        )
        for lineno, msg in file_findings:
            # Complexity ratchets apply to any touched file; import/pattern/cross-stack apply on touched lines or untracked files
            if "[LayerGravityComplexity]" in msg or norm_rel in untracked or lineno in added_lns:
                violations.append(msg.replace("[LayerGravity", "[Diff LayerGravity", 1))
    return violations
