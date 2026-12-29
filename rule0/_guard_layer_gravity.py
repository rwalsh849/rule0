"""Declarative multi-stack Cascading Layer Gravity enforcement engine (`guard_engine`, `#260`).

Pure Python standard library (`0s` startup). Enforces repo-defined multi-stack architectural
layering across Python (AST/tokenize), JavaScript/TypeScript, Rust, and Java (comment-stripped lexing):
  1. `forbidden_imports_above_layer` (per-stack cascading upward)
  2. `forbidden_patterns_above_layer` (comment/docstring-aware, per-stack cascading upward)
  3. `cross_stack_rules` (explicit forbidden import edges across distinct stacks)
  4. `layer_complexity_ratchet` (one-way mutable-global, handler LOC/branch, and file LOC caps)
"""

from __future__ import annotations

import ast
import os
from pathlib import Path
import re
import subprocess
from typing import Dict, List, Optional, Sequence, Set, Tuple

from rule0._guard_advise import is_link_or_junction
from rule0.config import (
    LayerDef,
    LayerGravityConfig,
    ProjectConfig,
    build_canonical_git_diff_cmd,
)

_RULE0_OK_COMMENT_RE = re.compile(r"\brule0-ok\s*:\s*\S+", re.IGNORECASE)
_JS_TS_EXTS: frozenset[str] = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
_RUST_EXTS: frozenset[str] = frozenset({".rs"})
_JAVA_EXTS: frozenset[str] = frozenset({".java"})
_PYTHON_EXTS: frozenset[str] = frozenset({".py"})
_SUPPORTED_SOURCE_EXTS: frozenset[str] = _PYTHON_EXTS | _JS_TS_EXTS | _RUST_EXTS | _JAVA_EXTS

from rule0._guard_layer_lex import (
    extract_java_imports as _extract_java_imports,
    extract_js_imports as _extract_js_imports,
    extract_python_imports as _extract_python_imports,
    extract_rust_imports as _extract_rust_imports,
    import_matches_forbidden_spec as _import_matches_forbidden_spec,
    strip_c_style_comments_preserving_lines as _strip_c_style_comments_preserving_lines,
    strip_python_comments_and_docstrings as _strip_python_comments_and_docstrings,
)

_UPPER_SNAKE_RE = re.compile(r"^_?[A-Z][A-Z0-9_]*$")
_JS_TOP_MUTABLE_RE = re.compile(r"""^\s*(?:export\s+)?(?:let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)""")
_RUST_STATIC_MUT_RE = re.compile(r"""^\s*(?:pub(?:\([^)]*\))?\s+)?static\s+mut\s+([A-Za-z_][A-Za-z0-9_]*)""")
_JAVA_STATIC_MUT_RE = re.compile(
    r"""^\s*(?:(?:public|protected|private|transient|volatile)\s+)*static\s+(?!final\b)(?:(?:public|protected|private|transient|volatile)\s+)*[A-Za-z_$][A-Za-z0-9_$.<>\[\],\s?]*?\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:=|;)"""
)
_JAVA_METHOD_START_RE = re.compile(
    r"""^\s*(?:(?:public|protected|private|static|final|synchronized|abstract|default|native|strictfp)\s+)+(?:<[^>]+>\s+)?(?:[A-Za-z_$][A-Za-z0-9_$.<>\[\],\s?]*?\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*\("""
)
_JAVA_CONTROL_KEYWORDS: frozenset[str] = frozenset({"if", "for", "while", "switch", "catch", "synchronized", "return", "new"})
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


def _match_brace_fn_header(line: str, is_rust: bool, *, is_java: bool = False) -> Optional[Tuple[str, int]]:
    """Return `(fn_name, match_end_col)` if `line` begins a JS/TS, Rust, or Java function/method header."""
    if is_rust:
        m = _RUST_FN_START_RE.match(line)
        return (m.group(1), m.end()) if m else None
    if is_java:
        mj = _JAVA_METHOD_START_RE.match(line)
        if mj and mj.group(1) not in _JAVA_CONTROL_KEYWORDS and not re.search(r"\b(?:class|interface|enum|record)\b", line[: mj.start(1)]):
            return (mj.group(1), mj.end() - 1)
        return None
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
    is_java: bool = False,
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

    mut_re = _RUST_STATIC_MUT_RE if is_rust else (_JAVA_STATIC_MUT_RE if is_java else _JS_TOP_MUTABLE_RE)
    mut_depth = 1 if is_java else 0

    mut_hits: List[Tuple[int, str]] = []
    depth = 0
    # pending_fn: (start_ln, fname, entry_depth, paren_depth, seen_paren)
    pending_fn: Optional[Tuple[int, str, int, int, bool]] = None
    # active_fn: (start_ln, fname, entry_depth, branches)
    active_fn: Optional[Tuple[int, str, int, int]] = None

    for lineno, line in enumerate(code_only_lines, start=1):
        if depth == mut_depth and max_mutable_globals is not None and not _line_has_rule0_ok(comment_lines, lineno):
            mm = mut_re.match(line)
            if mm and not (is_java and "final" in line[: mm.start(1)].split()):
                mut_hits.append((lineno, mm.group(1)))

        scan_start_col = 0
        if active_fn is None and pending_fn is None and (max_handler_lines is not None or max_handler_branches is not None):
            if not _line_has_rule0_ok(comment_lines, lineno):
                if (not is_java) or depth >= 1:
                    hdr = _match_brace_fn_header(line, is_rust, is_java=is_java)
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
    elif suffix in _JAVA_EXTS:
        both_text, code_text, str_text, comment_lines = _strip_c_style_comments_preserving_lines(
            norm_source, is_java=True
        )
        both_lines = _split_lf_lines(both_text)
        code_lines = _split_lf_lines(code_text)
        str_lines = _split_lf_lines(str_text)
        extracted_imports = _extract_java_imports(
            code_text,
            rel,
            file_path=fp if fp.parent.is_dir() else None,
        )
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
                    is_java=suffix in _JAVA_EXTS,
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

    def _add_root(rel_dir: str) -> None:
        norm = _strip_dot_slash(rel_dir).rstrip("/")
        if norm and norm != "." and norm not in roots:
            cand = root / norm
            if cand.is_dir() and not (cand / "__init__.py").is_file():
                roots.append(norm)

    for raw_d in (*cfg.rule0.strict_src_dirs, *cfg.rule0.scan_dirs):
        _add_root(str(raw_d or ""))
        norm = _strip_dot_slash(str(raw_d or "")).rstrip("/")
        if norm and norm != ".":
            for java_sub in ("main/java", "test/java", "src/main/java", "src/test/java"):
                _add_root(f"{norm}/{java_sub}")

    for java_top in ("src/main/java", "src/test/java", "src/java"):
        _add_root(java_top)

    lg = cfg.rule0.layer_gravity
    if lg is not None:
        for layers in lg.stacks.values():
            for ldef in layers:
                for pat in ldef.paths:
                    norm_pat = _strip_dot_slash(pat)
                    for marker in ("src/main/java", "src/test/java", "src/java"):
                        if norm_pat == marker or norm_pat.startswith(marker + "/"):
                            _add_root(marker)
                        else:
                            idx = norm_pat.find("/" + marker + "/")
                            if idx != -1:
                                _add_root(norm_pat[: idx + 1 + len(marker)])
                            elif norm_pat.endswith("/" + marker):
                                _add_root(norm_pat)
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
        diff_cmd = build_canonical_git_diff_cmd(root, ["--cached", "--unified=0"])
        diff_label = "staged index"
    else:
        if resolved_base is None:
            return {}
        diff_cmd = build_canonical_git_diff_cmd(root, ["--unified=0", resolved_base])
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


# Public helper aliases for sibling guard modules (#288)
compile_path_glob = _compile_path_glob
