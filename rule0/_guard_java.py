"""Opt-in pure-stdlib Java Rule 0 guard checks (`guard_engine`, `#360`).

Activated when `rule0.check_java_guard: true` OR `".java"` is declared in `spec.source_extensions`.
Enforces four high-signal, low-false-positive universal Rule 0 invariants on `.java` files:
  1. Swallowed exceptions: empty `catch (...) {}` and `printStackTrace()`-only `catch` blocks
     without rethrow/escalation (`[JavaSilentSwallower]`, ratchet category `silent_swallower`).
  2. Broad exception catches: unannotated `catch (Exception|Throwable ...)` without explicit
     unconditional rethrow or `// rule0-ok: <reason>` (`[JavaBroadCatch]`, ratchet category
     `broad_except`).
  3. Hardcoded OS/local paths in `strict_src_dirs`: Windows drive paths (`C:\\...`), `/Users/...`,
     or `/home/...` in non-comment string literals / Java 15+ text blocks (`[JavaHardcodedPath]`,
     ratchet category `hardcoded_path`).
  4. Swallowed test assertions (`*Test.java` / `*Tests.java` / `*IT.java`): `try { ... assert*/verify(...) ... }
     catch (...)` blocks that mask failing assertions (`[JavaSwallowedAssertion]`, ratchet category
     `silent_swallower`).
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from rule0._guard_layer_lex import strip_c_style_comments_preserving_lines
from rule0.config import ProjectConfig, build_canonical_git_diff_cmd

_JAVA_RULE0_OK_RE = re.compile(r"\brule0-ok\s*:\s*\S+", re.IGNORECASE)
_JAVA_ABS_PATH_RE = re.compile(r"(?:(?<![A-Za-z0-9_])[A-Za-z]:(?:\\\\|\\)|/Users/|/home/)")  # rule0-ok: rule0 absolute-path detector regex
_JAVA_TRY_RE = re.compile(r"\btry\b")
_JAVA_CATCH_RE = re.compile(r"\bcatch\s*\(")
_JAVA_BROAD_TYPES: frozenset[str] = frozenset(
    {"Exception", "Throwable", "java.lang.Exception", "java.lang.Throwable"}
)
_JAVA_ASSERTION_CATCH_TYPES: frozenset[str] = frozenset(
    {
        "AssertionError",
        "java.lang.AssertionError",
        "Error",
        "java.lang.Error",
        "Throwable",
        "java.lang.Throwable",
        "Exception",
        "java.lang.Exception",
    }
)
_JAVA_PRINT_STACK_TRACE_STMT_RE = re.compile(
    r"^\s*[A-Za-z_$][A-Za-z0-9_$]*\s*\.\s*printStackTrace\s*\([^)]*\)\s*$"
)
_JAVA_ANNOTATION_RE = re.compile(r"@[A-Za-z_$][A-Za-z0-9_$.]*(?:\s*\([^)]*\))?")
_JAVA_ASSERT_CALL_RE = re.compile(
    r"\b(?:assert[A-Z][A-Za-z0-9_]*|assertThat|verify|verifyNoInteractions|verifyNoMoreInteractions)\s*\("
)
_JAVA_ASSERT_KW_RE = re.compile(r"\bassert\s+[^;]+;")
_JAVA_FAIL_CALL_RE = re.compile(r"\b(?:(?:Assertions|Assert)\s*\.\s*)?fail\s*\(")
_JAVA_TEST_SUFFIXES: Tuple[str, ...] = ("Test.java", "Tests.java", "IT.java")
_JAVA_COND_PREFIX_RE = re.compile(r"^\s*(?:if|else\s+if|for|while|switch|catch)\b")


def is_java_guard_enabled(cfg: ProjectConfig) -> bool:
    """Return True when opt-in Java guard is enabled via config flag or `spec.source_extensions`."""
    return bool(cfg.rule0.check_java_guard or ".java" in cfg.spec.source_extensions)


def is_java_test_file(rel_posix: str) -> bool:
    """Return True when `rel_posix` matches a JUnit / Java test filename convention."""
    return Path(rel_posix).name.endswith(_JAVA_TEST_SUFFIXES)


def _strip_dot_slash(raw: str) -> str:
    s = raw.replace("\\", "/").strip()
    while s.startswith("./"):
        s = s[2:]
    return s


def _is_link_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        st = os.lstat(path)
        attrs = getattr(st, "st_file_attributes", 0)
        return bool(attrs & 0x0400)
    except OSError:
        return False


def _is_under_any_dir(fp: Path, repo_root: Path, dir_relpaths: Sequence[str]) -> bool:
    for raw in dir_relpaths:
        base = (repo_root / raw).resolve()
        if fp == base or fp.is_relative_to(base):
            return True
    return False


def walk_java_files(base_dir: Path, skip_dirs: Set[str]) -> List[Path]:
    """Walk non-symlink `.java` files under `base_dir`, pruning `skip_dirs`."""
    root = Path(base_dir)
    if not root.is_dir():
        return []
    out: List[Path] = []
    for dirpath, dirs, files in os.walk(root, followlinks=False):
        cur_dir = Path(dirpath)
        dirs[:] = sorted(d for d in dirs if d not in skip_dirs and not _is_link_or_junction(cur_dir / d))
        for fname in sorted(files):
            if fname.endswith(".java"):
                fp = cur_dir / fname
                if not _is_link_or_junction(fp):
                    out.append(fp)
    return sorted(out)


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _find_matching_delim(text: str, open_idx: int, open_ch: str, close_ch: str) -> Optional[int]:
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != open_ch:
        return None
    depth = 0
    for idx in range(open_idx, len(text)):
        ch = text[idx]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return idx
    return None


def _skip_ws(text: str, idx: int) -> int:
    n = len(text)
    while idx < n and text[idx].isspace():
        idx += 1
    return idx


def has_java_header_rule0_ok(header_lines: Sequence[str]) -> bool:
    """Return True if a real Java `//` or `/* ... */` / `/** ... */` comment in `header_lines` carries `rule0-ok:`."""
    if not header_lines:
        return False
    norm = "\n".join(header_lines)
    _both, _code, _str, comment_lines = strip_c_style_comments_preserving_lines(norm, is_java=True)
    return any(_JAVA_RULE0_OK_RE.search(cl) for cl in comment_lines)


def _has_java_line_rule0_ok(
    comment_lines: Sequence[str],
    code_lines: Sequence[str],
    lineno: int,
) -> bool:
    """Return True if a real Java comment on `lineno` or a standalone comment on `lineno - 1` has `rule0-ok:`."""
    if 1 <= lineno <= len(comment_lines) and _JAVA_RULE0_OK_RE.search(comment_lines[lineno - 1]):
        return True
    prev_ln = lineno - 1
    if (
        1 <= prev_ln <= len(comment_lines)
        and prev_ln <= len(code_lines)
        and code_lines[prev_ln - 1].strip() == ""
        and _JAVA_RULE0_OK_RE.search(comment_lines[prev_ln - 1])
    ):
        return True
    return False


def _has_java_catch_rule0_ok(
    comment_lines: Sequence[str],
    code_lines: Sequence[str],
    *,
    catch_line: int,
    catch_col: int,
    open_brace_line: int,
    end_lineno: int,
) -> bool:
    """Return True only for a scoped `rule0-ok:` comment attached directly to a `catch` clause.

    Honors strictly:
      1. Inline comment on the `catch (...) {` header line(s) (`catch_line..open_brace_line`).
      2. Standalone directive comment on `catch_line - 1` ONLY when `catch` begins on its own line
         (nothing precedes `catch` on `catch_line`, preventing chained `} catch` leaks) AND
         `code_lines[catch_line - 2].strip() == ""`.
      3. Pure comment line on the first non-blank line immediately inside `{ ... }`
         (`code_lines[ln - 1].strip() == ""`), never an unrelated inner code statement.
    """
    n_comments = len(comment_lines)
    n_code = len(code_lines)

    # 1. Inline comment on `catch` header line(s)
    for ln in range(max(1, catch_line), min(n_comments, open_brace_line) + 1):
        if _JAVA_RULE0_OK_RE.search(comment_lines[ln - 1]):
            return True

    # 2. Standalone directive comment directly above `catch` (not inside a chained prior catch block)
    if 1 <= catch_line <= n_code and catch_line > 1:
        prefix_before_catch = code_lines[catch_line - 1][:catch_col]
        if (
            prefix_before_catch.strip() == ""
            and (catch_line - 1) <= n_comments
            and code_lines[catch_line - 2].strip() == ""
            and _JAVA_RULE0_OK_RE.search(comment_lines[catch_line - 2])
        ):
            return True

    # 3. Pure directive comment as the very first non-blank line inside `{ ... }`
    for ln in range(open_brace_line + 1, min(n_comments, n_code, end_lineno) + 1):
        has_code = code_lines[ln - 1].strip() != ""
        has_comment = comment_lines[ln - 1].strip() != ""
        if not has_code and not has_comment:
            continue
        return (not has_code) and bool(_JAVA_RULE0_OK_RE.search(comment_lines[ln - 1]))
    return False


def _parse_catch_types(param_decl: str) -> List[str]:
    """Extract caught exception type names from a Java `catch (...)` parameter declaration."""
    cleaned = _JAVA_ANNOTATION_RE.sub(" ", param_decl)
    cleaned = re.sub(r"\bfinal\b", " ", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if not cleaned:
        return []
    # Drop trailing variable name (`Exception e` -> `Exception`, `IOException | Exception ex` -> `IOException | Exception`)
    m_var = re.search(r"\s+[A-Za-z_$][A-Za-z0-9_$]*$", cleaned)
    type_expr = cleaned[: m_var.start()].strip() if m_var else cleaned
    return [part.strip() for part in type_expr.split("|") if part.strip()]


def _strip_nested_braces(body: str) -> str:
    """Replace `{...}` nested blocks at depth > 0 with `;` so top-level statements can be inspected."""
    out: List[str] = []
    depth = 0
    for ch in body:
        if ch == "{":
            depth += 1
            if depth == 1:
                out.append(";")
        elif ch == "}":
            if depth > 0:
                depth -= 1
        elif depth == 0:
            out.append(ch)
    return "".join(out)


def _top_level_statements(body: str) -> List[str]:
    flat = _strip_nested_braces(body)
    return [stmt.strip() for stmt in flat.split(";") if stmt.strip()]


def _body_has_unconditional_throw(body: str) -> bool:
    """Return True if `body` contains a top-level unconditional `throw ...;` statement."""
    for stmt in _top_level_statements(body):
        if _JAVA_COND_PREFIX_RE.match(stmt):
            continue
        if re.match(r"^(?:else\s+)?throw\b", stmt) and not stmt.startswith("else"):
            return True
    return False


def _body_has_unconditional_fail(body: str) -> bool:
    """Return True if `body` contains a top-level unconditional JUnit `fail(...)` call."""
    for stmt in _top_level_statements(body):
        if _JAVA_COND_PREFIX_RE.match(stmt):
            continue
        if _JAVA_FAIL_CALL_RE.match(stmt):
            return True
    return False


def _is_empty_or_print_stack_trace_only(body: str) -> Optional[str]:
    """Return `'empty'` or `'printStackTrace-only'` if `body` swallows the exception, else `None`."""
    stripped = body.strip()
    if not stripped or all(ch in "; \t\r\n" for ch in stripped):
        return "empty"
    if "{" in stripped or "}" in stripped:
        return None
    stmts = [s.strip() for s in stripped.split(";") if s.strip()]
    if not stmts:
        return "empty"
    if all(_JAVA_PRINT_STACK_TRACE_STMT_RE.match(s) for s in stmts):
        return "printStackTrace-only"
    return None


def _parse_catch_clauses(code_text: str) -> List[Dict[str, Any]]:
    """Parse all `catch (...) { ... }` blocks in comment/string-stripped Java `code_text`."""
    clauses: List[Dict[str, Any]] = []
    for m in _JAVA_CATCH_RE.finditer(code_text):
        open_paren = m.end() - 1
        close_paren = _find_matching_delim(code_text, open_paren, "(", ")")
        if close_paren is None:
            continue
        open_brace = _skip_ws(code_text, close_paren + 1)
        if open_brace >= len(code_text) or code_text[open_brace] != "{":
            continue
        close_brace = _find_matching_delim(code_text, open_brace, "{", "}")
        if close_brace is None:
            continue
        param_decl = code_text[open_paren + 1 : close_paren]
        normalized_param = re.sub(r"\s+", " ", param_decl).strip()
        body = code_text[open_brace + 1 : close_brace]
        line_start_off = code_text.rfind("\n", 0, m.start()) + 1
        clauses.append(
            {
                "start": m.start(),
                "end": close_brace + 1,
                "line": _line_of(code_text, m.start()),
                "col": m.start() - line_start_off,
                "open_brace_line": _line_of(code_text, open_brace),
                "end_line": _line_of(code_text, close_brace),
                "header": f"catch ({normalized_param})",
                "types": _parse_catch_types(param_decl),
                "body": body,
            }
        )
    return clauses


def _find_try_catch_chains(code_text: str, catch_by_start: Dict[int, Dict[str, Any]]) -> List[Tuple[str, List[Dict[str, Any]]]]:
    """Return `(try_body, chained_catch_clauses)` for every `try` block in `code_text`."""
    chains: List[Tuple[str, List[Dict[str, Any]]]] = []
    n = len(code_text)
    for m in _JAVA_TRY_RE.finditer(code_text):
        pos = _skip_ws(code_text, m.end())
        # Optional try-with-resources `try (Resource r = ...)`
        if pos < n and code_text[pos] == "(":
            close_res = _find_matching_delim(code_text, pos, "(", ")")
            if close_res is None:
                continue
            pos = _skip_ws(code_text, close_res + 1)
        if pos >= n or code_text[pos] != "{":
            continue
        close_try = _find_matching_delim(code_text, pos, "{", "}")
        if close_try is None:
            continue
        try_body = code_text[pos + 1 : close_try]
        chained: List[Dict[str, Any]] = []
        cursor = _skip_ws(code_text, close_try + 1)
        while cursor < n and cursor in catch_by_start:
            clause = catch_by_start[cursor]
            chained.append(clause)
            cursor = _skip_ws(code_text, int(clause["end"]))
        if chained:
            chains.append((try_body, chained))
    return chains


def scan_java_file(
    fp: Path,
    rel: str,
    *,
    in_strict_src: bool,
    cfg: ProjectConfig,
    source_override: Optional[str] = None,
    test_assertions_only: bool = False,
) -> Dict[str, List[Dict[str, Any]]]:
    """Scan a single `.java` file for all 4 universal Java Rule 0 invariants."""
    raw_source = source_override if source_override is not None else fp.read_text(encoding="utf-8-sig", errors="replace")
    norm_source = raw_source.replace("\r\n", "\n").replace("\r", "\n")
    _both_text, code_text, str_text, comment_lines = strip_c_style_comments_preserving_lines(
        norm_source, is_java=True
    )
    code_lines = code_text.split("\n")

    silent_swallow: List[Dict[str, Any]] = []
    broad_catch: List[Dict[str, Any]] = []
    hardcoded_paths: List[Dict[str, Any]] = []
    swallowed_assertions: List[Dict[str, Any]] = []

    clauses = _parse_catch_clauses(code_text)
    catch_by_start = {int(c["start"]): c for c in clauses}
    handled_catch_starts: Set[int] = set()
    is_test_file = is_java_test_file(rel)

    # Rule 4: Swallowed test assertions in *Test.java / *Tests.java / *IT.java
    if is_test_file:
        for try_body, chained_catches in _find_try_catch_chains(code_text, catch_by_start):
            has_assert_or_verify = bool(
                _JAVA_ASSERT_CALL_RE.search(try_body) or _JAVA_ASSERT_KW_RE.search(try_body)
            )
            has_fail = bool(_JAVA_FAIL_CALL_RE.search(try_body))
            if not (has_assert_or_verify or has_fail):
                continue
            for clause in chained_catches:
                c_start = int(clause["start"])
                c_line = int(clause["line"])
                c_col = int(clause["col"])
                c_open_brace_line = int(clause["open_brace_line"])
                c_end_line = int(clause["end_line"])
                c_body = str(clause["body"])
                c_types = set(clause["types"])
                if _has_java_catch_rule0_ok(
                    comment_lines,
                    code_lines,
                    catch_line=c_line,
                    catch_col=c_col,
                    open_brace_line=c_open_brace_line,
                    end_lineno=c_end_line,
                ):
                    handled_catch_starts.add(c_start)
                    continue
                if _body_has_unconditional_throw(c_body) or _body_has_unconditional_fail(c_body):
                    handled_catch_starts.add(c_start)
                    continue
                catches_assertion_or_broad = bool(c_types & _JAVA_ASSERTION_CATCH_TYPES)
                catch_has_assertion = bool(
                    _JAVA_ASSERT_CALL_RE.search(c_body) or _JAVA_ASSERT_KW_RE.search(c_body)
                )
                # Flag when:
                #  - catch catches AssertionError/Error/Throwable/Exception around assertions/fail(), OR
                #  - try contains assert*/verify(...) and catch silently masks without asserting/rethrowing.
                # Preserve classic JUnit 4 expected-exception pattern:
                #  `try { doBad(); fail("expected"); } catch (SpecificException e) { ... }`
                if catches_assertion_or_broad or (has_assert_or_verify and not catch_has_assertion):
                    handled_catch_starts.add(c_start)
                    swallowed_assertions.append(
                        {
                            "file": rel,
                            "line": c_line,
                            "end_line": c_end_line,
                            "handler": str(clause["header"]),
                        }
                    )
                elif has_fail and not catches_assertion_or_broad:
                    handled_catch_starts.add(c_start)

    if not test_assertions_only:
        # Rules 1 & 2: Swallowed exceptions & broad Exception/Throwable catches
        for clause in clauses:
            c_start = int(clause["start"])
            if c_start in handled_catch_starts:
                continue
            c_line = int(clause["line"])
            c_col = int(clause["col"])
            c_open_brace_line = int(clause["open_brace_line"])
            c_end_line = int(clause["end_line"])
            c_body = str(clause["body"])
            c_types = set(clause["types"])
            if _has_java_catch_rule0_ok(
                comment_lines,
                code_lines,
                catch_line=c_line,
                catch_col=c_col,
                open_brace_line=c_open_brace_line,
                end_lineno=c_end_line,
            ):
                continue

            swallow_kind = _is_empty_or_print_stack_trace_only(c_body)
            if swallow_kind is not None:
                silent_swallow.append(
                    {
                        "file": rel,
                        "line": c_line,
                        "end_line": c_end_line,
                        "handler": str(clause["header"]),
                        "kind": swallow_kind,
                    }
                )
                continue

            if c_types & _JAVA_BROAD_TYPES:
                escalates = _body_has_unconditional_throw(c_body) or (
                    is_test_file and _body_has_unconditional_fail(c_body)
                )
                if not escalates:
                    broad_catch.append(
                        {
                            "file": rel,
                            "line": c_line,
                            "end_line": c_end_line,
                            "handler": str(clause["header"]),
                        }
                    )

        # Rule 3: Hardcoded OS/local paths in strict_src_dirs (string literals & text blocks only)
        if in_strict_src and cfg.rule0.check_hardcoded_paths_in_src:
            str_lines = str_text.split("\n")
            for lineno, sln in enumerate(str_lines, start=1):
                if not sln.strip():
                    continue
                m_path = _JAVA_ABS_PATH_RE.search(sln)
                if not m_path:
                    continue
                if _has_java_line_rule0_ok(comment_lines, code_lines, lineno):
                    continue
                snippet = sln.strip()
                if len(snippet) > 80:
                    snippet = snippet[:77] + "..."
                hardcoded_paths.append(
                    {
                        "file": rel,
                        "line": lineno,
                        "end_line": lineno,
                        "literal": snippet,
                    }
                )

    return {
        "silent_swallow": silent_swallow,
        "broad_catch": broad_catch,
        "hardcoded_paths": hardcoded_paths,
        "swallowed_assertions": swallowed_assertions,
    }


def _collect_java_scan_targets(root: Path, cfg: ProjectConfig) -> List[Tuple[Path, str, bool, bool]]:
    """Return sorted `(abs_path, rel_posix, in_strict_src, test_assertions_only)` targets."""
    r0 = cfg.rule0
    skip_dirs = set(r0.skip_dirs)
    seen: Dict[Path, Tuple[Path, str, bool, bool]] = {}

    # 1. All `.java` files under configured `scan_dirs`
    for raw_dir in r0.scan_dirs:
        base = (root / raw_dir).resolve()
        if not base.is_relative_to(root):
            continue
        if base.is_file() and base.suffix == ".java" and not _is_link_or_junction(base):
            rel = base.relative_to(root).as_posix()
            seen[base] = (base, rel, _is_under_any_dir(base, root, r0.strict_src_dirs), False)
        elif base.is_dir():
            for fp in walk_java_files(base, skip_dirs):
                rfp = fp.resolve()
                if rfp not in seen and rfp.is_relative_to(root):
                    rel = rfp.relative_to(root).as_posix()
                    seen[rfp] = (rfp, rel, _is_under_any_dir(rfp, root, r0.strict_src_dirs), False)

    # 2. Java test files under `test_audit.test_dirs` (or `src/test/java` when present) not already in `scan_dirs`
    test_roots: List[str] = list(cfg.test_audit.test_dirs)
    if (root / "src" / "test" / "java").is_dir() and "src/test/java" not in test_roots:
        test_roots.append("src/test/java")
    for raw_td in test_roots:
        base = (root / raw_td).resolve()
        if not base.is_dir() or not base.is_relative_to(root):
            continue
        for fp in walk_java_files(base, skip_dirs):
            rfp = fp.resolve()
            if rfp in seen or not rfp.is_relative_to(root):
                continue
            rel = rfp.relative_to(root).as_posix()
            if is_java_test_file(rel):
                seen[rfp] = (rfp, rel, False, True)

    return sorted(seen.values(), key=lambda item: item[1])


def collect_java_category_findings(
    repo_root: Path,
    cfg: ProjectConfig,
) -> Tuple[Dict[str, List[Tuple[str, str]]], List[str]]:
    """Scan Java files and return `(by_category, scanned_rels)` compatible with `ratchet_caps` / `locked_clean_paths`."""
    by_category: Dict[str, List[Tuple[str, str]]] = {
        "broad_except": [],
        "silent_swallower": [],
        "hardcoded_path": [],
    }
    if not is_java_guard_enabled(cfg):
        return by_category, []

    root = Path(repo_root).resolve()
    r0 = cfg.rule0
    scanned_rels: List[str] = []

    for fp, rel, in_strict_src, test_assertions_only in _collect_java_scan_targets(root, cfg):
        scanned_rels.append(rel)
        res = scan_java_file(
            fp,
            rel,
            in_strict_src=in_strict_src,
            cfg=cfg,
            test_assertions_only=test_assertions_only,
        )
        if r0.check_data_swallowers:
            for item in res["silent_swallow"]:
                by_category["silent_swallower"].append(
                    (
                        rel,
                        f"[JavaSilentSwallower] {item['file']}:{item['line']} `{item['handler']}` ({item['kind']} catch block without rethrow/escalation)",
                    )
                )
        for item in res["swallowed_assertions"]:
            by_category["silent_swallower"].append(
                (
                    rel,
                    f"[JavaSwallowedAssertion] {item['file']}:{item['line']} `{item['handler']}` masks failing test assertion/verification",
                )
            )
        if r0.check_broad_except:
            for item in res["broad_catch"]:
                by_category["broad_except"].append(
                    (
                        rel,
                        f"[JavaBroadCatch] {item['file']}:{item['line']} unannotated `{item['handler']}` without explicit rethrow",
                    )
                )
        if r0.check_hardcoded_paths_in_src:
            for item in res["hardcoded_paths"]:
                by_category["hardcoded_path"].append(
                    (
                        rel,
                        f"[JavaHardcodedPath] {item['file']}:{item['line']} hardcoded OS/local path literal `{item['literal']}`",
                    )
                )

    return by_category, scanned_rels


def _collect_diff_added_java_lines(
    root: Path,
    *,
    resolved_base: Optional[str],
    staged: bool,
) -> Dict[str, Set[int]]:
    if staged:
        diff_cmd = build_canonical_git_diff_cmd(root, ["--cached", "--unified=0", "--", "*.java"])
        diff_label = "staged index"
    else:
        if resolved_base is None:
            return {}
        diff_cmd = build_canonical_git_diff_cmd(root, ["--unified=0", resolved_base, "--", "*.java"])
        diff_label = resolved_base
    try:
        proc = subprocess.run(
            diff_cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=30.0,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"git diff (java guard against {diff_label}) failed: {exc}") from exc
    if proc.returncode != 0:
        raise RuntimeError(f"git diff (java guard) failed against {diff_label}: {proc.stderr.strip()}")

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


def audit_diff_java_guard(
    repo_root: Path,
    config: ProjectConfig,
    *,
    resolved_base: Optional[str],
    staged: bool = False,
) -> List[str]:
    """Audit touched/untracked `.java` files in the active diff or staged index."""
    if not is_java_guard_enabled(config):
        return []
    root = Path(repo_root).resolve()
    r0 = config.rule0
    skip_dirs = set(r0.skip_dirs)

    added_map = _collect_diff_added_java_lines(root, resolved_base=resolved_base, staged=staged)
    untracked: Set[str] = set()
    if not staged:
        try:
            st = subprocess.run(
                [
                    "git",
                    "-C",
                    str(root),
                    "-c",
                    "core.quotepath=false",
                    "ls-files",
                    "--others",
                    "--exclude-standard",
                    "--",
                    "*.java",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=15.0,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError(f"git ls-files (java guard) failed: {exc}") from exc
        if st.returncode != 0:
            raise RuntimeError(f"git ls-files (java guard) failed: {st.stderr.strip()}")
        for ln in st.stdout.splitlines():
            clean = _strip_dot_slash(ln)
            if clean and not (set(Path(clean).parts) & skip_dirs):
                untracked.add(clean)

    test_roots: List[str] = list(config.test_audit.test_dirs)
    if (root / "src" / "test" / "java").is_dir() and "src/test/java" not in test_roots:
        test_roots.append("src/test/java")

    touched = sorted(set(added_map.keys()) | untracked)
    violations: List[str] = []

    for rel in touched:
        norm_rel = _strip_dot_slash(rel)
        if not norm_rel.endswith(".java") or (set(Path(norm_rel).parts) & skip_dirs):
            continue
        raw_fp = root / norm_rel
        fp = raw_fp.resolve()
        if not fp.is_relative_to(root):
            continue
        in_scan_dirs = _is_under_any_dir(fp, root, r0.scan_dirs)
        in_test_dirs = _is_under_any_dir(fp, root, test_roots) and is_java_test_file(norm_rel)
        if not in_scan_dirs and not in_test_dirs:
            continue

        added_lns = added_map.get(rel) or added_map.get(norm_rel) or set()
        source_override: Optional[str] = None
        if staged:
            try:
                blob = subprocess.run(
                    ["git", "-C", str(root), "show", f":{norm_rel}"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8-sig",
                    errors="replace",
                    check=False,
                    timeout=15.0,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise RuntimeError(f"git show :{norm_rel} failed: {exc}") from exc
            if blob.returncode != 0:
                if not added_lns:
                    continue
                raise RuntimeError(f"git show :{norm_rel} failed: {blob.stderr.strip()}")
            source_override = blob.stdout
        else:
            if _is_link_or_junction(raw_fp) or not fp.is_file():
                continue

        in_strict_src = _is_under_any_dir(fp, root, r0.strict_src_dirs)
        res = scan_java_file(
            fp,
            norm_rel,
            in_strict_src=in_strict_src,
            cfg=config,
            source_override=source_override,
            test_assertions_only=not in_scan_dirs,
        )

        def _is_touched_span(start_ln: int, end_ln: int) -> bool:
            if norm_rel in untracked or rel in untracked:
                return True
            return any(ln in added_lns for ln in range(start_ln, end_ln + 1))

        if r0.check_data_swallowers:
            for item in res["silent_swallow"]:
                if _is_touched_span(int(item["line"]), int(item["end_line"])):
                    violations.append(
                        f"[Diff JavaSilentSwallower] {norm_rel}:{item['line']} `{item['handler']}` ({item['kind']} catch block without rethrow/escalation)"
                    )
        for item in res["swallowed_assertions"]:
            if _is_touched_span(int(item["line"]), int(item["end_line"])):
                violations.append(
                    f"[Diff JavaSwallowedAssertion] {norm_rel}:{item['line']} `{item['handler']}` masks failing test assertion/verification"
                )
        if r0.check_broad_except:
            for item in res["broad_catch"]:
                if _is_touched_span(int(item["line"]), int(item["end_line"])):
                    violations.append(
                        f"[Diff JavaBroadCatch] {norm_rel}:{item['line']} unannotated `{item['handler']}` without explicit rethrow"
                    )
        if r0.check_hardcoded_paths_in_src:
            for item in res["hardcoded_paths"]:
                if _is_touched_span(int(item["line"]), int(item["end_line"])):
                    violations.append(
                        f"[Diff JavaHardcodedPath] {norm_rel}:{item['line']} hardcoded OS/local path literal `{item['literal']}`"
                    )

    return violations
