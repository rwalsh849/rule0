"""Git-diff test assertion-weakening and untested-code-diff audits (`guard_engine`, `#288`)."""

from __future__ import annotations

import difflib
import fnmatch
import io
import os
from pathlib import Path
import re
import subprocess
import tokenize
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from rule0._guard_ast import DIRECTIVE_RULE0_OK_RE as _DIRECTIVE_RULE0_OK_RE
from rule0._guard_test_quality import (
    CommentMap as _CommentMap,
    TestNodeMetrics as _TestNodeMetrics,
    analyze_module_ast as _analyze_module_ast,
    discover_src_root_packages as _discover_src_root_packages,
    summarize_rule_counts,
)
from rule0.config import (
    DEFAULT_SKIP_DIRS,
    GIT_EMPTY_TREE_SHAS,
    ProjectConfig,
    build_canonical_git_diff_cmd,
    resolve_git_head_or_empty_tree,
)


def run_git(root: Path, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    cmd = (
        build_canonical_git_diff_cmd(root, args[1:])
        if args and str(args[0]) == "diff"
        else ["git", "-C", str(root), "-c", "core.quotepath=false", *args]
    )
    try:
        return subprocess.run(
            cmd,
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
    if clean_ref in GIT_EMPTY_TREE_SHAS:
        verify_tree = run_git(root, ["rev-parse", "--verify", f"{clean_ref}^{{tree}}"])
        if verify_tree.returncode != 0 or not verify_tree.stdout.strip():
            detail = (verify_tree.stderr or verify_tree.stdout or "invalid empty-tree ref").strip()
            raise ValueError(f"Cannot resolve empty-tree --base-ref {clean_ref!r}: {detail}")
        return verify_tree.stdout.strip()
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
        diff_args = ["diff", "-U0", resolve_git_head_or_empty_tree(root), "--", rel_posix]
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
            cmd = ["diff", "--name-only", "--diff-filter=ACMR", resolve_git_head_or_empty_tree(root)]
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
