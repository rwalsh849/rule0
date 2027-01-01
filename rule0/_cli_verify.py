"""Unified `rule0 verify` and `rule0 upgrade-notes` implementation helpers (pure stdlib)."""

from __future__ import annotations

import argparse
import contextlib
import importlib.resources
import io
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from rule0 import __version__
from rule0.config import ProjectConfig, infer_friction_source, load_config, record_friction_event

_SEMVER_RE = re.compile(r"^[vV]?(\d+)\.(\d+)\.(\d+)$")
_CHANGELOG_H2_RE = re.compile(r"^##\s+[vV]?(\d+\.\d+\.\d+)\b.*$")
_CHANGELOG_UPGRADE_H3_RE = re.compile(r"^###\s+Upgrade\s+Notes\b", re.IGNORECASE)
VERSION_RELPATH = ".agents/rule0/VERSION"
MANIFEST_RELPATH = ".agents/rule0/MANIFEST.json"


def run_git(repo_root: Path, args: Sequence[str], timeout: float = 10.0) -> Tuple[int, str, str]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=timeout,
        )
        return proc.returncode, (proc.stdout or "").strip(), (proc.stderr or "").strip()
    except (OSError, subprocess.SubprocessError) as exc:
        err_msg = str(exc)
        return 1, "", err_msg


def parse_semver_str(raw: str, *, flag_name: str) -> Tuple[str, Tuple[int, int, int]]:
    cleaned = str(raw).strip()
    m = _SEMVER_RE.match(cleaned)
    if not m:
        raise ValueError(
            f"Invalid {flag_name} version {raw!r}; expected SemVer X.Y.Z (or vX.Y.Z)."
        )
    parts = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return f"{parts[0]}.{parts[1]}.{parts[2]}", parts


def read_recorded_repo_version(repo_root: Path) -> Optional[str]:
    version_path = repo_root / VERSION_RELPATH
    if not version_path.is_file():
        return None
    try:
        raw = version_path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return None
    m = _SEMVER_RE.match(raw)
    if not m:
        return None
    return f"{int(m.group(1))}.{int(m.group(2))}.{int(m.group(3))}"


def resolve_changelog_path(
    repo_root: Path,
    explicit_path: Optional[str] = None,
    *,
    bundled_assets_root_fn: Optional[Callable[[], Path]] = None,
) -> Path:
    if explicit_path is not None and str(explicit_path).strip():
        cand = Path(str(explicit_path).strip()).resolve()
        if not cand.is_file():
            raise FileNotFoundError(f"CHANGELOG.md not found at explicit --changelog-path: {cand}")
        return cand

    submodule_changelog = repo_root / ".rule0" / "CHANGELOG.md"
    if submodule_changelog.is_file() and not (repo_root / MANIFEST_RELPATH).is_file():
        return submodule_changelog.resolve()

    if bundled_assets_root_fn is not None:
        try:
            assets_root = bundled_assets_root_fn()
            bundled_changelog = assets_root / "CHANGELOG.md"
            if bundled_changelog.is_file():
                return bundled_changelog.resolve()
        except FileNotFoundError:
            pass

    pkg_changelog = importlib.resources.files("rule0").joinpath("_bundled_assets", "CHANGELOG.md")
    if pkg_changelog.is_file():
        return Path(str(pkg_changelog)).resolve()

    for fallback in (submodule_changelog, repo_root / "CHANGELOG.md"):
        if fallback.is_file():
            return fallback.resolve()

    raise FileNotFoundError(
        "Unable to locate CHANGELOG.md in bundled rule0 assets, .rule0/CHANGELOG.md, "
        "or repository root; pass --changelog-path explicitly."
    )


def extract_upgrade_notes(
    changelog_path: Path,
    *,
    from_version: Optional[str] = None,
    to_version: Optional[str] = None,
) -> Dict[str, Any]:
    """Stream `changelog_path` and extract only `## <ver>` + `### Upgrade Notes` sections.

    When `from_version` is given, selects versions strictly greater than `from_version` and
    less than or equal to `to_version` (or highest version in `changelog_path` when `to_version`
    is None). When `from_version` is None, extracts only `to_version` (or the latest entry).
    """
    resolved_path = Path(changelog_path).resolve()
    if not resolved_path.is_file():
        raise FileNotFoundError(f"CHANGELOG.md not found: {resolved_path}")

    from_clean: Optional[str] = None
    from_tuple: Optional[Tuple[int, int, int]] = None
    if from_version is not None and str(from_version).strip():
        from_clean, from_tuple = parse_semver_str(from_version, flag_name="--from-version")

    to_clean: Optional[str] = None
    to_tuple: Optional[Tuple[int, int, int]] = None
    if to_version is not None and str(to_version).strip():
        to_clean, to_tuple = parse_semver_str(to_version, flag_name="--to-version")

    if from_tuple is not None and to_tuple is not None and from_tuple > to_tuple:
        raise ValueError(
            f"--from-version ({from_clean}) cannot be newer than --to-version ({to_clean})."
        )

    parsed_entries: List[Dict[str, Any]] = []
    cur_entry: Optional[Dict[str, Any]] = None
    in_upgrade_notes = False

    def _finalize_entry(entry: Optional[Dict[str, Any]]) -> None:
        if entry is None:
            return
        lines_list: List[str] = entry["notes_lines"]
        while lines_list and not lines_list[0].strip():
            lines_list.pop(0)
        while lines_list and not lines_list[-1].strip():
            lines_list.pop()
        parsed_entries.append(entry)

    with resolved_path.open("r", encoding="utf-8") as fh:
        for raw_line in fh:
            line = raw_line.rstrip("\r\n")
            stripped = line.strip()
            m_h2 = _CHANGELOG_H2_RE.match(stripped)
            if m_h2:
                _finalize_entry(cur_entry)
                ver_str, ver_tup = parse_semver_str(m_h2.group(1), flag_name="CHANGELOG heading")
                cur_entry = {
                    "version": ver_str,
                    "ver_tuple": ver_tup,
                    "heading": stripped,
                    "has_upgrade_notes": False,
                    "notes_lines": [],
                }
                in_upgrade_notes = False
                continue
            if cur_entry is None:
                continue
            if stripped.startswith("## "):
                _finalize_entry(cur_entry)
                cur_entry = None
                in_upgrade_notes = False
                continue
            if stripped.startswith("### "):
                if _CHANGELOG_UPGRADE_H3_RE.match(stripped):
                    in_upgrade_notes = True
                    cur_entry["has_upgrade_notes"] = True
                else:
                    in_upgrade_notes = False
                continue
            if in_upgrade_notes:
                cur_entry["notes_lines"].append(line)
    _finalize_entry(cur_entry)

    if not parsed_entries:
        raise ValueError(f"No '## X.Y.Z' release headings found in {resolved_path}")

    highest_entry = max(parsed_entries, key=lambda e: e["ver_tuple"])
    eff_to_tuple = to_tuple if to_tuple is not None else highest_entry["ver_tuple"]
    eff_to_clean = to_clean if to_clean is not None else highest_entry["version"]

    if from_tuple is not None and from_tuple > eff_to_tuple:
        raise ValueError(
            f"--from-version ({from_clean}) cannot be newer than target version ({eff_to_clean})."
        )

    selected: List[Dict[str, Any]] = []
    for entry in parsed_entries:
        vt = entry["ver_tuple"]
        if from_tuple is not None:
            if from_tuple < vt <= eff_to_tuple:
                selected.append(entry)
        else:
            if vt == eff_to_tuple:
                selected.append(entry)

    if from_tuple is None and to_clean is not None and not selected:
        raise ValueError(f"Target version {to_clean} not found in {resolved_path}")

    sections: List[Dict[str, Any]] = []
    md_blocks: List[str] = []
    for entry in selected:
        notes_body = "\n".join(entry["notes_lines"]) if entry["notes_lines"] else "- No breaking or migration notes recorded."
        sections.append(
            {
                "version": entry["version"],
                "heading": entry["heading"],
                "has_upgrade_notes": bool(entry["has_upgrade_notes"]),
                "upgrade_notes": notes_body,
            }
        )
        md_blocks.append(f"{entry['heading']}\n### Upgrade Notes\n{notes_body}")

    if md_blocks:
        rendered_md = "\n\n".join(md_blocks)
    elif from_clean is not None and from_clean == eff_to_clean:
        rendered_md = f"No intermediate upgrade notes (already at {eff_to_clean})."
    else:
        rendered_md = f"No upgrade notes found for {f'{from_clean}..{eff_to_clean}' if from_clean else eff_to_clean}."

    return {
        "ok": True,
        "changelog_path": str(resolved_path),
        "from_version": from_clean,
        "to_version": eff_to_clean,
        "versions": [s["version"] for s in sections],
        "sections": sections,
        "markdown": rendered_md,
    }


def run_upgrade_notes_cli(
    args: argparse.Namespace,
    *,
    bundled_assets_root_fn: Optional[Callable[[], Path]] = None,
) -> int:
    root = Path(args.repo_root).resolve() if args.repo_root else Path.cwd().resolve()
    if not root.is_dir():
        print(f"ERROR: Target repository root does not exist: {root}", file=sys.stderr)
        return 2

    try:
        changelog_path = resolve_changelog_path(root, args.changelog_path, bundled_assets_root_fn=bundled_assets_root_fn)
        eff_from = args.from_version
        if eff_from is None and args.to_version is None:
            recorded = read_recorded_repo_version(root)
            if recorded is not None and recorded != __version__:
                eff_from = recorded
        result = extract_upgrade_notes(
            changelog_path,
            from_version=eff_from,
            to_version=args.to_version,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, indent=2, allow_nan=False))
    else:
        print(result["markdown"])
    return 0


def resolve_verify_diff_target(
    repo_root: Path,
    cfg: ProjectConfig,
    *,
    explicit_base_ref: Optional[str],
    staged: bool,
) -> Tuple[str, Optional[str], Optional[str]]:
    """Resolve diff mode (`'staged'`, `'base_ref'`, `'skipped'`, or `'error'`) for `rule0 verify`."""
    rc_wt, out_wt, _ = run_git(repo_root, ["rev-parse", "--is-inside-work-tree"])
    in_git = rc_wt == 0 and out_wt == "true"

    if staged:
        if not in_git:
            return ("error", None, "[DiffGitError] --staged requested outside a Git working tree")
        return ("staged", None, None)

    if explicit_base_ref is not None:
        clean_ref = explicit_base_ref.strip()
        if not clean_ref or clean_ref.startswith("-"):
            return ("error", None, f"[DiffBaseRefError] Invalid --base-ref: {explicit_base_ref!r}")
        if not in_git:
            return (
                "error",
                None,
                f"[DiffGitError] --base-ref {clean_ref!r} requested outside a Git working tree",
            )
        rc_v, _, err_v = run_git(repo_root, ["rev-parse", "--verify", f"{clean_ref}^{{commit}}"])
        if rc_v != 0:
            return (
                "error",
                None,
                f"[DiffBaseRefError] Unable to resolve --base-ref {clean_ref!r}: {err_v or 'unknown revision'}",
            )
        return ("base_ref", clean_ref, None)

    if not in_git:
        return ("skipped", None, None)

    rc_head, head_sha, _ = run_git(repo_root, ["rev-parse", "--verify", "HEAD^{commit}"])
    if rc_head != 0 or not head_sha:
        return ("skipped", None, None)

    remote_candidates: List[str] = []
    local_branch_candidates: List[str] = []
    if cfg.worktree.default_branch and cfg.worktree.default_branch.strip():
        clean_def = (
            cfg.worktree.default_branch.strip()
            .removeprefix("origin/")
            .removeprefix("refs/heads/")
            .strip()
        )
        if clean_def:
            remote_candidates.append(f"origin/{clean_def}")
            local_branch_candidates.append(clean_def)

    rc_sym, sym_ref, _ = run_git(repo_root, ["symbolic-ref", "--short", "refs/remotes/origin/HEAD"])
    if rc_sym == 0 and sym_ref and sym_ref not in remote_candidates:
        remote_candidates.append(sym_ref)

    for rem in ("origin/main", "origin/master"):
        if rem not in remote_candidates:
            remote_candidates.append(rem)
    for loc in ("main", "master"):
        if loc not in local_branch_candidates:
            local_branch_candidates.append(loc)

    rc_cb, cur_branch, _ = run_git(repo_root, ["symbolic-ref", "--quiet", "--short", "HEAD"])
    active_branch = cur_branch if rc_cb == 0 else ""

    default_cand: Optional[str] = None
    for cand in remote_candidates:
        rc_c, _, _ = run_git(repo_root, ["rev-parse", "--verify", f"{cand}^{{commit}}"])
        if rc_c == 0:
            default_cand = cand
            break

    if default_cand is None:
        for cand in local_branch_candidates:
            rc_c, cand_sha, _ = run_git(repo_root, ["rev-parse", "--verify", f"{cand}^{{commit}}"])
            if rc_c == 0 and cand_sha and (cand_sha != head_sha or active_branch != cand):
                default_cand = cand
                break

    if default_cand is None and head_sha:
        rc_porc, out_porc, _ = run_git(repo_root, ["status", "--porcelain"])
        if rc_porc == 0 and out_porc.strip():
            default_cand = "HEAD"

    # Prefer configured rolling integration branch (`origin/<queue.integration_branch>` or local)
    # when HEAD is on or branched from an active train ahead of the default branch.
    int_branch = str(getattr(cfg.queue, "integration_branch", "") or "").strip()
    if int_branch:
        clean_int = (
            int_branch.removeprefix("refs/remotes/")
            .removeprefix("origin/")
            .removeprefix("refs/heads/")
            .strip()
        )
        if clean_int:
            train_candidates = [(f"origin/{clean_int}", True), (clean_int, False)]
            default_mb: Optional[str] = None
            if default_cand is not None:
                rc_dmb, out_dmb, _ = run_git(repo_root, ["merge-base", default_cand, "HEAD"])
                default_mb = out_dmb if rc_dmb == 0 and out_dmb else None
            for t_cand, is_remote_t in train_candidates:
                rc_tc, tc_sha, _ = run_git(repo_root, ["rev-parse", "--verify", f"{t_cand}^{{commit}}"])
                if rc_tc != 0 or not tc_sha:
                    continue
                if not is_remote_t and tc_sha == head_sha and active_branch == t_cand:
                    continue
                rc_tmb, train_mb, _ = run_git(repo_root, ["merge-base", t_cand, "HEAD"])
                if rc_tmb != 0 or not train_mb:
                    continue
                if default_cand is None or default_mb is None:
                    return ("base_ref", t_cand, None)
                if train_mb != default_mb:
                    rc_anc, _, _ = run_git(repo_root, ["merge-base", "--is-ancestor", default_mb, train_mb])
                    if rc_anc == 0:
                        return ("base_ref", t_cand, None)
                break

    if default_cand is not None:
        return ("base_ref", default_cand, None)

    rc_p, _, _ = run_git(repo_root, ["rev-parse", "--verify", "HEAD~1^{commit}"])
    if rc_p == 0:
        return ("base_ref", "HEAD~1", None)

    return ("skipped", None, None)


def run_verify(
    repo_root: Path,
    *,
    config_path: Optional[Path] = None,
    base_ref: Optional[str] = None,
    staged: bool = False,
    with_tests: bool = False,
    mutate_diff: bool = False,
    min_mutation_score: Optional[float] = None,
    max_mutants: Optional[int] = None,
    mutation_test_cmd: Optional[str] = None,
    use_cache: bool = True,
    capture_test_output: bool = True,
) -> Dict[str, Any]:
    """Run auto-detected Level 1/2/3 Rule 0, diff, plugin (e.g. SDID spec), and test-audit checks in one pass."""
    from rule0 import guard, test_audit
    from rule0.plugins import PluginLoadError, run_plugin_verify

    root = Path(repo_root).resolve()
    cfg = load_config(root, config_path=config_path)
    drift_warning = guard.check_materialized_asset_version_drift(root)

    # (a) Guard + Diff
    f_src = infer_friction_source()
    guard_violations = list(guard.audit_repo_rule0_invariants(root, config=cfg, use_cache=use_cache))
    record_friction_event(root, source=f_src, tool="guard", outcome="fail" if guard_violations else "pass", messages=guard_violations, config=cfg)
    guard_status = str(len(guard_violations))

    diff_mode, resolved_base_ref, diff_target_err = resolve_verify_diff_target(
        root, cfg, explicit_base_ref=base_ref, staged=staged
    )
    diff_violations: List[str] = []
    if diff_mode == "error":
        diff_applicable = True
        if diff_target_err:
            diff_violations.append(diff_target_err)
        diff_status = str(len(diff_violations))
    elif diff_mode == "skipped":
        diff_applicable = False
        diff_status = "skipped"
    else:
        diff_applicable = True
        guard_base_arg = base_ref if base_ref is not None else resolved_base_ref
        try:
            diff_violations = list(
                guard.audit_diff_rule0_invariants(
                    root, base_ref=guard_base_arg, config=cfg, staged=(diff_mode == "staged"), use_cache=use_cache
                )
            )
        except RuntimeError as exc:
            diff_violations = [f"[DiffRuntimeError] {exc}"]
        record_friction_event(root, source=f_src, tool="guard", outcome="fail" if diff_violations else "pass", messages=diff_violations, config=cfg)
        diff_status = str(len(diff_violations))

    # (b) Spec / Plugin verify slots (via Rule0Plugin.on_verify)
    spec_applicable = False
    spec_status = "n/a"
    spec_dir_reported: Optional[str] = None
    spec_checks_run: List[str] = []
    spec_violations: List[str] = []
    extra_plugin_violations: List[str] = []
    try:
        plugin_verify_results = run_plugin_verify(
            root,
            cfg,
            staged=(diff_mode == "staged"),
            base_ref=resolved_base_ref,
            use_cache=use_cache,
        )
    except PluginLoadError as exc:
        spec_applicable = True
        spec_violations = [f"[Rule0PluginFailClosed] {exc}"]
        spec_status = f"fail({len(spec_violations)})"
        plugin_verify_results = []

    for pv in plugin_verify_results:
        if pv.get("slot") == "spec":
            spec_applicable = bool(pv.get("applicable", False))
            spec_status = str(pv.get("status") or ("ok" if not pv.get("violations") else f"fail({len(pv.get('violations') or ())})"))
            spec_dir_reported = pv.get("spec_dir")
            spec_checks_run = list(pv.get("checks_run") or ())
            spec_violations = [str(v) for v in (pv.get("violations") or ())]
        else:
            extra_plugin_violations.extend(str(v) for v in (pv.get("violations") or ()))
    if extra_plugin_violations:
        guard_violations.extend(extra_plugin_violations)
        guard_status = str(len(guard_violations))

    # (c) Tests (static quality/inefficiency audit + optional --with-tests execution & budgets)
    tcfg = cfg.test_audit
    existing_test_dirs = tuple(
        d for d in tcfg.test_dirs if (Path(d).resolve() if Path(d).is_absolute() else (root / d).resolve()).is_dir()
    )
    diff_test_dirs: List[str] = list(existing_test_dirs)
    if resolved_base_ref is not None:
        for raw_td in tcfg.test_dirs:
            if raw_td in diff_test_dirs or Path(raw_td).is_absolute():
                continue
            rc_td, out_td, _ = run_git(root, ["ls-tree", "-r", "--name-only", resolved_base_ref, "--", raw_td])
            if rc_td == 0 and out_td:
                diff_test_dirs.append(raw_td)
    has_junit = bool(tcfg.junit_xml_paths)
    static_test_violations: List[str] = []
    diff_test_violations: List[str] = []
    test_failure_messages: List[str] = []
    budget_violations: List[str] = []
    mutation_violations: List[str] = []
    mutation_report: Optional[Dict[str, Any]] = None
    test_violations: List[str] = []
    budget_report: Optional[Dict[str, Any]] = None
    tests_run_count = test_failures_count = test_errors_count = test_skipped_count = 0
    suite_elapsed_s = 0.0

    if not existing_test_dirs and not diff_test_dirs and not has_junit and not (mutate_diff and mutation_test_cmd):
        if with_tests or mutate_diff:
            tests_applicable = True
            flag_label = "--with-tests/--mutate-diff" if (with_tests and mutate_diff) else ("--with-tests" if with_tests else "--mutate-diff")
            test_violations.append(
                f"[TestDirMissing] {flag_label} requested, but no configured test_dirs exist: {list(tcfg.test_dirs)}"
            )
            tests_status = "fail(1)"
        else:
            tests_applicable = False
            tests_status = "n/a"
    else:
        tests_applicable = True
        seen_parse_errs: set[str] = set()
        if existing_test_dirs:
            timing_static = test_audit.audit_test_files_static(
                root,
                test_dirs=existing_test_dirs,
                skip_dirs=cfg.rule0.skip_dirs,
                check_sleep_calls=tcfg.check_sleep_calls,
                max_sleep_seconds=tcfg.max_sleep_seconds,
                max_subprocesses_per_test=tcfg.max_subprocesses_per_test,
            )
            quality_report = test_audit.audit_test_quality_static(
                root,
                test_dirs=existing_test_dirs,
                skip_dirs=cfg.rule0.skip_dirs,
                strict_src_dirs=cfg.rule0.strict_src_dirs,
                scan_dirs=cfg.rule0.scan_dirs,
            )
            seen_parse_errs = {v.split(":", 1)[0] for v in timing_static if v.startswith("[TestAuditParseError]")}
            static_test_violations = list(timing_static) + [
                v
                for v in quality_report["violations"]
                if not (v.startswith("[TestAuditParseError]") and v.split(":", 1)[0] in seen_parse_errs)
            ]
            seen_parse_errs.update(
                v.split(":", 1)[0] for v in static_test_violations if v.startswith("[TestAuditParseError]")
            )

        if resolved_base_ref is not None and diff_test_dirs:
            try:
                tdiff_rep = test_audit.audit_test_diff(
                    root,
                    base_ref=resolved_base_ref,
                    test_dirs=tuple(diff_test_dirs),
                    skip_dirs=cfg.rule0.skip_dirs,
                    strict_src_dirs=cfg.rule0.strict_src_dirs,
                    scan_dirs=cfg.rule0.scan_dirs,
                )
                diff_test_violations = list(tdiff_rep["violations"])
            except ValueError as exc:
                err_txt = str(exc)
                if not (err_txt.startswith("[TestAuditParseError]") and seen_parse_errs):
                    diff_test_violations = [
                        err_txt if err_txt.startswith("[") else f"[TestDiffError] {err_txt}"
                    ]

        if with_tests:
            from rule0._guard_test_selection import (
                discover_source_roots_for_imports,
                is_worker_feature_branch,
                select_affected_test_files,
            )

            timings: List[Any] = []
            summaries: List[Dict[str, Any]] = []
            if existing_test_dirs:
                ut_paths = [Path(d).resolve() if Path(d).is_absolute() else (root / d).resolve() for d in existing_test_dirs]
                extra_sys_p = [root / sr for sr in discover_source_roots_for_imports(root, cfg)]
                sel_test_paths: Optional[List[Path]] = None
                if (
                    use_cache
                    and cfg.train.worker_verify_mode == "targeted"
                    and resolved_base_ref is not None
                    and is_worker_feature_branch(root, cfg)
                ):
                    aff = select_affected_test_files(
                        root,
                        base_ref=resolved_base_ref,
                        test_dirs=existing_test_dirs,
                        pattern=tcfg.unittest_pattern,
                        config=cfg,
                    )
                    sel_test_paths = [root / rel for rel in aff["selected_test_files"]]
                if capture_test_output:
                    cap_out, cap_err = io.StringIO(), io.StringIO()
                    with contextlib.redirect_stdout(cap_out), contextlib.redirect_stderr(cap_err):
                        ut_timings, ut_summary = test_audit.run_unittest_timed(
                            ut_paths,
                            pattern=tcfg.unittest_pattern,
                            start_root=root,
                            selected_files=sel_test_paths,
                            extra_sys_paths=extra_sys_p,
                        )
                else:
                    ut_timings, ut_summary = test_audit.run_unittest_timed(
                        ut_paths,
                        pattern=tcfg.unittest_pattern,
                        start_root=root,
                        selected_files=sel_test_paths,
                        extra_sys_paths=extra_sys_p,
                    )
                timings.extend(ut_timings)
                summaries.append(ut_summary)
                suite_elapsed_s += float(ut_summary["suite_elapsed_seconds"])

            if has_junit:
                xml_paths = [Path(p).resolve() if Path(p).is_absolute() else (root / p).resolve() for p in tcfg.junit_xml_paths]
                try:
                    jx_timings, jx_summary = test_audit.parse_junit_xml(xml_paths)
                    timings.extend(jx_timings)
                    summaries.append(jx_summary)
                    suite_elapsed_s += float(jx_summary["suite_elapsed_seconds"])
                except (FileNotFoundError, ValueError) as exc:
                    test_failure_messages.append(f"[TestJUnitError] {exc}")

            tests_run_count = sum(int(s["tests_run"]) for s in summaries)
            test_failures_count = sum(int(s["failures"]) for s in summaries)
            test_errors_count = sum(int(s["errors"]) for s in summaries)
            test_skipped_count = sum(int(s["skipped"]) for s in summaries)
            for s in summaries:
                test_failure_messages.extend(f"[TestFailure] {msg}" for msg in s["failure_messages"])

            baseline_doc: Optional[Dict[str, Any]] = None
            if tcfg.baseline_path and timings:
                bp = Path(tcfg.baseline_path).resolve() if Path(tcfg.baseline_path).is_absolute() else (root / tcfg.baseline_path).resolve()
                try:
                    baseline_doc = test_audit.load_timing_baseline(bp)
                except (FileNotFoundError, ValueError) as exc:
                    budget_violations.append(f"[TestTimingBaseline] {exc}")

            if timings:
                budget_report = test_audit.evaluate_timing_budgets(
                    timings,
                    suite_elapsed_seconds=suite_elapsed_s,
                    max_total_seconds=tcfg.max_total_seconds,
                    max_test_seconds=tcfg.max_test_seconds,
                    baseline=baseline_doc,
                    max_regression_pct=tcfg.max_regression_pct,
                    min_regression_delta_seconds=tcfg.min_regression_delta_seconds,
                    exempt_tests=tcfg.exempt_tests,
                    top_n=tcfg.top_n,
                )
                budget_violations.extend(budget_report["violations"])

            test_violations = [*static_test_violations, *diff_test_violations, *test_failure_messages, *budget_violations]
            passed_n = max(0, tests_run_count - test_failures_count - test_errors_count)
            tests_status = (
                f"{passed_n}/{tests_run_count} ({suite_elapsed_s:.1f}s)"
                if not test_violations
                else f"fail({passed_n}/{tests_run_count}, {len(test_violations)})"
            )
        else:
            test_violations = [*static_test_violations, *diff_test_violations]
            tests_status = "static-ok" if not test_violations else f"static-fail({len(test_violations)})"

        if mutate_diff:
            if diff_mode == "staged":
                mutation_violations.append(
                    "[TestMutationError] --mutate-diff cannot be combined with --staged (mutates working-tree files against a Git base ref)"
                )
            elif not resolved_base_ref:
                mutation_violations.append(
                    "[TestMutationError] --mutate-diff requested, but no Git base ref could be resolved"
                )
            else:
                eff_max_mut = max_mutants if max_mutants is not None else test_audit.DEFAULT_MAX_MUTANTS
                try:
                    mutation_report = test_audit.audit_diff_mutations(
                        root,
                        base_ref=resolved_base_ref,
                        config=cfg,
                        test_dirs=existing_test_dirs or None,
                        mutation_test_cmd=mutation_test_cmd,
                        max_mutants=eff_max_mut,
                        min_mutation_score=min_mutation_score,
                    )
                    mutation_violations.extend(str(v) for v in (mutation_report.get("violations") or ()))
                except (ValueError, RuntimeError, OSError) as exc:
                    err_txt = str(exc)
                    mutation_violations.append(
                        err_txt if err_txt.startswith("[") else f"[TestMutationError] {err_txt}"
                    )
            if mutation_violations:
                test_violations.extend(mutation_violations)
            if mutation_report is not None:
                mut_k = int(mutation_report.get("killed", 0))
                mut_n = int(mutation_report.get("total_evaluated", 0))
                mut_tag = f"mut={mut_k}/{mut_n}" if not mutation_violations else f"mut-fail({mut_k}/{mut_n})"
                tests_status = f"{tests_status}, {mut_tag}"
            elif mutation_violations:
                tests_status = f"{tests_status}, mut-fail({len(mutation_violations)})"

        record_friction_event(
            root, source=f_src, tool="test_audit", outcome="fail" if test_violations else "pass",
            messages=test_violations, default_code="TestAuditFailure", config=cfg,
        )

    all_violations = [*guard_violations, *diff_violations, *spec_violations, *test_violations]
    ok = len(all_violations) == 0
    summary_line = f"VERIFY [{'OK' if ok else 'FAIL'}]: guard={guard_status}, diff={diff_status}, spec={spec_status}, tests={tests_status}"

    return {
        "ok": ok,
        "repo_root": str(root),
        "summary": summary_line,
        "drift_warning": drift_warning,
        "guard": {"ok": not guard_violations, "status": guard_status, "violation_count": len(guard_violations), "violations": guard_violations},
        "diff": {
            "applicable": diff_applicable, "ok": not diff_violations, "status": diff_status,
            "mode": diff_mode, "base_ref": resolved_base_ref, "violation_count": len(diff_violations), "violations": diff_violations,
        },
        "spec": {
            "applicable": spec_applicable, "ok": not spec_violations, "status": spec_status,
            "spec_dir": spec_dir_reported if spec_applicable else None, "checks_run": spec_checks_run,
            "violation_count": len(spec_violations), "violations": spec_violations,
        },
        "tests": {
            "applicable": tests_applicable, "ok": not test_violations, "status": tests_status,
            "with_tests": with_tests, "tests_run": tests_run_count, "failures": test_failures_count,
            "errors": test_errors_count, "skipped": test_skipped_count,
            "suite_elapsed_seconds": round(suite_elapsed_s, 4) if (with_tests and tests_applicable) else None,
            "static_violations": static_test_violations, "diff_violations": diff_test_violations,
            "failure_messages": test_failure_messages,
            "budget_violations": budget_violations,
            "mutation_violations": mutation_violations,
            "mutation": mutation_report,
            "top_slowest": budget_report["top_slowest"] if budget_report is not None else [],
            "top_n_share_pct": budget_report["top_n_share_pct"] if budget_report is not None else 0.0,
            "violation_count": len(test_violations), "violations": test_violations,
        },
        "violations": all_violations,
    }

