"""Single-repo engineering goodness scorecard (`rule0 scorecard`, `#268`).

Pure Python standard library (`0s` startup), read-only, strictly human-diagnostic (`DEC-023`).
Computes:
  1. Fault Slippage Analysis (FSA, Stages S1-S5; S0 via `Rule0Plugin.on_scorecard`)
  2. Right-censored 3d / 7d / 14d diff-hunk Code Survival / Code Redos + 7d/14d system turnover
  3. Effort per feature & human leverage (friction retries, CI round-trips, autonomy hours)
  4. Design-to-Prod lead time decomposition (T_build, T_verify CI vs human & Tier 0/1/2, T_ship)
  5. Structural health: gated hygiene paired with ungated bloat canaries + disaggregated CI
  6. Single-repo causal diagnostics: auto-anchored milestones, within-window stratification,
     and Over-Governance / Bureaucracy Alarm (Governance ROI)
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

sys.dont_write_bytecode = True

if __package__ in (None, ""):
    _THIS_DIR = str(Path(__file__).resolve().parent)
    _THIS_ROOT = str(Path(__file__).resolve().parent.parent)
    # Remove script directory so modules like `rule0/queue.py` cannot shadow stdlib `queue`.
    sys.path[:] = [p for p in sys.path if p and str(Path(p).resolve()) != _THIS_DIR]
    if _THIS_ROOT not in sys.path:
        sys.path.insert(0, _THIS_ROOT)

from rule0._guard_advise import build_process_drift_inventory, is_link_or_junction
from rule0._guard_friction import build_friction_report
from rule0._guard_layer_gravity import audit_repo_layer_gravity
from rule0.config import ConfigError, ProjectConfig, is_friction_telemetry_enabled, load_config
from rule0.plugins import PluginLoadError, Rule0Plugin, run_plugin_scorecard

_PROD_CODE_RE = re.compile(r"\.(?:py|ts|tsx|js|jsx|mjs|cjs|rs|go|java|kt|cs|cpp|cc|c|h|hpp|rb|swift|sql|sh)$", re.I)
_TEST_FILE_RE = re.compile(
    r"(?:^|/)tests?/|test_[^/]+\.py$|_test\.(?:py|ts|tsx|js|rs|go)$|\.(?:test|spec)\.(?:ts|tsx|js|jsx)$",
    re.I,
)
_SPEC_FILE_RE = re.compile(r"(?:^|/)spec/|\.agents/rule0\.json$|\.rule0\.json$|AGENTS\.md$", re.I)
_IGNORE_EXTS: Tuple[str, ...] = (
    ".lock",
    "-lock.json",
    ".svg",
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".sqlite",
    ".db",
    ".parquet",
    ".pdf",
    ".jsonl",
)
_CONV_RE = re.compile(r"^(feat|fix|refactor|docs|test|chore|ci|perf|build|style|revert)(?:\([^)]*\))?!?:\s*", re.I)
_REVERT_RE = re.compile(r"\b(?:revert|hotfix|rollback)\b", re.I)
_REFACTOR_RE = re.compile(r"\b(?:refactor|cleanup|dedup|retire|remove|rename|split)\b", re.I)
_DEFENSE_LADDER_FILE_RE = re.compile(
    r"(?:DOMAIN_PROBES\.md|rule0_(?:self|repo)_checks\.py|_guard_[^/]+\.py|guard\.py)$",
    re.I,
)
_HUNK_HDR_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_BROAD_EXCEPT_RE = re.compile(r"^\s*except(?:\s+(?:Exception|BaseException))?\s*(?:as\s+\w+)?\s*:", re.M)
_SILENT_PASS_RE = re.compile(r"except[^\n]*:\s*\n\s*(?:pass|\.\.\.)\b", re.M)
_SEMVER_TAG_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")
_GH_REMOTE_RE = re.compile(r"github\.com[:/]([^/\s]+/[^/\s]+?)(?:\.git)?$", re.I)
_PR_NUM_RE = re.compile(r"(?:Merge pull request #|Merge PR #|\(#)(\d+)")
_GOVERNANCE_WORKFLOW_TOKENS: Tuple[str, ...] = (
    "rule0",
    "rule 0",
    "review-pack",
    "review_pack",
    "review pack",
    "pr-gate",
    "pr_gate",
    "pr gate",
    "lifecycle",
    "resolve-main",
    "sdid",
    "scorecard",
)
_GOVERNANCE_JOB_TOKENS: Tuple[str, ...] = (
    "rule0",
    "rule 0",
    "review-pack",
    "review_pack",
    "review pack",
    "issue-lifecycle",
    "issue_lifecycle",
    "stale-labels",
    "sdid",
    "scorecard",
)
_MAX_JOB_ENRICH_RUNS: int = 25


def _is_governance_name(name: str, *, job_level: bool = False) -> bool:
    low = str(name or "").strip().lower()
    tokens = _GOVERNANCE_JOB_TOKENS if job_level else _GOVERNANCE_WORKFLOW_TOKENS
    return any(tok in low for tok in tokens)


def _fetch_run_jobs(slug: str, run_id: int) -> Optional[List[Dict[str, Any]]]:
    rc, raw, _err = _run_cmd(
        ["gh", "api", f"repos/{slug}/actions/runs/{run_id}/jobs?per_page=50"],
        timeout=10.0,
    )
    if rc != 0:
        return None
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        sys.stderr.write(f"WARNING: malformed gh jobs JSON for run {run_id}: {exc}\n")
        return None
    jobs = parsed.get("jobs") if isinstance(parsed, dict) else None
    return list(jobs) if isinstance(jobs, list) else None


def _median(values: Sequence[float]) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    n = len(ordered)
    mid = n // 2
    if n % 2 == 1:
        return round(float(ordered[mid]), 2)
    return round(0.5 * (float(ordered[mid - 1]) + float(ordered[mid])), 2)


def _pct(num: float, den: float) -> Optional[float]:
    if den <= 0:
        return None
    return round(100.0 * float(num) / float(den), 2)


def _is_prod_code(rel_posix: str) -> bool:
    if rel_posix.endswith(_IGNORE_EXTS):
        return False
    if any(seg in rel_posix for seg in ("node_modules/", ".rule0/", ".venv/", "dist/", "build/", "target/")):
        return False
    return bool(_PROD_CODE_RE.search(rel_posix)) and not bool(_TEST_FILE_RE.search(rel_posix)) and not bool(
        _SPEC_FILE_RE.search(rel_posix)
    )


def _classify_commit(subject: str, body: str) -> str:
    first_body = body.splitlines()[0].strip() if body.strip() else ""
    for text in (subject.strip(), first_body):
        m = _CONV_RE.match(text)
        if m:
            return m.group(1).lower()
    if _REVERT_RE.search(subject):
        return "revert"
    if re.search(r"\b(?:fix|fixes|fixed|bugfix|hotfix)\b", subject, re.I):
        return "fix"
    if re.search(r"\b(?:feat|feature|add|implement)\b", subject, re.I):
        return "feat"
    if _REFACTOR_RE.search(subject):
        return "refactor"
    return "other"


def _run_cmd(cmd: Sequence[str], *, timeout: float = 30.0) -> Tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=timeout,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, "", str(exc)


def _collect_git_hunk_commits(root: Path, *, max_lookback_days: int) -> List[Dict[str, Any]]:
    """Parse first-parent commits with exact `--unified=0` diff hunks for hunk-level survival & turnover."""
    base_log_cmd = [
        "git",
        "-C",
        str(root),
        "-c",
        "core.quotepath=false",
        "-c",
        "color.ui=false",
        "-c",
        "color.diff=false",
        "-c",
        "diff.noprefix=false",
        "-c",
        "diff.mnemonicPrefix=false",
        "-c",
        "diff.renames=false",
        "log",
        "-m",
        "--first-parent",
        "--reverse",
        "--no-color",
        "--no-ext-diff",
        "--unified=0",
        "--no-renames",
    ]
    rc, stdout, _err = _run_cmd(
        [
            *base_log_cmd,
            f"--since={max(90, max_lookback_days * 3)}.days.ago",
            "--format=@@@%H%x1f%ct%x1f%an%x1f%P%x1f%s%x1e%b@@@ENDHDR",
        ],
        timeout=45.0,
    )
    if rc != 0 or not stdout.strip():
        # Retry without --since for repos with synthetic historical timestamps
        rc, stdout, _err = _run_cmd(
            [
                *base_log_cmd,
                "--format=@@@%H%x1f%ct%x1f%an%x1f%P%x1f%s%x1e%b@@@ENDHDR",
            ],
            timeout=45.0,
        )
        if rc != 0:
            return []

    commits: List[Dict[str, Any]] = []
    chunks = re.split(r"(?=^@@@[0-9a-f]{40}\x1f)", stdout, flags=re.M)
    for ch in chunks:
        if not ch.startswith("@@@"):
            continue
        end_idx = ch.find("@@@ENDHDR")
        if end_idx == -1:
            continue
        hdr = ch[3:end_idx]
        diff_body = ch[end_idx + len("@@@ENDHDR") :]
        if "\x1e" not in hdr:
            continue
        head_part, body = hdr.split("\x1e", 1)
        parts = head_part.split("\x1f", 4)
        if len(parts) < 5:
            continue
        sha, ct_s, author, parents, subject = parts
        try:
            ts = int(ct_s)
        except ValueError:
            continue
        ctype = _classify_commit(subject, body)
        pr_nums = [int(x) for x in _PR_NUM_RE.findall(subject)]

        # Parse per-file hunks
        cur_old_path: Optional[str] = None
        cur_path: Optional[str] = None
        prod_hunks: Dict[str, List[Tuple[int, int, int, int]]] = defaultdict(list)
        prod_add = 0
        prod_del = 0
        test_add = 0
        has_test = False
        has_spec = False
        has_defense_file = False
        prod_files: Set[str] = set()

        for line in diff_body.splitlines():
            if line.startswith("--- "):
                raw_o = line[4:].strip()
                cur_old_path = raw_o[2:] if raw_o.startswith("a/") else (None if raw_o == "/dev/null" else raw_o)
            elif line.startswith("+++ "):
                raw_p = line[4:].strip()
                if raw_p == "/dev/null":
                    cur_path = cur_old_path
                elif raw_p.startswith("b/"):
                    cur_path = raw_p[2:]
                else:
                    cur_path = raw_p
                if cur_path:
                    if _TEST_FILE_RE.search(cur_path):
                        has_test = True
                    if _SPEC_FILE_RE.search(cur_path):
                        has_spec = True
                    if _DEFENSE_LADDER_FILE_RE.search(cur_path):
                        has_defense_file = True
            elif line.startswith("@@ ") and cur_path:
                hm = _HUNK_HDR_RE.match(line)
                if not hm:
                    continue
                o_start = int(hm.group(1))
                o_cnt = int(hm.group(2)) if hm.group(2) is not None else 1
                n_start = int(hm.group(3))
                n_cnt = int(hm.group(4)) if hm.group(4) is not None else 1
                if _is_prod_code(cur_path):
                    prod_hunks[cur_path].append((o_start, o_cnt, n_start, n_cnt))
                    prod_add += n_cnt
                    prod_del += o_cnt
                    prod_files.add(cur_path)
                elif _TEST_FILE_RE.search(cur_path):
                    test_add += n_cnt

        commits.append(
            {
                "sha": sha,
                "ts": ts,
                "author": author,
                "is_merge": len(parents.split()) > 1,
                "pr_num": pr_nums[0] if pr_nums else None,
                "subject": subject,
                "ctype": ctype,
                "is_fix": ctype in ("fix", "revert"),
                "is_revert": ctype == "revert" or bool(_REVERT_RE.search(subject)),
                "is_refactor": ctype == "refactor" or bool(_REFACTOR_RE.search(subject)),
                "prod_add": prod_add,
                "prod_del": prod_del,
                "test_add": test_add,
                "has_prod": (prod_add + prod_del) > 0,
                "has_test": has_test,
                "has_spec": has_spec,
                "has_defense_file": has_defense_file,
                "prod_files": sorted(prod_files),
                "prod_hunks": dict(prod_hunks),
            }
        )
    return commits


def _compute_hunk_survival(
    commits: Sequence[Dict[str, Any]],
) -> List[Dict[str, int]]:
    """Track exact surviving line intervals per file across sequential `--unified=0` hunks.

    Returns per-commit dict `{add, rew_3d, rew_7d, rew_14d, rew_3d_nr, rew_7d_nr, rew_14d_nr}`
    counting only lines from commit `k` whose exact line ranges were deleted/overwritten within
    3d / 7d / 14d (zero inflation from unrelated edits elsewhere in the same file).
    """
    # Per-file live intervals: list of [start_line, end_line, commit_idx, ts] (1-based inclusive)
    live_by_file: Dict[str, List[List[int]]] = defaultdict(list)
    stats: List[Dict[str, int]] = [
        {"add": 0, "rew_3d": 0, "rew_7d": 0, "rew_14d": 0, "rew_3d_nr": 0, "rew_7d_nr": 0, "rew_14d_nr": 0}
        for _ in commits
    ]

    for idx, c in enumerate(commits):
        ts = int(c["ts"])
        is_ref = bool(c["is_refactor"])
        for fp, hunks in c["prod_hunks"].items():
            intervals = live_by_file[fp]
            # Process hunks in order; git diff emits hunks sorted by increasing old/new line numbers.
            # Track cumulative offset from earlier hunks in the same commit because old_start is in pre-commit coordinates!
            cum_shift = 0
            for o_start, o_cnt, n_start, n_cnt in hunks:
                stats[idx]["add"] += n_cnt
                # Map pre-commit coordinates to current live interval coordinates
                del_lo = o_start + cum_shift
                del_hi = del_lo + o_cnt - 1
                delta = n_cnt - o_cnt

                next_intervals: List[List[int]] = []
                for iv_lo, iv_hi, orig_idx, orig_ts in intervals:
                    if o_cnt == 0:
                        # Pure insertion after o_start (or before line 1 if o_start == 0)
                        ins_pos = o_start + cum_shift
                        if iv_lo > ins_pos:
                            next_intervals.append([iv_lo + delta, iv_hi + delta, orig_idx, orig_ts])
                        elif iv_hi <= ins_pos:
                            next_intervals.append([iv_lo, iv_hi, orig_idx, orig_ts])
                        else:
                            # Insertion splits an existing interval
                            next_intervals.append([iv_lo, ins_pos, orig_idx, orig_ts])
                            next_intervals.append([ins_pos + 1 + delta, iv_hi + delta, orig_idx, orig_ts])
                        continue

                    # Overlap with deleted range [del_lo, del_hi]
                    ov_lo = max(iv_lo, del_lo)
                    ov_hi = min(iv_hi, del_hi)
                    if ov_lo <= ov_hi:
                        overlap = ov_hi - ov_lo + 1
                        dt = ts - orig_ts
                        if 0 <= dt <= 3 * 86400:
                            stats[orig_idx]["rew_3d"] += overlap
                            if not is_ref:
                                stats[orig_idx]["rew_3d_nr"] += overlap
                        if 0 <= dt <= 7 * 86400:
                            stats[orig_idx]["rew_7d"] += overlap
                            if not is_ref:
                                stats[orig_idx]["rew_7d_nr"] += overlap
                        if 0 <= dt <= 14 * 86400:
                            stats[orig_idx]["rew_14d"] += overlap
                            if not is_ref:
                                stats[orig_idx]["rew_14d_nr"] += overlap
                        # Keep surviving left & right fragments
                        if iv_lo < del_lo:
                            next_intervals.append([iv_lo, del_lo - 1, orig_idx, orig_ts])
                        if iv_hi > del_hi:
                            next_intervals.append([del_hi + 1 + delta, iv_hi + delta, orig_idx, orig_ts])
                    elif iv_hi < del_lo:
                        next_intervals.append([iv_lo, iv_hi, orig_idx, orig_ts])
                    else:
                        next_intervals.append([iv_lo + delta, iv_hi + delta, orig_idx, orig_ts])

                if n_cnt > 0:
                    next_intervals.append([n_start, n_start + n_cnt - 1, idx, ts])
                intervals = next_intervals
                cum_shift += delta
            live_by_file[fp] = intervals

    # Cap per-commit attributed rewrite at commit's added lines (defensive invariant)
    for st in stats:
        a = st["add"]
        for k in ("rew_3d", "rew_7d", "rew_14d", "rew_3d_nr", "rew_7d_nr", "rew_14d_nr"):
            if st[k] > a:
                st[k] = a
    return stats


def _scan_structural_snapshot(root: Path, skip_dirs: Set[str]) -> Dict[str, Any]:
    """Scan current working tree for gated hygiene and ungated bloat canaries."""
    root_res = root.resolve()
    prod_loc = 0
    test_loc = 0
    py_prod_loc = 0
    broad_except = 0
    silent_pass = 0
    prod_lengths: List[int] = []
    files_gt_500 = 0
    files_gt_1000 = 0

    for dirpath, dirnames, filenames in os.walk(root_res, followlinks=False):
        cur = Path(dirpath)
        dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs and not is_link_or_junction(cur / d))
        for fn in sorted(filenames):
            fp = cur / fn
            if is_link_or_junction(fp) or not fp.is_file():
                continue
            try:
                rel = fp.resolve().relative_to(root_res).as_posix()
            except (OSError, ValueError):
                continue
            if rel.endswith(_IGNORE_EXTS):
                continue
            is_test = bool(_TEST_FILE_RE.search(rel)) and bool(_PROD_CODE_RE.search(rel))
            is_prod = _is_prod_code(rel)
            if not is_test and not is_prod:
                continue
            try:
                text = fp.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            loc = text.count("\n") + (1 if text and not text.endswith("\n") else 0)
            if is_test:
                test_loc += loc
            else:
                prod_loc += loc
                prod_lengths.append(loc)
                if loc > 500:
                    files_gt_500 += 1
                if loc > 1000:
                    files_gt_1000 += 1
                if rel.endswith(".py"):
                    py_prod_loc += loc
                    broad_except += len(_BROAD_EXCEPT_RE.findall(text))
                    silent_pass += len(_SILENT_PASS_RE.findall(text))

    prod_lengths.sort()
    p90 = prod_lengths[int(0.9 * (len(prod_lengths) - 1))] if prod_lengths else 0
    return {
        "prod_loc": prod_loc,
        "test_loc": test_loc,
        "test_to_prod_ratio": round(test_loc / prod_loc, 4) if prod_loc > 0 else None,
        "prod_files": len(prod_lengths),
        "broad_except_per_kloc": round(1000.0 * broad_except / py_prod_loc, 3) if py_prod_loc > 0 else 0.0,
        "silent_pass_per_kloc": round(1000.0 * silent_pass / py_prod_loc, 3) if py_prod_loc > 0 else 0.0,
        "p90_prod_file_loc": p90,
        "files_gt_500": files_gt_500,
        "files_gt_1000": files_gt_1000,
    }


def _collect_release_tags(
    root: Path,
    *,
    deploy_tag_pattern: Optional[str] = None,
) -> List[Tuple[str, int, str]]:
    """Return sorted list of `(tag_name, tag_ts, commit_sha)` for SemVer or configured deploy tags."""
    tag_re = re.compile(deploy_tag_pattern) if deploy_tag_pattern else _SEMVER_TAG_RE
    rc, out, _ = _run_cmd(
        [
            "git",
            "-C",
            str(root),
            "for-each-ref",
            "--sort=creatordate",
            "--format=%(refname:short)|%(creatordate:unix)|%(*objectname)|%(objectname)",
            "refs/tags",
        ],
        timeout=15.0,
    )
    if rc != 0:
        return []
    tags: List[Tuple[str, int, str]] = []
    for line in out.splitlines():
        parts = line.split("|")
        if len(parts) < 4:
            continue
        tname, ts_s, peeled, obj = parts[0].strip(), parts[1].strip(), parts[2].strip(), parts[3].strip()
        if not tag_re.match(tname):
            continue
        try:
            ts = int(ts_s)
        except ValueError:
            continue
        tags.append((tname, ts, peeled or obj))
    tags.sort(key=lambda item: item[1])
    return tags


def _tag_range_has_fix_commit(root: Path, prev_sha: str, cur_sha: str) -> bool:
    """Return True if commits in `prev_sha..cur_sha` include a fix, revert, rollback, or hotfix."""
    if not prev_sha or not cur_sha or prev_sha == cur_sha:
        return False
    rc, out, _ = _run_cmd(
        ["git", "-C", str(root), "log", "--format=%s", f"{prev_sha}..{cur_sha}"],
        timeout=10.0,
    )
    if rc != 0 or not out.strip():
        return False
    for subj in out.splitlines():
        clean = subj.strip()
        if not clean:
            continue
        ctype = _classify_commit(clean, "")
        if ctype in ("fix", "revert") or _REVERT_RE.search(clean):
            return True
    return False


VALID_INCIDENT_KINDS: Tuple[str, ...] = (
    "deploy_rollback",
    "prod_bug",
    "cx_impact",
    "canary_abort",
    "hotfix",
)
VALID_INCIDENT_SEVERITIES: Tuple[str, ...] = ("p0", "p1", "p2", "p3")


def _resolve_confined_incident_log(root: Path, incident_log_path: Optional[str]) -> Optional[Path]:
    """Resolve `incident_log_path` strictly inside `root`, rejecting symlinks and traversal."""
    if not incident_log_path or not str(incident_log_path).strip():
        return None
    raw_rel = str(incident_log_path).strip()
    if Path(raw_rel).is_absolute():
        raise ValueError(f"scorecard.incident_log_path must be repo-relative, got {raw_rel!r}")
    root_res = root.resolve()
    raw_target = root_res / raw_rel
    # Walk components before resolving to reject any intermediate or leaf symlink
    cur = root_res
    for part in Path(raw_rel).parts:
        if part in ("", "."):
            continue
        if part == "..":
            raise ValueError(f"scorecard.incident_log_path must not traverse above repo root: {raw_rel!r}")
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"scorecard.incident_log_path must not traverse a symlink: {cur}")
    resolved = raw_target.resolve()
    try:
        resolved.relative_to(root_res)
    except ValueError as exc:
        raise ValueError(f"scorecard.incident_log_path escapes repo root: {raw_rel!r}") from exc
    return resolved


def record_prod_incident(
    repo_root: Path,
    *,
    kind: str,
    severity: str,
    summary: str,
    ref: Optional[str] = None,
    issue: Optional[int] = None,
    pr: Optional[int] = None,
    cx_impact: bool = False,
    ts: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Fail-closed append of a structured S5 production escape / deploy rollback record."""
    clean_kind = str(kind or "").strip().lower()
    if clean_kind not in VALID_INCIDENT_KINDS:
        raise ValueError(f"Invalid incident kind {kind!r}; expected one of {VALID_INCIDENT_KINDS}")
    clean_sev = str(severity or "").strip().lower()
    if clean_sev not in VALID_INCIDENT_SEVERITIES:
        raise ValueError(f"Invalid incident severity {severity!r}; expected one of {VALID_INCIDENT_SEVERITIES}")
    clean_summary = str(summary or "").strip()
    if not clean_summary:
        raise ValueError("Incident summary must be a non-empty string")
    if issue is not None and (isinstance(issue, bool) or not isinstance(issue, int) or issue <= 0):
        raise ValueError(f"Incident issue must be a positive integer, got {issue!r}")
    if pr is not None and (isinstance(pr, bool) or not isinstance(pr, int) or pr <= 0):
        raise ValueError(f"Incident pr must be a positive integer, got {pr!r}")
    if ts is not None:
        if _parse_iso_ts(ts) is None:
            raise ValueError(f"Invalid ISO-8601 UTC timestamp for incident: {ts!r}")
        eff_ts = str(ts).strip()
    else:
        eff_ts = datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    log_path = _resolve_confined_incident_log(root, cfg.scorecard.incident_log_path or ".agents/prod_incidents.jsonl")
    if log_path is None:
        raise ValueError("scorecard.incident_log_path is disabled (null)")

    record: Dict[str, Any] = {
        "schema_version": "1.0",
        "ts": eff_ts,
        "kind": clean_kind,
        "severity": clean_sev,
        "cx_impact": bool(cx_impact or clean_kind == "cx_impact"),
        "summary": clean_summary,
    }
    if ref and str(ref).strip():
        record["ref"] = str(ref).strip()
    if issue is not None:
        record["issue"] = issue
    if pr is not None:
        record["pr"] = pr

    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True, ensure_ascii=True) + "\n")
    return {"ok": True, "incident_log_path": str(log_path), "record": record}


def _load_incident_log_events(
    root: Path,
    incident_log_path: Optional[str],
    *,
    window_start_ts: int,
    as_of_ts: int,
) -> Tuple[bool, int, Dict[str, int], int]:
    """Read optional repo-confined append-only JSONL production incident / deploy-rollback log."""
    if not incident_log_path:
        return False, 0, {}, 0
    try:
        cand = _resolve_confined_incident_log(root, incident_log_path)
    except ValueError as exc:
        sys.stderr.write(f"WARNING: {exc}\n")
        return False, 0, {}, 0
    if cand is None or not cand.is_file() or cand.is_symlink():
        return False, 0, {}, 0
    count = 0
    cx_count = 0
    by_kind: Counter[str] = Counter()
    try:
        raw_lines = cand.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        sys.stderr.write(f"WARNING: unable to read incident log {cand}: {exc}\n")
        return False, 0, {}, 0
    for line in raw_lines:
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError as exc:
            sys.stderr.write(f"WARNING: malformed JSONL line in {cand}: {exc}\n")
            continue
        if not isinstance(obj, dict):
            continue
        ts = _parse_iso_ts(obj.get("ts") or obj.get("timestamp") or obj.get("created_at"))
        if ts is not None and window_start_ts <= ts <= as_of_ts:
            count += 1
            kind = str(obj.get("kind") or "unspecified").strip().lower() or "unspecified"
            by_kind[kind] += 1
            if bool(obj.get("cx_impact")) or kind == "cx_impact":
                cx_count += 1
    return True, count, dict(sorted(by_kind.items())), cx_count


def _detect_github_repo_slug(root: Path) -> Optional[str]:
    rc, out, _ = _run_cmd(["git", "-C", str(root), "remote", "get-url", "origin"], timeout=5.0)
    if rc != 0:
        return None
    m = _GH_REMOTE_RE.search(out.strip())
    return m.group(1) if m else None


def _parse_iso_ts(raw: Optional[str]) -> Optional[int]:
    if not raw:
        return None
    try:
        return int(datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp())
    except ValueError:
        return None


def _fetch_pr_changes_requested(
    slug: str,
    *,
    window_start_ts: int,
    as_of_ts: int,
) -> Tuple[int, Dict[int, int]]:
    """Fetch PR `CHANGES_REQUESTED` review counts via a single GraphQL query (fail-open)."""
    if "/" not in slug:
        return 0, {}
    owner, name = slug.split("/", 1)
    query = (
        "query($owner:String!,$name:String!){"
        "repository(owner:$owner,name:$name){"
        "pullRequests(first:100,orderBy:{field:UPDATED_AT,direction:DESC}){"
        "nodes{number reviews(first:20,states:[CHANGES_REQUESTED]){nodes{submittedAt}}}"
        "}}}"
    )
    rc, raw, _err = _run_cmd(
        [
            "gh",
            "api",
            "graphql",
            "-f",
            f"query={query}",
            "-f",
            f"owner={owner}",
            "-f",
            f"name={name}",
        ],
        timeout=15.0,
    )
    if rc != 0 or not raw.strip():
        return 0, {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        sys.stderr.write(f"WARNING: malformed gh graphql JSON for {slug}: {exc}\n")
        return 0, {}
    nodes = (
        (((parsed.get("data") or {}).get("repository") or {}).get("pullRequests") or {}).get("nodes")
        if isinstance(parsed, dict)
        else None
    )
    if not isinstance(nodes, list):
        return 0, {}
    total = 0
    per_pr: Dict[int, int] = {}
    for node in nodes:
        if not isinstance(node, dict):
            continue
        pnum = node.get("number")
        revs = ((node.get("reviews") or {}).get("nodes")) if isinstance(node.get("reviews"), dict) else None
        if not isinstance(pnum, int) or not isinstance(revs, list):
            continue
        cnt = 0
        for rev in revs:
            if not isinstance(rev, dict):
                continue
            sub_ts = _parse_iso_ts(rev.get("submittedAt"))
            if sub_ts is not None and window_start_ts <= sub_ts <= as_of_ts:
                cnt += 1
        if cnt > 0:
            per_pr[pnum] = cnt
            total += cnt
    return total, per_pr


def _collect_github_enrichment(
    root: Path,
    *,
    window_start_ts: int,
    as_of_ts: int,
    prod_escape_labels: Sequence[str] = ("escape:prod",),
) -> Dict[str, Any]:
    """Optional online GitHub enrichment via `gh api` (graceful fail-open offline fallback)."""
    slug = _detect_github_repo_slug(root)
    if not slug or not shutil.which("gh"):
        return {"available": False, "reason": "gh CLI or GitHub origin remote unavailable"}

    # Fetch recent PRs (single page of 100 is fast and safe for single-repo 30d diagnostics)
    rc_pr, pr_raw, pr_err = _run_cmd(
        ["gh", "api", f"repos/{slug}/pulls?state=all&sort=updated&direction=desc&per_page=100"],
        timeout=15.0,
    )
    if rc_pr != 0:
        return {"available": False, "reason": f"gh api pulls failed: {pr_err.strip()[:120]}"}
    try:
        prs = json.loads(pr_raw)
    except json.JSONDecodeError as exc:
        sys.stderr.write(f"WARNING: malformed gh pulls JSON response: {exc}\n")
        return {"available": False, "reason": f"malformed gh pulls response: {exc}"}

    rc_runs, runs_raw, _ = _run_cmd(
        ["gh", "api", f"repos/{slug}/actions/runs?per_page=100"],
        timeout=15.0,
    )
    runs: List[Dict[str, Any]] = []
    if rc_runs == 0:
        try:
            parsed_runs = json.loads(runs_raw)
            runs = list(parsed_runs.get("workflow_runs") or ()) if isinstance(parsed_runs, dict) else []
        except json.JSONDecodeError as exc:
            sys.stderr.write(f"WARNING: malformed gh actions/runs JSON response: {exc}\n")
            runs = []

    # Verify which configured prod_escape_labels actually exist on this GitHub repository
    verified_prod_escape_labels: List[str] = []
    labels_checked = False
    rc_lbl, lbl_raw, _ = _run_cmd(
        ["gh", "api", f"repos/{slug}/labels?per_page=100"],
        timeout=10.0,
    )
    if rc_lbl == 0 and lbl_raw.strip():
        try:
            lbl_list = json.loads(lbl_raw)
            if isinstance(lbl_list, list):
                labels_checked = True
                existing_lower = {
                    str(item.get("name") or "").strip().lower(): str(item.get("name") or "").strip()
                    for item in lbl_list
                    if isinstance(item, dict) and str(item.get("name") or "").strip()
                }
                for want in prod_escape_labels:
                    w_low = str(want).strip().lower()
                    if w_low in existing_lower:
                        verified_prod_escape_labels.append(existing_lower[w_low])
        except json.JSONDecodeError as exc:
            sys.stderr.write(f"WARNING: malformed gh labels JSON response: {exc}\n")

    query_labels = verified_prod_escape_labels if labels_checked else list(prod_escape_labels)
    seen_escape_issue_nums: Set[int] = set()
    for lbl in query_labels:
        rc_iss, iss_raw, _ = _run_cmd(
            ["gh", "api", f"repos/{slug}/issues?state=all&labels={lbl}&per_page=50"],
            timeout=15.0,
        )
        if rc_iss == 0:
            try:
                iss_list = json.loads(iss_raw)
                if isinstance(iss_list, list):
                    for item in iss_list:
                        cts = _parse_iso_ts(item.get("created_at"))
                        num = item.get("number")
                        if (
                            cts is not None
                            and window_start_ts <= cts <= as_of_ts
                            and "pull_request" not in item
                            and isinstance(num, int)
                        ):
                            seen_escape_issue_nums.add(num)
            except json.JSONDecodeError as exc:
                sys.stderr.write(f"WARNING: malformed gh issues JSON response: {exc}\n")
    prod_escape_issues = len(seen_escape_issue_nums)

    merged_cycles_min: List[float] = []
    tier_cycles: Dict[str, List[float]] = {"tier_0": [], "tier_1": [], "tier_2": []}
    concurrent_events: List[Tuple[int, int]] = []
    off_hours_prs = 0
    window_merged_prs = 0
    pr_title_by_num: Dict[int, str] = {}
    pr_branch_by_num: Dict[int, str] = {}
    window_prs_meta: List[Dict[str, Any]] = []

    for p in prs if isinstance(prs, list) else ():
        num = p.get("number")
        if isinstance(num, int) and isinstance(p.get("title"), str):
            pr_title_by_num[num] = p["title"]
        head_obj = p.get("head")
        head_ref = str(head_obj.get("ref") or "") if isinstance(head_obj, dict) else ""
        if isinstance(num, int) and head_ref:
            pr_branch_by_num[num] = head_ref
        cr_ts = _parse_iso_ts(p.get("created_at"))
        mg_ts = _parse_iso_ts(p.get("merged_at"))
        if cr_ts is None or mg_ts is None:
            continue
        if not (window_start_ts <= mg_ts <= as_of_ts):
            continue
        window_merged_prs += 1
        window_prs_meta.append(
            {
                "number": num,
                "title": str(p.get("title") or ""),
                "head_branch": head_ref,
                "merged_at": str(p.get("merged_at") or ""),
                "state": str(p.get("state") or "closed"),
            }
        )
        cyc_m = max(0.0, (mg_ts - cr_ts) / 60.0)
        merged_cycles_min.append(cyc_m)
        concurrent_events.append((cr_ts, 1))
        concurrent_events.append((mg_ts, -1))
        hr_utc = datetime.fromtimestamp(cr_ts, tz=timezone.utc).hour
        if 8 <= hr_utc <= 14:  # approximate overnight US Pacific (00:00-06:59 PST)
            off_hours_prs += 1
        body = str(p.get("body") or "")
        tm = re.search(r"Tier\s+([012])\b", body)
        if tm:
            tier_cycles[f"tier_{tm.group(1)}"].append(cyc_m)

    concurrent_events.sort()
    cur_open = peak_open = 0
    for _t, delta in concurrent_events:
        cur_open += delta
        peak_open = max(peak_open, cur_open)

    # Disaggregated CI + S2 catches (job-level classification for recent runs so combined workflows split accurately)
    app_ok = app_n = r0_ok = r0_n = s2_pr_failures = 0
    branch_runs: Counter[str] = Counter()
    branch_failures: Counter[str] = Counter()
    failing_jobs: Counter[str] = Counter()
    ci_durations_min: List[float] = []
    job_api_calls = 0
    used_job_granularity = False

    for r in runs:
        conc = r.get("conclusion")
        if conc not in ("success", "failure"):
            continue
        cr_ts = _parse_iso_ts(r.get("created_at"))
        up_ts = _parse_iso_ts(r.get("updated_at"))
        if cr_ts is None or not (window_start_ts <= cr_ts <= as_of_ts):
            continue
        wf_name = str(r.get("name") or "")
        run_id = r.get("id")
        jobs: Optional[List[Dict[str, Any]]] = None
        if isinstance(run_id, int) and job_api_calls < _MAX_JOB_ENRICH_RUNS:
            job_api_calls += 1
            jobs = _fetch_run_jobs(slug, run_id)

        counted_jobs = False
        if jobs:
            for job in jobs:
                j_conc = job.get("conclusion")
                if j_conc not in ("success", "failure"):
                    continue
                counted_jobs = True
                used_job_granularity = True
                j_name = str(job.get("name") or "")
                is_r0_job = _is_governance_name(j_name, job_level=True) or (
                    _is_governance_name(wf_name, job_level=False) and "quality" not in j_name.lower() and "test" not in j_name.lower() and "build" not in j_name.lower()
                )
                if is_r0_job:
                    r0_n += 1
                    if j_conc == "success":
                        r0_ok += 1
                else:
                    app_n += 1
                    if j_conc == "success":
                        app_ok += 1
                if j_conc == "failure":
                    label = f"{wf_name} :: {j_name}" if wf_name else j_name
                    failing_jobs[label] += 1

        if not counted_jobs:
            is_r0 = _is_governance_name(wf_name, job_level=False)
            if is_r0:
                r0_n += 1
                if conc == "success":
                    r0_ok += 1
            else:
                app_n += 1
                if conc == "success":
                    app_ok += 1
            if conc == "failure" and wf_name:
                failing_jobs[wf_name] += 1

        if r.get("event") == "pull_request":
            br = str(r.get("head_branch") or "")
            if br:
                branch_runs[br] += 1
            if conc == "failure":
                s2_pr_failures += 1
                if br:
                    branch_failures[br] += 1
        if up_ts is not None and up_ts >= cr_ts:
            ci_durations_min.append((up_ts - cr_ts) / 60.0)

    avg_ci_roundtrips = round(sum(branch_runs.values()) / len(branch_runs), 2) if branch_runs else None
    med_ci_min = _median(ci_durations_min)
    med_verify_min = _median(merged_cycles_min)
    est_human_wait = (
        round(max(0.0, med_verify_min - (med_ci_min or 0.0)), 2) if med_verify_min is not None else None
    )

    s3_pr_changes_requested, changes_req_by_pr = _fetch_pr_changes_requested(
        slug,
        window_start_ts=window_start_ts,
        as_of_ts=as_of_ts,
    )
    for item in window_prs_meta:
        pnum = item.get("number")
        br = str(item.get("head_branch") or "")
        item["ci_failures"] = int(branch_failures.get(br, 0)) if br else 0
        item["changes_requested"] = int(changes_req_by_pr.get(pnum, 0)) if isinstance(pnum, int) else 0

    return {
        "available": True,
        "repo": slug,
        "window_merged_prs": window_merged_prs,
        "median_verify_minutes": med_verify_min,
        "median_ci_minutes": med_ci_min,
        "estimated_human_wait_minutes": est_human_wait,
        "tier_median_verify_minutes": {k: _median(v) for k, v in tier_cycles.items()},
        "peak_concurrent_prs": peak_open,
        "off_hours_pr_share_pct": _pct(off_hours_prs, window_merged_prs),
        "avg_ci_roundtrips_per_pr": avg_ci_roundtrips,
        "s2_pr_ci_failures": s2_pr_failures,
        "s3_pr_changes_requested": s3_pr_changes_requested,
        "prod_escape_issues": prod_escape_issues,
        "verified_prod_escape_labels": verified_prod_escape_labels,
        "pr_title_by_num": pr_title_by_num,
        "window_prs": window_prs_meta,
        "disaggregated_ci": {
            "granularity": "job" if used_job_granularity else "workflow",
            "app_ci_pass_pct": _pct(app_ok, app_n),
            "app_ci_runs": app_n,
            "rule0_ci_pass_pct": _pct(r0_ok, r0_n),
            "rule0_ci_runs": r0_n,
            "top_failing_jobs": [{"job": k, "failures": v} for k, v in failing_jobs.most_common(5)],
        },
    }


def _detect_governance_milestones(root: Path) -> Dict[str, Optional[str]]:
    out: Dict[str, Optional[str]] = {"first_rule0_config": None, "first_spec_dir": None}
    for key, relpath in (("first_rule0_config", ".agents/rule0.json"), ("first_spec_dir", "spec/")):
        rc, stdout, _ = _run_cmd(
            ["git", "-C", str(root), "log", "--reverse", "--format=%cs", "--", relpath],
            timeout=10.0,
        )
        if rc == 0 and stdout.strip():
            out[key] = stdout.strip().splitlines()[0]
    return out


def build_scorecard(
    repo_root: Path,
    *,
    config: Optional[ProjectConfig] = None,
    window_days: int = 30,
    offline: bool = False,
    as_of_ts: Optional[int] = None,
    plugins: Optional[Sequence[Rule0Plugin]] = None,
    preloaded_commits: Optional[Sequence[Mapping[str, Any]]] = None,
    preloaded_tags: Optional[Sequence[Tuple[str, int, str]]] = None,
    preloaded_snapshot: Optional[Mapping[str, Any]] = None,
    preloaded_process_drift: Optional[Mapping[str, Any]] = None,
    preloaded_milestones: Optional[Mapping[str, Optional[str]]] = None,
    preloaded_lg_viols: Optional[Sequence[Any]] = None,
    plugin_series_cache: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Compute a read-only, human-diagnostic single-repo engineering goodness scorecard."""
    if isinstance(window_days, bool) or not isinstance(window_days, int) or window_days < 1:
        raise ValueError(f"window_days must be a positive integer, got {window_days!r}")
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)

    if preloaded_commits is not None:
        raw_commits: List[Dict[str, Any]] = [dict(c) for c in preloaded_commits]
    else:
        raw_commits = _collect_git_hunk_commits(root, max_lookback_days=max(window_days, 30))
    now_ts = int(as_of_ts) if as_of_ts is not None else (
        max(int(c["ts"]) for c in raw_commits) if raw_commits else int(datetime.now(tz=timezone.utc).timestamp())
    )
    # Exclude commits newer than explicit historical as_of_ts so future edits cannot leak into survival windows
    commits = [c for c in raw_commits if int(c["ts"]) <= now_ts]
    win_sec = window_days * 86400
    win_start = now_ts - win_sec
    prev_start = win_start - win_sec

    # Optional GitHub enrichment (run before hunk survival so PR-title refactors inform non_refactor_rewrite_pct)
    gh_info = (
        {"available": False, "reason": "offline mode requested"}
        if offline
        else _collect_github_enrichment(
            root,
            window_start_ts=win_start,
            as_of_ts=now_ts,
            prod_escape_labels=cfg.scorecard.prod_escape_labels,
        )
    )
    pr_titles: Mapping[int, str] = gh_info.get("pr_title_by_num") or {}

    # Enrich commit classification using PR titles when available (avoids merge-commit masking)
    for c in commits:
        pnum = c.get("pr_num")
        if isinstance(pnum, int) and pnum in pr_titles:
            pt = _classify_commit(pr_titles[pnum], "")
            c["ctype"] = pt
            c["is_fix"] = pt in ("fix", "revert")
            c["is_revert"] = pt == "revert" or bool(_REVERT_RE.search(pr_titles[pnum]))
            c["is_refactor"] = pt == "refactor" or bool(_REFACTOR_RE.search(pr_titles[pnum]))

    hunk_stats = _compute_hunk_survival(commits)

    win_indices = [i for i, c in enumerate(commits) if win_start <= c["ts"] <= now_ts]
    prev_indices = [i for i, c in enumerate(commits) if prev_start <= c["ts"] < win_start]

    # 1. Fault Slippage Analysis (S0-S5)
    friction = build_friction_report(
        root,
        since_days=float(window_days),
        now=datetime.fromtimestamp(now_ts, tz=timezone.utc),
        upper_bound=as_of_ts is not None,
    )
    sb = friction.get("stage_breakdown") or {}
    s0_local_spec_friction = int(sb.get("s0_spec_friction_failures", 0))
    s1_local_blocks = int(sb.get("s1_local_total", int(friction.get("block_events", 0)) + int(friction.get("fail_events", 0))))
    s2_pr_catches = int(gh_info.get("s2_pr_ci_failures", 0)) if gh_info.get("available") else 0
    s3_review_pack_failures = int(sb.get("s3_review_pack_failures", 0))
    s3_cold_audit_catches = int(sb.get("s3_cold_audit_catches", 0))
    s3_train_failures = int(sb.get("s3_train_failures", 0))
    s3_pr_changes_requested = int(gh_info.get("s3_pr_changes_requested", 0)) if gh_info.get("available") else 0
    s3_pre_main_catches = (
        s3_review_pack_failures + s3_cold_audit_catches + s3_train_failures + s3_pr_changes_requested
    )
    s1_breakdown = {
        "friction_telemetry_enabled": is_friction_telemetry_enabled(cfg),
        "friction_log_exists": bool(friction.get("log_exists", False)),
        "pre_tool_use_blocks": int(sb.get("s1_pre_tool_use_blocks", 0)),
        "stop_blocks": int(sb.get("s1_stop_blocks", 0)),
        "git_hook_failures": int(sb.get("s1_git_hook_failures", 0)),
        "manual_failures": int(sb.get("s1_manual_failures", 0)),
    }
    s3_breakdown = {
        "review_pack_failures": s3_review_pack_failures,
        "cold_audit_catches": s3_cold_audit_catches,
        "train_failures": s3_train_failures,
        "pr_changes_requested": s3_pr_changes_requested if gh_info.get("available") else None,
    }

    # S4: post-main 72h regression fixes touching files modified by a feat/non-fix prod commit
    last_feat_touch: Dict[str, Tuple[int, Optional[int]]] = {}
    s4_escapes = 0
    s4_graduated = 0
    s4_escape_source_prs: Set[int] = set()
    feat_count = 0
    for c in commits:
        in_win = win_start <= c["ts"] <= now_ts
        if in_win and c["ctype"] == "feat":
            feat_count += 1
        if c["is_fix"] and c["has_prod"]:
            matched_source_prs: Set[int] = set()
            for fp in c["prod_files"]:
                prev_touch = last_feat_touch.get(fp)
                if prev_touch is not None and 0 <= (c["ts"] - prev_touch[0]) <= 3 * 86400:
                    if prev_touch[1] is not None:
                        matched_source_prs.add(prev_touch[1])
            hit_recent = any(
                fp in last_feat_touch and 0 <= (c["ts"] - last_feat_touch[fp][0]) <= 3 * 86400
                for fp in c["prod_files"]
            )
            if in_win and (hit_recent or c["is_revert"]):
                s4_escapes += 1
                s4_escape_source_prs.update(matched_source_prs)
                if c["has_test"] or c["has_defense_file"]:
                    s4_graduated += 1
        elif c["has_prod"] and not c["is_fix"]:
            src_pr = c.get("pr_num") if isinstance(c.get("pr_num"), int) else None
            for fp in c["prod_files"]:
                last_feat_touch[fp] = (c["ts"], src_pr)

    # S5: fail-closed production/release escape tracking (verified labels + incident log + fix-only rapid hotfix tags)
    deploy_pat = cfg.scorecard.deploy_tag_pattern
    tags = list(preloaded_tags) if preloaded_tags is not None else _collect_release_tags(root, deploy_tag_pattern=deploy_pat)
    s5_hotfix_tags = 0
    for ti in range(1, len(tags)):
        tname, tts, sha = tags[ti]
        pname, pts, psha = tags[ti - 1]
        if not (win_start <= tts <= now_ts and tts > pts):
            continue
        if deploy_pat:
            is_rapid_followup = (tts - pts) <= 6 * 3600
        else:
            tm = re.match(r"^v?(\d+)\.(\d+)\.(\d+)$", tname)
            pm = re.match(r"^v?(\d+)\.(\d+)\.(\d+)$", pname)
            is_rapid_followup = bool(
                tm
                and pm
                and int(tm.group(1)) == int(pm.group(1))
                and int(tm.group(2)) == int(pm.group(2))
                and int(tm.group(3)) > int(pm.group(3))
                and (tts - pts) <= 3 * 86400
            )
        if is_rapid_followup and _tag_range_has_fix_commit(root, psha, sha):
            s5_hotfix_tags += 1

    verified_prod_labels: List[str] = (
        list(gh_info.get("verified_prod_escape_labels") or ()) if gh_info.get("available") else []
    )
    s5_issues = int(gh_info.get("prod_escape_issues", 0)) if gh_info.get("available") else 0
    incident_log_exists, s5_incident_events, s5_incident_by_kind, s5_cx_impacts = _load_incident_log_events(
        root,
        cfg.scorecard.incident_log_path,
        window_start_ts=win_start,
        as_of_ts=now_ts,
    )
    if incident_log_exists or verified_prod_labels:
        s5_observability = "instrumented"
    elif tags:
        s5_observability = "tag_heuristic_only"
    else:
        s5_observability = "unmeasured"

    s5_escapes: Optional[int] = (
        None if s5_observability == "unmeasured" else (s5_hotfix_tags + s5_issues + s5_incident_events)
    )
    s5_breakdown = {
        "observability": s5_observability,
        "verified_prod_escape_labels": verified_prod_labels,
        "incident_log_exists": incident_log_exists,
        "hotfix_tags": s5_hotfix_tags,
        "prod_escape_issues": s5_issues if gh_info.get("available") else None,
        "incident_log_events": s5_incident_events if incident_log_exists else None,
        "incident_by_kind": s5_incident_by_kind if incident_log_exists else {},
        "cx_impact_events": s5_cx_impacts if incident_log_exists else None,
    }

    # 2. Code Survival / Code Redos (strictly right-censored at 3d, 7d, 14d)
    def _horizon_summary(indices: Sequence[int], horizon_days: int, key_all: str, key_nr: str) -> Dict[str, Any]:
        tot_add = tot_all = tot_nr = n_obs = 0
        for idx in indices:
            c = commits[idx]
            if (now_ts - c["ts"]) < horizon_days * 86400:
                continue  # strictly right-censored
            st = hunk_stats[idx]
            if st["add"] <= 0:
                continue
            n_obs += 1
            tot_add += st["add"]
            tot_all += st[key_all]
            tot_nr += st[key_nr]
        return {
            "observed_commits": n_obs,
            "prod_lines_added": tot_add,
            "rewrite_pct": _pct(tot_all, tot_add),
            "non_refactor_rewrite_pct": _pct(tot_nr, tot_add),
            "survival_pct": round(100.0 - (100.0 * tot_all / tot_add), 2) if tot_add > 0 else None,
        }

    h3 = _horizon_summary(win_indices, 3, "rew_3d", "rew_3d_nr")
    h7 = _horizon_summary(win_indices, 7, "rew_7d", "rew_7d_nr")
    h14 = _horizon_summary(win_indices, 14, "rew_14d", "rew_14d_nr")
    prev_h3 = _horizon_summary(prev_indices, 3, "rew_3d", "rew_3d_nr")

    # Structural snapshot (also supplies active prod LOC denominator for system turnover)
    skip_dirs = set(cfg.rule0.skip_dirs)
    snapshot = dict(preloaded_snapshot) if preloaded_snapshot is not None else _scan_structural_snapshot(root, skip_dirs)
    active_prod_loc = int(snapshot["prod_loc"])

    def _system_turnover(days: int) -> Dict[str, Any]:
        cut = now_ts - days * 86400
        sub = [commits[i] for i in win_indices if commits[i]["ts"] >= cut]
        tot_del = sum(c["prod_del"] for c in sub)
        bug_del = sum(c["prod_del"] for c in sub if c["is_fix"])
        ref_del = sum(c["prod_del"] for c in sub if c["is_refactor"] and not c["is_fix"])
        return {
            "prod_lines_deleted": tot_del,
            "system_rewrite_pct": _pct(tot_del, active_prod_loc),
            "bugfix_turnover_pct": _pct(bug_del, active_prod_loc),
            "consolidation_turnover_pct": _pct(ref_del, active_prod_loc),
        }

    # 3. Effort & Leverage + Within-Window Stratification (Tested vs Untested)
    win_prod = [i for i in win_indices if commits[i]["has_prod"]]
    prod_with_tests = sum(1 for i in win_prod if commits[i]["has_test"])
    tested_idx = [i for i in win_prod if commits[i]["has_test"]]
    untested_idx = [i for i in win_prod if not commits[i]["has_test"]]

    day_hours: Dict[str, Set[int]] = defaultdict(set)
    off_hrs_commits = 0
    for i in win_indices:
        dt = datetime.fromtimestamp(commits[i]["ts"], tz=timezone.utc)
        day_hours[dt.strftime("%Y-%m-%d")].add(dt.hour)
        if 8 <= dt.hour <= 14:
            off_hrs_commits += 1
    avg_active_hrs = round(sum(len(v) for v in day_hours.values()) / len(day_hours), 2) if day_hours else 0.0

    # 4. Lead Time: T_ship via release tags containing commit
    ship_hours: List[float] = []
    if tags:
        for i in win_indices:
            cts = commits[i]["ts"]
            first_tag_ts = next((tts for _tn, tts, _ts in tags if tts >= cts), None)
            if first_tag_ts is not None:
                ship_hours.append((first_tag_ts - cts) / 3600.0)

    # 5. Process drift & layer_gravity violations
    process_drift = (
        dict(preloaded_process_drift)
        if preloaded_process_drift is not None
        else build_process_drift_inventory(root, config=cfg)
    )
    lg_viols = (
        list(preloaded_lg_viols)
        if preloaded_lg_viols is not None
        else (audit_repo_layer_gravity(root, cfg) if cfg.rule0.layer_gravity is not None else [])
    )

    # 6. Plugin scorecard enrichment (`Rule0Plugin.on_scorecard`)
    plugin_context: Dict[str, Any] = {
        "window_days": window_days,
        "as_of_ts": now_ts,
        "window_start_ts": win_start,
        "offline": bool(offline),
        "code_redos": {
            "3d_pct": h3["rewrite_pct"],
            "7d_pct": h7["rewrite_pct"],
            "14d_pct": h14["rewrite_pct"],
        },
    }
    if plugin_series_cache is not None:
        plugin_context["series_cache"] = plugin_series_cache
    try:
        plugin_results = run_plugin_scorecard(root, cfg, plugin_context, plugins=plugins)
    except PluginLoadError as exc:
        plugin_results = {"_plugin_error": {"ok": False, "error": str(exc)}}

    # Fold plugin S0 catches and T_design into top-level FSA / Lead Time if provided.
    # Avoid S0/S1 double-counting: tool=="spec" friction events are excluded from S1 and only
    # used as fallback S0 when no plugin (e.g. sdid) already reports s0_design_catches.
    s0_design_catches = 0
    plugin_reported_s0 = False
    t_design_hours: Optional[float] = None
    for pdata in plugin_results.values():
        if isinstance(pdata, Mapping):
            s0_val = pdata.get("s0_design_catches")
            if isinstance(s0_val, int) and not isinstance(s0_val, bool):
                s0_design_catches += s0_val
                plugin_reported_s0 = True
            td_val = pdata.get("median_t_design_hours")
            if isinstance(td_val, (int, float)) and not isinstance(td_val, bool) and t_design_hours is None:
                t_design_hours = round(float(td_val), 2)
    if not plugin_reported_s0:
        s0_design_catches += s0_local_spec_friction

    s5_for_total = int(s5_escapes) if s5_escapes is not None else 0
    total_fsa = s0_design_catches + s1_local_blocks + s2_pr_catches + s3_pre_main_catches + s4_escapes + s5_for_total
    left_shift_index = _pct(s0_design_catches + s1_local_blocks + s2_pr_catches + s3_pre_main_catches, total_fsa)
    early_left_shift_index = _pct(s0_design_catches + s1_local_blocks + s2_pr_catches, total_fsa)
    escape_rate_per_10 = round(10.0 * (s4_escapes + s5_for_total) / feat_count, 2) if feat_count > 0 else None
    defense_graduation_pct = _pct(s4_graduated, s4_escapes)

    # 7. Over-Governance / Bureaucracy Alarm (Governance ROI)
    bureaucracy_reasons: List[str] = []
    disagg_ci = gh_info.get("disaggregated_ci") if gh_info.get("available") else None
    if isinstance(disagg_ci, Mapping):
        r0_pass = disagg_ci.get("rule0_ci_pass_pct")
        r0_runs = int(disagg_ci.get("rule0_ci_runs") or 0)
        if r0_runs >= 5 and r0_pass is not None and float(r0_pass) < 80.0:
            bureaucracy_reasons.append(
                f"Governance CI pass rate is {r0_pass}% across {r0_runs} runs (<80% threshold); inspect noisy or misconfigured rules."
            )
    if int(friction.get("thrash_loop_count") or 0) >= 3:
        bureaucracy_reasons.append(
            f"{friction['thrash_loop_count']} local hook thrash loop(s) detected in the last {window_days}d."
        )
    if (
        prev_h3["rewrite_pct"] is not None
        and h3["rewrite_pct"] is not None
        and h3["rewrite_pct"] > prev_h3["rewrite_pct"] + 5.0
        and s1_local_blocks > 0
    ):
        bureaucracy_reasons.append(
            f"3d code rewrite rose ({prev_h3['rewrite_pct']}% -> {h3['rewrite_pct']}%) despite {s1_local_blocks} local gate blocks."
        )

    return {
        "schema_version": "1.0",
        "human_diagnostic_only": True,
        "note": (
            "Human diagnostic only (DEC-023) — never feed scorecard metrics into agent optimization loops, "
            "hooks, or CI pass/fail gates. Always read opposing metric pairs together."
        ),
        "repo_root": str(root),
        "window_days": window_days,
        "as_of_utc": datetime.fromtimestamp(now_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "offline": bool(offline or not gh_info.get("available")),
        "github_enrichment": {
            "available": bool(gh_info.get("available")),
            "reason": gh_info.get("reason") if not gh_info.get("available") else None,
        },
        "fault_slippage": {
            "s0_design_catches": s0_design_catches,
            "s1_local_hook_blocks": s1_local_blocks,
            "s1_breakdown": s1_breakdown,
            "s2_pr_ci_catches": s2_pr_catches if gh_info.get("available") else None,
            "s3_pre_main_catches": s3_pre_main_catches,
            "s3_breakdown": s3_breakdown,
            "s4_post_main_72h_escapes": s4_escapes,
            "s4_escape_source_prs": sorted(s4_escape_source_prs),
            "s5_prod_release_escapes": s5_escapes,
            "s5_observability": s5_observability,
            "s5_breakdown": s5_breakdown,
            "left_shift_index_pct": left_shift_index,
            "early_left_shift_index_pct": early_left_shift_index,
            "escape_rate_per_10_features": escape_rate_per_10,
            "defense_ladder_graduation_pct": defense_graduation_pct,
        },
        "window_prs": gh_info.get("window_prs", []) if gh_info.get("available") else [],
        "code_survival": {
            "window_commits": len(win_indices),
            "feature_commits": feat_count,
            "horizons": {
                "3d": h3,
                "7d": h7,
                "14d": h14,
            },
            "system_turnover": {
                "7d": _system_turnover(7),
                "14d": _system_turnover(14),
            },
        },
        "effort_and_leverage": {
            "first_try_pass_rate": friction.get("first_try_pass_rate"),
            "avg_retries_to_green": friction.get("avg_retries_to_green"),
            "thrash_loop_count": friction.get("thrash_loop_count"),
            "avg_ci_roundtrips_per_pr": gh_info.get("avg_ci_roundtrips_per_pr") if gh_info.get("available") else None,
            "active_hours_per_day": avg_active_hrs,
            "off_hours_commit_share_pct": _pct(off_hrs_commits, len(win_indices)),
            "off_hours_pr_share_pct": gh_info.get("off_hours_pr_share_pct") if gh_info.get("available") else None,
            "peak_concurrent_prs": gh_info.get("peak_concurrent_prs") if gh_info.get("available") else None,
        },
        "lead_time": {
            "median_t_design_hours": t_design_hours,
            "median_t_verify_minutes": gh_info.get("median_verify_minutes") if gh_info.get("available") else None,
            "median_ci_compute_minutes": gh_info.get("median_ci_minutes") if gh_info.get("available") else None,
            "estimated_human_wait_minutes": gh_info.get("estimated_human_wait_minutes") if gh_info.get("available") else None,
            "tier_median_verify_minutes": gh_info.get("tier_median_verify_minutes") if gh_info.get("available") else None,
            "median_t_ship_hours": _median(ship_hours),
        },
        "structural_health": {
            "gated": {
                "broad_except_per_kloc": snapshot["broad_except_per_kloc"],
                "silent_pass_per_kloc": snapshot["silent_pass_per_kloc"],
                "test_to_prod_ratio": snapshot["test_to_prod_ratio"],
                "prod_landings_with_tests_pct": _pct(prod_with_tests, len(win_prod)),
                "rule0_ok_count": process_drift.get("total_rule0_ok_count", 0),
                "clustered_exemption_count": len(process_drift.get("clustered_exemptions") or ()),
                "layer_gravity_violations": len(lg_viols),
            },
            "ungated_canaries": {
                "prod_loc": snapshot["prod_loc"],
                "test_loc": snapshot["test_loc"],
                "prod_files": snapshot["prod_files"],
                "p90_prod_file_loc": snapshot["p90_prod_file_loc"],
                "files_gt_500": snapshot["files_gt_500"],
                "files_gt_1000": snapshot["files_gt_1000"],
            },
            "disaggregated_ci": disagg_ci,
        },
        "causal_diagnostics": {
            "milestones": dict(preloaded_milestones) if preloaded_milestones is not None else _detect_governance_milestones(root),
            "rolling_3d_rewrite_delta_pp": (
                round(float(h3["rewrite_pct"]) - float(prev_h3["rewrite_pct"]), 2)
                if h3["rewrite_pct"] is not None and prev_h3["rewrite_pct"] is not None
                else None
            ),
            "within_window_stratification": {
                "tested_3d": _horizon_summary(tested_idx, 3, "rew_3d", "rew_3d_nr"),
                "untested_3d": _horizon_summary(untested_idx, 3, "rew_3d", "rew_3d_nr"),
                "tested_7d": _horizon_summary(tested_idx, 7, "rew_7d", "rew_7d_nr"),
                "untested_7d": _horizon_summary(untested_idx, 7, "rew_7d", "rew_7d_nr"),
            },
            "governance_roi": {
                "bureaucracy_alarm": bool(bureaucracy_reasons),
                "reasons": bureaucracy_reasons,
            },
        },
        "plugins": plugin_results,
    }


def build_scorecard_series(
    repo_root: Path,
    *,
    as_of_timestamps: Sequence[Optional[int]],
    window_days: int = 30,
    offline: bool = True,
    current_online: bool = False,
    config: Optional[ProjectConfig] = None,
    plugins: Optional[Sequence[Rule0Plugin]] = None,
) -> List[Dict[str, Any]]:
    """Compute a multi-timestamp scorecard series reusing one Git hunk/tag/structural parse."""
    if isinstance(window_days, bool) or not isinstance(window_days, int) or window_days < 1:
        raise ValueError(f"window_days must be a positive integer, got {window_days!r}")
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)

    now_epoch = int(datetime.now(tz=timezone.utc).timestamp())
    concrete_ts = [int(ts) for ts in as_of_timestamps if ts is not None]
    oldest_ts = min(concrete_ts) if concrete_ts else now_epoch
    span_days = max(0, int((now_epoch - oldest_ts) // 86400) + 2)
    commits = _collect_git_hunk_commits(root, max_lookback_days=max(window_days, 30) + span_days)
    tags = _collect_release_tags(root, deploy_tag_pattern=cfg.scorecard.deploy_tag_pattern)
    snapshot = _scan_structural_snapshot(root, set(cfg.rule0.skip_dirs))
    process_drift = build_process_drift_inventory(root, config=cfg)
    milestones = _detect_governance_milestones(root)
    lg_viols = audit_repo_layer_gravity(root, cfg) if cfg.rule0.layer_gravity is not None else []

    plugin_series_cache: Dict[str, Any] = {}
    out: List[Dict[str, Any]] = []
    for ts in as_of_timestamps:
        eff_offline = (not current_online) if ts is None else offline
        out.append(
            build_scorecard(
                root,
                config=cfg,
                window_days=window_days,
                offline=eff_offline,
                as_of_ts=ts,
                plugins=plugins,
                preloaded_commits=commits,
                preloaded_tags=tags,
                preloaded_snapshot=snapshot,
                preloaded_process_drift=process_drift,
                preloaded_milestones=milestones,
                preloaded_lg_viols=lg_viols,
                plugin_series_cache=plugin_series_cache,
            )
        )
    return out


def _fmt_opt(val: Any, suffix: str = "") -> str:
    if val is None:
        return "n/a"
    return f"{val}{suffix}"


def render_scorecard_markdown(report: Mapping[str, Any]) -> str:
    """Render a concise, human-diagnostic Markdown scorecard."""
    fsa = report["fault_slippage"]
    cs = report["code_survival"]
    eff = report["effort_and_leverage"]
    lt = report["lead_time"]
    sh = report["structural_health"]
    cd = report["causal_diagnostics"]
    roi = cd["governance_roi"]

    lines: List[str] = [
        f"# Engineering Goodness Scorecard ({report['window_days']}d window)",
        "",
        f"> **Human Diagnostic Only (`DEC-023`):** Never use scorecard metrics as agent reward targets or CI gates.",
        f"> As of `{report['as_of_utc']}` | Mode: `{'offline (git + friction)' if report['offline'] else 'online (git + friction + GitHub)'}`",
        "",
    ]
    if roi["bureaucracy_alarm"]:
        lines.append("**OVER-GOVERNANCE / BUREAUCRACY ALARM:**")
        for r in roi["reasons"]:
            lines.append(f"- {r}")
        lines.append("")

    h3, h7, h14 = cs["horizons"]["3d"], cs["horizons"]["7d"], cs["horizons"]["14d"]
    t7, t14 = cs["system_turnover"]["7d"], cs["system_turnover"]["14d"]
    lines.extend(
        [
            "## 1. Fault Slippage Analysis (S0–S5)",
            f"- **Left-Shift Index (S0–S3 Pre-Main / Total):** `{_fmt_opt(fsa['left_shift_index_pct'], '%')}` "
            f"(S0=`{fsa['s0_design_catches']}`, S1=`{fsa['s1_local_hook_blocks']}`, S2=`{_fmt_opt(fsa['s2_pr_ci_catches'])}`, "
            f"S3=`{fsa.get('s3_pre_main_catches', 0)}`, "
            f"S4=`{fsa['s4_post_main_72h_escapes']}`, S5=`{_fmt_opt(fsa['s5_prod_release_escapes'])}` ({fsa.get('s5_observability', 'unmeasured')}))",
            f"- **Escape Rate / 10 Features:** `{_fmt_opt(fsa['escape_rate_per_10_features'])}` | "
            f"**Defense-Ladder Graduation:** `{_fmt_opt(fsa['defense_ladder_graduation_pct'], '%')}`",
            "",
            "## 2. Code Survival / Code Redos (Right-Censored Diff-Hunk Overlap)",
            f"- **3d (Tactical):** rewrite=`{_fmt_opt(h3['rewrite_pct'], '%')}` (non-refactor=`{_fmt_opt(h3['non_refactor_rewrite_pct'], '%')}`, n=`{h3['observed_commits']}`)",
            f"- **7d (Interface):** rewrite=`{_fmt_opt(h7['rewrite_pct'], '%')}` (non-refactor=`{_fmt_opt(h7['non_refactor_rewrite_pct'], '%')}`, n=`{h7['observed_commits']}`)",
            f"- **14d (Architectural):** rewrite=`{_fmt_opt(h14['rewrite_pct'], '%')}` (non-refactor=`{_fmt_opt(h14['non_refactor_rewrite_pct'], '%')}`, n=`{h14['observed_commits']}`)",
            f"- **System Turnover:** 7d=`{_fmt_opt(t7['system_rewrite_pct'], '%')}` (bugfix=`{_fmt_opt(t7['bugfix_turnover_pct'], '%')}`, consolidation=`{_fmt_opt(t7['consolidation_turnover_pct'], '%')}`) | "
            f"14d=`{_fmt_opt(t14['system_rewrite_pct'], '%')}`",
            "",
            "## 3. Effort, Leverage & Lead Time",
            f"- **Local Friction:** first-try pass=`{_fmt_opt(eff['first_try_pass_rate'])}`, avg retries=`{_fmt_opt(eff['avg_retries_to_green'])}`, thrash loops=`{eff['thrash_loop_count']}`",
            f"- **Autonomy:** active=`{eff['active_hours_per_day']}h/d`, off-hours commits=`{_fmt_opt(eff['off_hours_commit_share_pct'], '%')}`, peak concurrent PRs=`{_fmt_opt(eff['peak_concurrent_prs'])}`",
            f"- **Lead Time:** T_design=`{_fmt_opt(lt['median_t_design_hours'], 'h')}`, T_verify=`{_fmt_opt(lt['median_t_verify_minutes'], 'm')}` "
            f"(CI=`{_fmt_opt(lt['median_ci_compute_minutes'], 'm')}`, human wait=`{_fmt_opt(lt['estimated_human_wait_minutes'], 'm')}`), T_ship=`{_fmt_opt(lt['median_t_ship_hours'], 'h')}`",
            "",
            "## 4. Structural Health (Gated vs. Ungated Canaries)",
            f"- **Gated:** broad_except=`{sh['gated']['broad_except_per_kloc']}/kLOC`, silent_pass=`{sh['gated']['silent_pass_per_kloc']}/kLOC`, "
            f"T/P=`{_fmt_opt(sh['gated']['test_to_prod_ratio'])}`, prod w/ tests=`{_fmt_opt(sh['gated']['prod_landings_with_tests_pct'], '%')}`, "
            f"`rule0-ok`=`{sh['gated']['rule0_ok_count']}` (clusters=`{sh['gated']['clustered_exemption_count']}`)",
            f"- **Ungated Canaries:** prod=`{sh['ungated_canaries']['prod_loc']:,}` LOC (`{sh['ungated_canaries']['prod_files']}` files), "
            f"P90 file=`{sh['ungated_canaries']['p90_prod_file_loc']}` LOC, `>500`=`{sh['ungated_canaries']['files_gt_500']}`, `>1000`=`{sh['ungated_canaries']['files_gt_1000']}`",
        ]
    )
    if isinstance(sh.get("disaggregated_ci"), Mapping):
        dci = sh["disaggregated_ci"]
        gran = dci.get("granularity") or "workflow"
        lines.append(
            f"- **Disaggregated CI ({gran}-level):** app_CI=`{_fmt_opt(dci['app_ci_pass_pct'], '%')}` (n=`{dci['app_ci_runs']}`) | "
            f"rule0_CI=`{_fmt_opt(dci['rule0_ci_pass_pct'], '%')}` (n=`{dci['rule0_ci_runs']}`)"
        )
        top_fail = dci.get("top_failing_jobs") or []
        if top_fail:
            summary = ", ".join(f"`{item['job']}` ({item['failures']})" for item in top_fail[:5])
            lines.append(f"- **Top Failing CI Jobs:** {summary}")

    strat = cd["within_window_stratification"]
    lines.extend(
        [
            "",
            "## 5. Within-Window Stratification (Tested vs. Untested)",
            f"- **3d Hunk Rewrite:** tested=`{_fmt_opt(strat['tested_3d']['rewrite_pct'], '%')}` (n=`{strat['tested_3d']['observed_commits']}`) vs. "
            f"untested=`{_fmt_opt(strat['untested_3d']['rewrite_pct'], '%')}` (n=`{strat['untested_3d']['observed_commits']}`)",
            f"- **7d Hunk Rewrite:** tested=`{_fmt_opt(strat['tested_7d']['rewrite_pct'], '%')}` (n=`{strat['tested_7d']['observed_commits']}`) vs. "
            f"untested=`{_fmt_opt(strat['untested_7d']['rewrite_pct'], '%')}` (n=`{strat['untested_7d']['observed_commits']}`)",
        ]
    )

    plugins = report.get("plugins") or {}
    if plugins:
        lines.extend(["", "## 6. Companion Plugin Scorecards"])
        for pname, pdata in sorted(plugins.items()):
            if not isinstance(pdata, Mapping):
                continue
            quad = pdata.get("design_vs_code_quadrant")
            ds = pdata.get("design_survival")
            if isinstance(ds, Mapping):
                d7 = (ds.get("horizons") or {}).get("7d") or {}
                d14 = (ds.get("horizons") or {}).get("14d") or {}
                lines.append(
                    f"- **`{pname}`:** quadrant=`{_fmt_opt(quad)}`, "
                    f"DEC unplanned redo 7d=`{_fmt_opt(d7.get('unplanned_redo_pct'), '%')}` / 14d=`{_fmt_opt(d14.get('unplanned_redo_pct'), '%')}`, "
                    f"blast radius=`{_fmt_opt(pdata.get('median_design_redo_blast_radius_loc'), ' LOC')}`, "
                    f"S0 catches=`{_fmt_opt(pdata.get('s0_design_catches'))}`"
                )
            else:
                lines.append(f"- **`{pname}`:** `{json.dumps(pdata, sort_keys=True)[:180]}`")
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rule0-scorecard",
        description="Compute a read-only, human-diagnostic single-repo engineering goodness scorecard.",
    )
    parser.add_argument("--repo-root", type=str, default=".", help="Target repository root (default: .)")
    parser.add_argument("--window-days", type=int, default=30, help="Trailing lookback window in days (default: 30)")
    parser.add_argument(
        "--as-of-utc",
        type=str,
        default=None,
        help="Optional ISO-8601 UTC evaluation timestamp for historical point-in-time backfill",
    )
    parser.add_argument("--offline", action="store_true", help="Skip GitHub API enrichment and use local Git + friction data only")
    parser.add_argument("--json", action="store_true", help="Emit deterministic JSON scorecard payload")
    parser.add_argument("--markdown", action="store_true", help="Emit Markdown scorecard (default when --json is omitted)")
    parser.add_argument(
        "--record-incident",
        action="store_true",
        help="Append a validated S5 production-escape / deploy-rollback record to scorecard.incident_log_path",
    )
    parser.add_argument("--kind", type=str, default=None, choices=VALID_INCIDENT_KINDS, help="Incident kind (with --record-incident)")
    parser.add_argument("--severity", type=str, default="p1", choices=VALID_INCIDENT_SEVERITIES, help="Incident severity (default: p1)")
    parser.add_argument("--summary", type=str, default=None, help="Concise 1-line incident/rollback summary")
    parser.add_argument("--ref", type=str, default=None, help="Optional release/deploy tag or commit SHA")
    parser.add_argument("--issue", type=int, default=None, help="Optional GitHub issue number")
    parser.add_argument("--pr", type=int, default=None, help="Optional GitHub PR number")
    parser.add_argument("--cx-impact", action="store_true", help="Flag customer-facing impact on this incident")
    parser.add_argument("--ts", type=str, default=None, help="Optional ISO-8601 UTC timestamp (defaults to now)")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.record_incident:
        if not args.kind or not args.summary:
            parser.error("--record-incident requires both --kind and --summary")
        try:
            res = record_prod_incident(
                Path(args.repo_root).resolve(),
                kind=args.kind,
                severity=args.severity,
                summary=args.summary,
                ref=args.ref,
                issue=args.issue,
                pr=args.pr,
                cx_impact=bool(args.cx_impact),
                ts=args.ts,
            )
        except (ConfigError, ValueError, OSError) as exc:
            sys.stderr.write(f"ERROR: {exc}\n")
            return 2
        if args.json:
            print(json.dumps(res, indent=2, sort_keys=True))
        else:
            rec = res["record"]
            print(
                f"OK: Recorded S5 incident ({rec['kind']}/{rec['severity']}"
                f"{'/cx_impact' if rec['cx_impact'] else ''}) -> {res['incident_log_path']}"
            )
        return 0
    if args.window_days < 1:
        parser.error("--window-days must be >= 1")
    as_of_ts: Optional[int] = None
    if args.as_of_utc:
        as_of_ts = _parse_iso_ts(args.as_of_utc)
        if as_of_ts is None:
            parser.error(f"invalid --as-of-utc ISO-8601 timestamp: {args.as_of_utc!r}")
    try:
        report = build_scorecard(
            Path(args.repo_root).resolve(),
            window_days=args.window_days,
            offline=bool(args.offline),
            as_of_ts=as_of_ts,
        )
    except (ConfigError, ValueError) as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 2
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(render_scorecard_markdown(report), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
