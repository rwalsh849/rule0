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
from rule0.config import ConfigError, ProjectConfig, load_config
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
    rc, stdout, _err = _run_cmd(
        [
            "git",
            "-C",
            str(root),
            "-c",
            "core.quotepath=false",
            "-c",
            "diff.noprefix=false",
            "log",
            "-m",
            "--first-parent",
            "--reverse",
            "--unified=0",
            "--no-renames",
            f"--since={max(90, max_lookback_days * 3)}.days.ago",
            "--format=@@@%H%x1f%ct%x1f%an%x1f%P%x1f%s%x1e%b@@@ENDHDR",
        ],
        timeout=45.0,
    )
    if rc != 0 or not stdout.strip():
        # Retry without --since for repos with synthetic historical timestamps
        rc, stdout, _err = _run_cmd(
            [
                "git",
                "-C",
                str(root),
                "-c",
                "core.quotepath=false",
                "-c",
                "diff.noprefix=false",
                "log",
                "-m",
                "--first-parent",
                "--reverse",
                "--unified=0",
                "--no-renames",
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


def _collect_release_tags(root: Path) -> List[Tuple[str, int, str]]:
    """Return sorted list of `(tag_name, tag_ts, commit_sha)` for SemVer tags."""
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
        if not _SEMVER_TAG_RE.match(tname):
            continue
        try:
            ts = int(ts_s)
        except ValueError:
            continue
        tags.append((tname, ts, peeled or obj))
    tags.sort(key=lambda item: item[1])
    return tags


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


def _collect_github_enrichment(
    root: Path,
    *,
    window_start_ts: int,
    as_of_ts: int,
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

    rc_iss, iss_raw, _ = _run_cmd(
        ["gh", "api", f"repos/{slug}/issues?state=all&labels=escape:prod&per_page=50"],
        timeout=15.0,
    )
    prod_escape_issues = 0
    if rc_iss == 0:
        try:
            iss_list = json.loads(iss_raw)
            if isinstance(iss_list, list):
                for item in iss_list:
                    cts = _parse_iso_ts(item.get("created_at"))
                    if cts is not None and window_start_ts <= cts <= as_of_ts and "pull_request" not in item:
                        prod_escape_issues += 1
        except json.JSONDecodeError as exc:
            sys.stderr.write(f"WARNING: malformed gh issues JSON response: {exc}\n")
            prod_escape_issues = 0

    merged_cycles_min: List[float] = []
    tier_cycles: Dict[str, List[float]] = {"tier_0": [], "tier_1": [], "tier_2": []}
    concurrent_events: List[Tuple[int, int]] = []
    off_hours_prs = 0
    window_merged_prs = 0
    pr_title_by_num: Dict[int, str] = {}

    for p in prs if isinstance(prs, list) else ():
        num = p.get("number")
        if isinstance(num, int) and isinstance(p.get("title"), str):
            pr_title_by_num[num] = p["title"]
        cr_ts = _parse_iso_ts(p.get("created_at"))
        mg_ts = _parse_iso_ts(p.get("merged_at"))
        if cr_ts is None or mg_ts is None:
            continue
        if not (window_start_ts <= mg_ts <= as_of_ts):
            continue
        window_merged_prs += 1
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
        if up_ts is not None and up_ts >= cr_ts:
            ci_durations_min.append((up_ts - cr_ts) / 60.0)

    avg_ci_roundtrips = round(sum(branch_runs.values()) / len(branch_runs), 2) if branch_runs else None
    med_ci_min = _median(ci_durations_min)
    med_verify_min = _median(merged_cycles_min)
    est_human_wait = (
        round(max(0.0, med_verify_min - (med_ci_min or 0.0)), 2) if med_verify_min is not None else None
    )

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
        "prod_escape_issues": prod_escape_issues,
        "pr_title_by_num": pr_title_by_num,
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
) -> Dict[str, Any]:
    """Compute a read-only, human-diagnostic single-repo engineering goodness scorecard."""
    if isinstance(window_days, bool) or not isinstance(window_days, int) or window_days < 1:
        raise ValueError(f"window_days must be a positive integer, got {window_days!r}")
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)

    commits = _collect_git_hunk_commits(root, max_lookback_days=max(window_days, 30))
    now_ts = int(as_of_ts) if as_of_ts is not None else (
        max(int(c["ts"]) for c in commits) if commits else int(datetime.now(tz=timezone.utc).timestamp())
    )
    # Exclude commits newer than explicit historical as_of_ts so future edits cannot leak into survival windows
    commits = [c for c in commits if int(c["ts"]) <= now_ts]
    win_sec = window_days * 86400
    win_start = now_ts - win_sec
    prev_start = win_start - win_sec

    # Optional GitHub enrichment (run before hunk survival so PR-title refactors inform non_refactor_rewrite_pct)
    gh_info = (
        {"available": False, "reason": "offline mode requested"}
        if offline
        else _collect_github_enrichment(root, window_start_ts=win_start, as_of_ts=now_ts)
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

    # 1. Fault Slippage Analysis (S1-S5)
    friction = build_friction_report(root, since_days=float(window_days))
    s1_local_blocks = int(friction.get("block_events", 0)) + int(friction.get("fail_events", 0))
    s2_pr_catches = int(gh_info.get("s2_pr_ci_failures", 0)) if gh_info.get("available") else 0

    # S4: post-main 72h regression fixes touching files modified by a feat/non-fix prod commit
    last_feat_touch: Dict[str, int] = {}
    s4_escapes = 0
    s4_graduated = 0
    feat_count = 0
    for c in commits:
        in_win = win_start <= c["ts"] <= now_ts
        if in_win and c["ctype"] == "feat":
            feat_count += 1
        if c["is_fix"] and c["has_prod"]:
            hit_recent = any(
                fp in last_feat_touch and 0 <= (c["ts"] - last_feat_touch[fp]) <= 3 * 86400
                for fp in c["prod_files"]
            )
            if in_win and (hit_recent or c["is_revert"]):
                s4_escapes += 1
                if c["has_test"] or c["has_defense_file"]:
                    s4_graduated += 1
        elif c["has_prod"] and not c["is_fix"]:
            for fp in c["prod_files"]:
                last_feat_touch[fp] = c["ts"]

    # S5: patch hotfix release tags (same major.minor, higher patch) cut within 72h of a preceding tag + escape:prod issues
    tags = _collect_release_tags(root)
    s5_hotfix_tags = 0
    for ti in range(1, len(tags)):
        tname, tts, _sha = tags[ti]
        pname, pts, _psha = tags[ti - 1]
        tm = re.match(r"^v?(\d+)\.(\d+)\.(\d+)$", tname)
        pm = re.match(r"^v?(\d+)\.(\d+)\.(\d+)$", pname)
        is_patch_bump = bool(
            tm and pm
            and int(tm.group(1)) == int(pm.group(1))
            and int(tm.group(2)) == int(pm.group(2))
            and int(tm.group(3)) > int(pm.group(3))
        )
        if is_patch_bump and win_start <= tts <= now_ts and 0 < (tts - pts) <= 3 * 86400:
            s5_hotfix_tags += 1
    s5_issues = int(gh_info.get("prod_escape_issues", 0)) if gh_info.get("available") else 0
    s5_escapes = s5_hotfix_tags + s5_issues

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
    snapshot = _scan_structural_snapshot(root, skip_dirs)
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
    process_drift = build_process_drift_inventory(root, config=cfg)
    lg_viols = audit_repo_layer_gravity(root, cfg) if cfg.rule0.layer_gravity is not None else []

    # 6. Plugin scorecard enrichment (`Rule0Plugin.on_scorecard`)
    plugin_context = {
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
    try:
        plugin_results = run_plugin_scorecard(root, cfg, plugin_context, plugins=plugins)
    except PluginLoadError as exc:
        plugin_results = {"_plugin_error": {"ok": False, "error": str(exc)}}

    # Fold plugin S0 catches and T_design into top-level FSA / Lead Time if provided
    s0_design_catches = 0
    t_design_hours: Optional[float] = None
    for pdata in plugin_results.values():
        if isinstance(pdata, Mapping):
            s0_val = pdata.get("s0_design_catches")
            if isinstance(s0_val, int) and not isinstance(s0_val, bool):
                s0_design_catches += s0_val
            td_val = pdata.get("median_t_design_hours")
            if isinstance(td_val, (int, float)) and not isinstance(td_val, bool) and t_design_hours is None:
                t_design_hours = round(float(td_val), 2)

    total_fsa = s0_design_catches + s1_local_blocks + s2_pr_catches + s4_escapes + s5_escapes
    left_shift_index = _pct(s0_design_catches + s1_local_blocks + s2_pr_catches, total_fsa)
    escape_rate_per_10 = round(10.0 * (s4_escapes + s5_escapes) / feat_count, 2) if feat_count > 0 else None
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
            "s2_pr_ci_catches": s2_pr_catches if gh_info.get("available") else None,
            "s4_post_main_72h_escapes": s4_escapes,
            "s5_prod_release_escapes": s5_escapes,
            "left_shift_index_pct": left_shift_index,
            "escape_rate_per_10_features": escape_rate_per_10,
            "defense_ladder_graduation_pct": defense_graduation_pct,
        },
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
            "milestones": _detect_governance_milestones(root),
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
            f"- **Left-Shift Index (S0–S2 / Total):** `{_fmt_opt(fsa['left_shift_index_pct'], '%')}` "
            f"(S0=`{fsa['s0_design_catches']}`, S1=`{fsa['s1_local_hook_blocks']}`, S2=`{_fmt_opt(fsa['s2_pr_ci_catches'])}`, "
            f"S4=`{fsa['s4_post_main_72h_escapes']}`, S5=`{fsa['s5_prod_release_escapes']}`)",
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
    parser.add_argument("--offline", action="store_true", help="Skip GitHub API enrichment and use local Git + friction data only")
    parser.add_argument("--json", action="store_true", help="Emit deterministic JSON scorecard payload")
    parser.add_argument("--markdown", action="store_true", help="Emit Markdown scorecard (default when --json is omitted)")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.window_days < 1:
        parser.error("--window-days must be >= 1")
    try:
        report = build_scorecard(
            Path(args.repo_root).resolve(),
            window_days=args.window_days,
            offline=bool(args.offline),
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
