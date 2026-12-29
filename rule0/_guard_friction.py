"""Opt-in local friction telemetry reporting & thrash circuit-breaker advisory (pure stdlib).

Human diagnostic signal only (DEC-010): never logs payloads/secrets, never sends remote
telemetry, and never emits advisories on non-hook hot paths (--check / --check-diff / CI).
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import json
import math
from pathlib import Path
import sys
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

if __package__ in (None, ""):
    _THIS_DIR = str(Path(__file__).resolve().parent)
    _THIS_ROOT = str(Path(__file__).resolve().parent.parent)
    sys.path[:] = [p for p in sys.path if p and str(Path(p).resolve()) != _THIS_DIR]
    if _THIS_ROOT not in sys.path:
        sys.path.insert(0, _THIS_ROOT)

from rule0._guard_advise import build_brownfield_baseline_report, build_process_drift_inventory
from rule0.config import (
    ProjectConfig,
    is_friction_telemetry_enabled,
    load_config,
    record_friction_event,
    resolve_friction_branch,
    resolve_friction_log_path,
    safe_finite_float,
)

SPEC_GAP_LOG_FILENAME = "rule0_spec_gaps.jsonl"

HUMAN_DIAGNOSTIC_NOTE = (
    "Human diagnostic only (not an agent optimization target). Repeated blocks often reflect "
    "task scope or model-tier limits; prefer task decomposition or model escalation over adding "
    "directive language."
)

_HOOK_HEADER_TAGS = frozenset(
    {
        "Rule 0 AST Gate",
        "Rule 0 Diff AST Gate",
        "Rule 0 Diff Fail-Closed",
    }
)


def _parse_iso_utc(raw: Any) -> Optional[datetime]:
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _max_in_sliding_window(timestamps: Sequence[datetime], window: timedelta) -> int:
    if not timestamps:
        return 0
    ordered = sorted(timestamps)
    best = 1
    left = 0
    for right, ts_r in enumerate(ordered):
        while left <= right and (ts_r - ordered[left]) > window:
            left += 1
        span = right - left + 1
        if span > best:
            best = span
    return best


def load_friction_events(
    repo_root: Path,
    *,
    since_days: Optional[float] = None,
    now: Optional[datetime] = None,
    upper_bound: bool = False,
) -> Tuple[List[Dict[str, Any]], int, Optional[Path]]:
    """Read and parse ``<common_gitdir>/rule0_friction.jsonl`` entries, tracking corrupt lines."""
    cutoff: Optional[datetime] = None
    ref_now = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
    if since_days is not None:
        val = safe_finite_float(since_days)
        if val is None or val < 0:
            raise ValueError(f"since_days must be a finite number >= 0, got {since_days!r}")
        try:
            cutoff = ref_now - timedelta(days=val)
        except OverflowError as exc:
            raise ValueError(f"since_days out of datetime range: {since_days!r}") from exc

    log_path = resolve_friction_log_path(repo_root)
    if log_path is None or not log_path.is_file():
        return [], 0, log_path

    events: List[Tuple[datetime, int, Dict[str, Any]]] = []
    skipped = 0
    try:
        raw_text = log_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return [], 0, log_path

    for idx, raw_line in enumerate(raw_text.splitlines()):
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            skipped += 1
            continue
        if not isinstance(obj, dict):
            skipped += 1
            continue
        parsed_ts = _parse_iso_utc(obj.get("ts"))
        if parsed_ts is None:
            skipped += 1
            continue
        if cutoff is not None and parsed_ts < cutoff:
            continue
        if upper_bound and parsed_ts > ref_now:
            continue
        outcome = obj.get("outcome")
        if outcome not in ("pass", "block", "fail", "advisory"):
            skipped += 1
            continue
        raw_codes = obj.get("codes")
        codes: Dict[str, int] = {}
        if isinstance(raw_codes, dict):
            for k, v in raw_codes.items():
                if isinstance(k, str) and not isinstance(v, bool) and isinstance(v, int) and v > 0:
                    codes[k] = v
        branch = str(obj.get("branch") or "unknown").strip() or "unknown"
        model_raw = obj.get("model")
        model = str(model_raw).strip() if isinstance(model_raw, str) and model_raw.strip() else None
        norm: Dict[str, Any] = {
            "ts": str(obj.get("ts")),
            "parsed_ts": parsed_ts,
            "branch": branch,
            "source": str(obj.get("source") or "manual"),
            "tool": str(obj.get("tool") or "guard"),
            "outcome": outcome,
            "codes": codes,
        }
        if model is not None:
            norm["model"] = model
        events.append((parsed_ts, idx, norm))

    events.sort(key=lambda item: (item[0], item[1]))
    return [item[2] for item in events], skipped, log_path


def _extract_hook_messages(reason: str, violations: Optional[Sequence[str]]) -> List[str]:
    if violations:
        return list(violations)
    lines = [ln.strip() for ln in str(reason).splitlines() if ln.strip()]
    if not lines:
        return ["[Rule0Block]"]
    bullet_lines = [ln[2:].strip() for ln in lines if ln.startswith("- ")]
    if bullet_lines:
        return bullet_lines
    first = lines[0]
    for tag in _HOOK_HEADER_TAGS:
        if first.startswith(f"[{tag}]"):
            return [first]
    return [first]


def record_hook_block(
    repo_root: Path,
    *,
    source: str,
    reason: str,
    config: ProjectConfig,
    violations: Optional[Sequence[str]] = None,
    branch: Optional[str] = None,
    now: Optional[datetime] = None,
) -> str:
    """Record a hook block (if opted in) and append ``[Rule0ThrashAdvisory]`` when threshold hits.

    Zero subprocess calls and zero disk I/O when friction telemetry is disabled.
    """
    if not is_friction_telemetry_enabled(config):
        return reason
    eff_branch = (branch or "").strip() or resolve_friction_branch(repo_root)
    ts_str = (
        now.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        if now is not None
        else None
    )
    record_friction_event(
        repo_root,
        source=source,
        tool="guard",
        outcome="block",
        messages=_extract_hook_messages(reason, violations),
        branch=eff_branch,
        config=config,
        ts=ts_str,
    )
    advisory = check_thrash_advisory(
        repo_root,
        branch=eff_branch,
        threshold=config.rule0.friction_thrash_threshold,
        window_minutes=config.rule0.friction_thrash_window_minutes,
        now=now,
    )
    if advisory:
        return f"{reason}\n{advisory}"
    return reason


def check_thrash_advisory(
    repo_root: Path,
    branch: Optional[str] = None,
    *,
    threshold: int = 5,
    window_minutes: int = 15,
    now: Optional[datetime] = None,
) -> Optional[str]:
    """Return a calm ``[Rule0ThrashAdvisory]`` when sliding-window blocks reach ``threshold``."""
    eff_threshold = max(1, int(threshold))
    eff_window = max(1, int(window_minutes))
    events, _skipped, _log_path = load_friction_events(repo_root, now=now)
    if not events:
        return None

    eff_branch = (branch or "").strip() or resolve_friction_branch(repo_root)
    ref_now = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
    cutoff = ref_now - timedelta(minutes=eff_window)

    recent_blocks = [
        ev
        for ev in events
        if ev["branch"] == eff_branch and ev["outcome"] == "block" and ev["parsed_ts"] >= cutoff
    ]
    if len(recent_blocks) < eff_threshold:
        return None

    code_counts: Counter[str] = Counter()
    for ev in recent_blocks:
        for code, count in ev["codes"].items():
            code_counts[code] += count
    if code_counts:
        top_parts = [f"{code} ({cnt})" for code, cnt in code_counts.most_common(3)]
        top_summary = ", ".join(top_parts)
    else:
        top_summary = "unspecified"

    return (
        f"[Rule0ThrashAdvisory] {len(recent_blocks)} blocks recorded on branch '{eff_branch}' "
        f"in the last {eff_window}m (top: {top_summary}). Consider decomposing the task into "
        "smaller steps or escalating model tier instead of adding directive language."
    )


def load_spec_gap_summary(
    repo_root: Path,
    *,
    since_days: Optional[float] = None,
    now: Optional[datetime] = None,
    upper_bound: bool = False,
) -> Dict[str, Any]:
    """Read metadata-only `<common_gitdir>/rule0_spec_gaps.jsonl` telemetry (`#310` / `rule0-sdid#63`)."""
    cutoff: Optional[datetime] = None
    ref_now = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
    if since_days is not None:
        val = safe_finite_float(since_days)
        if val is None or val < 0:
            raise ValueError(f"since_days must be a finite number >= 0, got {since_days!r}")
        try:
            cutoff = ref_now - timedelta(days=val)
        except OverflowError as exc:
            raise ValueError(f"since_days out of datetime range: {since_days!r}") from exc

    friction_path = resolve_friction_log_path(repo_root)
    gap_path = (friction_path.parent / SPEC_GAP_LOG_FILENAME) if friction_path is not None else None
    empty: Dict[str, Any] = {
        "log_exists": bool(gap_path is not None and gap_path.is_file() and not gap_path.is_symlink()),
        "total_events": 0,
        "search_misses": 0,
        "code_fallback_reads": 0,
        "manual_gaps": 0,
        "skipped_corrupt_lines": 0,
        "top_nodes": [],
    }
    if gap_path is None or not gap_path.is_file() or gap_path.is_symlink():
        return empty

    search_misses = 0
    code_fallback_reads = 0
    manual_gaps = 0
    skipped = 0
    node_counts: Counter[str] = Counter()
    try:
        raw_text = gap_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return empty

    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            skipped += 1
            continue
        if not isinstance(obj, dict):
            skipped += 1
            continue
        parsed_ts = _parse_iso_utc(obj.get("ts"))
        if parsed_ts is None:
            skipped += 1
            continue
        if cutoff is not None and parsed_ts < cutoff:
            continue
        if upper_bound and parsed_ts > ref_now:
            continue
        kind = str(obj.get("kind") or "").strip()
        if kind == "search_miss":
            search_misses += 1
        elif kind == "code_fallback_read":
            code_fallback_reads += 1
        elif kind == "manual_gap":
            manual_gaps += 1
        else:
            continue
        raw_node = obj.get("node_id")
        if isinstance(raw_node, str) and raw_node.strip():
            node_counts[raw_node.strip()] += 1

    total = search_misses + code_fallback_reads + manual_gaps
    return {
        "log_exists": True,
        "total_events": total,
        "search_misses": search_misses,
        "code_fallback_reads": code_fallback_reads,
        "manual_gaps": manual_gaps,
        "skipped_corrupt_lines": skipped,
        "top_nodes": [{"node_id": nid, "count": cnt} for nid, cnt in node_counts.most_common(10)],
    }


def build_friction_report(
    repo_root: Path,
    *,
    since_days: Optional[float] = None,
    thrash_repeat_threshold: int = 3,
    window_minutes: int = 15,
    now: Optional[datetime] = None,
    config: Optional[ProjectConfig] = None,
    include_process_drift: bool = False,
    upper_bound: bool = False,
) -> Dict[str, Any]:
    """Aggregate local friction telemetry into a human-diagnostic summary dict."""
    events, skipped, log_path = load_friction_events(
        repo_root,
        since_days=since_days,
        now=now,
        upper_bound=upper_bound,
    )
    window = timedelta(minutes=max(1, int(window_minutes)))
    repeat_thresh = max(2, int(thrash_repeat_threshold))

    advisory_events = sum(1 for ev in events if ev["outcome"] == "advisory")
    core_events = [ev for ev in events if ev["outcome"] != "advisory"]
    pass_events = sum(1 for ev in core_events if ev["outcome"] == "pass")
    block_events = sum(1 for ev in core_events if ev["outcome"] == "block")
    fail_events = sum(1 for ev in core_events if ev["outcome"] == "fail")
    non_pass_events = block_events + fail_events

    s0_spec_friction_failures = 0
    s1_pre_tool_use_blocks = 0
    s1_stop_blocks = 0
    s1_git_hook_failures = 0
    s1_manual_failures = 0
    s3_review_pack_failures = 0
    s3_cold_audit_catches = 0
    s3_train_failures = 0
    for ev in core_events:
        if ev["outcome"] not in ("block", "fail"):
            continue
        src = str(ev.get("source") or "").strip().lower()
        tool = str(ev.get("tool") or "").strip().lower()
        if tool == "spec":
            s0_spec_friction_failures += 1
        elif tool == "cold_audit" or src == "cold_audit":
            s3_cold_audit_catches += 1
        elif tool == "train" or src == "train":
            s3_train_failures += 1
        elif tool == "review_pack":
            s3_review_pack_failures += 1
        elif src == "pre_tool_use":
            s1_pre_tool_use_blocks += 1
        elif src == "stop":
            s1_stop_blocks += 1
        elif src in ("pre_commit", "pre_push"):
            s1_git_hook_failures += 1
        else:
            s1_manual_failures += 1
    s1_local_total = s1_pre_tool_use_blocks + s1_stop_blocks + s1_git_hook_failures + s1_manual_failures
    s3_local_total = s3_review_pack_failures + s3_cold_audit_catches + s3_train_failures
    stage_breakdown: Dict[str, int] = {
        "s0_spec_friction_failures": s0_spec_friction_failures,
        "s1_local_total": s1_local_total,
        "s1_pre_tool_use_blocks": s1_pre_tool_use_blocks,
        "s1_stop_blocks": s1_stop_blocks,
        "s1_git_hook_failures": s1_git_hook_failures,
        "s1_manual_failures": s1_manual_failures,
        "s3_local_total": s3_local_total,
        "s3_review_pack_failures": s3_review_pack_failures,
        "s3_cold_audit_catches": s3_cold_audit_catches,
        "s3_train_failures": s3_train_failures,
    }

    rule_counts: Counter[str] = Counter()
    by_branch: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ev in core_events:
        by_branch[ev["branch"]].append(ev)
        if ev["outcome"] != "pass":
            for code, cnt in ev["codes"].items():
                rule_counts[code] += cnt

    first_try_passes = 0
    retry_cycles: List[int] = []
    thrash_loops: List[Dict[str, Any]] = []
    thrash_branches: set[str] = set()

    for branch_name in sorted(by_branch):
        b_events = by_branch[branch_name]
        if b_events[0]["outcome"] == "pass":
            first_try_passes += 1

        pending_retries = 0
        for ev in b_events:
            if ev["outcome"] == "pass":
                retry_cycles.append(pending_retries)
                pending_retries = 0
            else:
                pending_retries += 1

        rule_ts: Dict[str, List[datetime]] = defaultdict(list)
        non_pass_ts: List[datetime] = []
        distinct_non_pass_codes: set[str] = set()
        for ev in b_events:
            if ev["outcome"] != "pass":
                non_pass_ts.append(ev["parsed_ts"])
                for code in ev["codes"]:
                    rule_ts[code].append(ev["parsed_ts"])
                    distinct_non_pass_codes.add(code)

        branch_has_rule_loop = False
        for code in sorted(rule_ts):
            peak = _max_in_sliding_window(rule_ts[code], window)
            if peak >= repeat_thresh:
                branch_has_rule_loop = True
                thrash_branches.add(branch_name)
                thrash_loops.append(
                    {
                        "branch": branch_name,
                        "kind": "repeat_rule",
                        "code": code,
                        "count": peak,
                        "window_minutes": int(window_minutes),
                    }
                )

        block_peak = _max_in_sliding_window(non_pass_ts, window)
        if block_peak >= repeat_thresh and (not branch_has_rule_loop or len(distinct_non_pass_codes) > 1):
            thrash_branches.add(branch_name)
            thrash_loops.append(
                {
                    "branch": branch_name,
                    "kind": "repeated_blocks",
                    "code": None,
                    "count": block_peak,
                    "window_minutes": int(window_minutes),
                }
            )

    total_branches = len(by_branch)
    first_try_rate = round(first_try_passes / total_branches, 4) if total_branches else None
    avg_retries = round(sum(retry_cycles) / len(retry_cycles), 2) if retry_cycles else None

    model_events: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ev in core_events:
        if "model" in ev:
            model_events[ev["model"]].append(ev)

    by_model: List[Dict[str, Any]] = []
    for model_name in sorted(model_events):
        m_evs = model_events[model_name]
        m_branches: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        m_passes = 0
        m_blocks = 0
        m_fails = 0
        for ev in m_evs:
            m_branches[ev["branch"]].append(ev)
            if ev["outcome"] == "pass":
                m_passes += 1
            elif ev["outcome"] == "block":
                m_blocks += 1
            else:
                m_fails += 1
        m_thrash_branches = 0
        for _br, b_evs in m_branches.items():
            np_ts = [e["parsed_ts"] for e in b_evs if e["outcome"] != "pass"]
            if _max_in_sliding_window(np_ts, window) >= repeat_thresh:
                m_thrash_branches += 1
        b_count = len(m_branches)
        by_model.append(
            {
                "model": model_name,
                "events": len(m_evs),
                "passes": m_passes,
                "blocks": m_blocks,
                "fails": m_fails,
                "branches": b_count,
                "blocks_per_branch": round((m_blocks + m_fails) / b_count, 2) if b_count else 0.0,
                "thrash_branches": m_thrash_branches,
                "thrash_rate": round(m_thrash_branches / b_count, 4) if b_count else 0.0,
            }
        )

    spec_gap_summary = load_spec_gap_summary(
        repo_root,
        since_days=since_days,
        now=now,
        upper_bound=upper_bound,
    )
    top_rules_list = [{"code": code, "count": cnt} for code, cnt in rule_counts.most_common()]
    high_frequency_rules = [row for row in top_rules_list if row["count"] >= repeat_thresh]
    report: Dict[str, Any] = {
        "log_path": str(log_path) if log_path is not None else None,
        "log_exists": bool(log_path is not None and log_path.is_file()),
        "since_days": float(since_days) if since_days is not None else None,
        "skipped_corrupt_lines": skipped,
        "total_events": len(core_events),
        "pass_events": pass_events,
        "block_events": block_events,
        "fail_events": fail_events,
        "advisory_events": advisory_events,
        "non_pass_events": non_pass_events,
        "stage_breakdown": stage_breakdown,
        "total_branches": total_branches,
        "first_try_pass_rate": first_try_rate,
        "avg_retries_to_green": avg_retries,
        "resolved_cycles": len(retry_cycles),
        "top_rules": top_rules_list,
        "high_frequency_rules": high_frequency_rules,
        "spec_gap_telemetry": spec_gap_summary,
        "thrash_repeat_threshold": repeat_thresh,
        "thrash_window_minutes": int(window_minutes),
        "thrash_loop_count": len(thrash_loops),
        "thrash_branches": sorted(thrash_branches),
        "thrash_loops": thrash_loops,
        "by_model": by_model,
        "note": HUMAN_DIAGNOSTIC_NOTE,
    }
    if include_process_drift:
        cfg = config if config is not None else load_config(repo_root)
        baseline = build_brownfield_baseline_report(repo_root, config=cfg)
        report["process_drift"] = build_process_drift_inventory(repo_root, config=cfg, baseline=baseline)
    return report


def format_friction_report_text(report: Mapping[str, Any]) -> str:
    """Format a friction telemetry report dict as human-readable text."""
    lines: List[str] = ["Rule 0 Friction Report (local-only metadata)"]
    lines.append(f"Note: {report.get('note', HUMAN_DIAGNOSTIC_NOTE)}")
    log_path = report.get("log_path")
    since_days = report.get("since_days")
    window_label = f"last {since_days:g} day(s)" if since_days is not None else "all recorded history"
    if not log_path:
        lines.append("Log: unavailable (not a Git repository)")
    elif not report.get("log_exists"):
        lines.append(f"Log: {log_path} (no events recorded yet)")
    else:
        lines.append(f"Log: {log_path} ({window_label})")
    skipped = int(report.get("skipped_corrupt_lines") or 0)
    if skipped:
        lines.append(f"Skipped corrupt/invalid JSONL lines: {skipped}")

    total = int(report.get("total_events") or 0)
    passes = int(report.get("pass_events") or 0)
    blocks = int(report.get("block_events") or 0)
    fails = int(report.get("fail_events") or 0)
    branches = int(report.get("total_branches") or 0)
    ftr = report.get("first_try_pass_rate")
    ftr_str = f"{ftr * 100:.1f}%" if isinstance(ftr, (int, float)) else "n/a"
    retries = report.get("avg_retries_to_green")
    retries_str = f"{retries:.2f}" if isinstance(retries, (int, float)) else "n/a"

    lines.append(
        f"Events: {total} total ({passes} pass, {blocks} block, {fails} fail) across {branches} branch(es)"
    )
    lines.append(f"First-try pass rate: {ftr_str} | Avg retries-to-green: {retries_str}")
    lines.append(
        f"Thrash loops (>= {report.get('thrash_repeat_threshold', 3)} in "
        f"{report.get('thrash_window_minutes', 15)}m): {int(report.get('thrash_loop_count') or 0)}"
    )

    top_rules = report.get("top_rules") or []
    if top_rules:
        lines.append("Top violated rule codes:")
        for row in top_rules[:10]:
            lines.append(f"  - {row['code']}: {row['count']}")

    high_freq = report.get("high_frequency_rules") or []
    if high_freq:
        thresh = int(report.get("thrash_repeat_threshold") or 3)
        lines.append(f"High-frequency rules (>= {thresh} hits; refinement candidates):")
        for row in high_freq[:10]:
            lines.append(f"  - {row['code']}: {row['count']}")

    drift = report.get("process_drift")
    if isinstance(drift, Mapping):
        lines.append(
            "Process drift & exemption inventory (metadata-only): "
            f"{int(drift.get('total_rule0_ok_count') or 0)} # rule0-ok: annotation(s) "
            f"across {int(drift.get('distinct_reason_count') or 0)} normalized reason(s) "
            f"(files_scanned={int(drift.get('files_scanned') or 0)})"
        )
        clusters = drift.get("clustered_exemptions") or []
        if clusters:
            lines.append(f"Clustered # rule0-ok: reasons (>= {int(drift.get('cluster_min_files') or 3)} files):")
            for item in clusters[:10]:
                lines.append(
                    f"  - {item['reason']!r}: occurrences={item['occurrence_count']}, files={item['file_count']}"
                )
        disabled = drift.get("actionable_disabled_core_guards") or []
        if disabled:
            lines.append(f"Disabled core guards: {', '.join(disabled)}")
        zero_caps = drift.get("zero_ratchet_caps") or []
        if zero_caps:
            lines.append(f"Stagnant zero ratchet_caps: {', '.join(zero_caps)}")
        tighten_caps = drift.get("tighten_ratchet_caps") or {}
        if isinstance(tighten_caps, Mapping) and tighten_caps:
            tighten_parts = [
                f"{cat} ({info['configured_cap']} -> {info['actual_count']})"
                for cat, info in sorted(tighten_caps.items())
                if isinstance(info, Mapping)
            ]
            if tighten_parts:
                lines.append(f"Tightenable ratchet_caps: {', '.join(tighten_parts)}")
        if drift.get("config_wiring_missing"):
            lines.append("Config wiring drift: missing .agents/rule0.json manifest")
        parse_errs = int(drift.get("parse_error_count") or 0)
        if parse_errs:
            lines.append(
                f"Exemption inventory parse errors: {parse_errs} ({', '.join(drift.get('parse_error_types') or ())})"
            )

    spec_gaps = report.get("spec_gap_telemetry")
    if isinstance(spec_gaps, Mapping) and int(spec_gaps.get("total_events") or 0) > 0:
        lines.append(
            "Spec-gap telemetry (metadata-only): "
            f"{int(spec_gaps['total_events'])} event(s) "
            f"(code_fallback_reads={int(spec_gaps.get('code_fallback_reads') or 0)}, "
            f"search_misses={int(spec_gaps.get('search_misses') or 0)}, "
            f"manual_gaps={int(spec_gaps.get('manual_gaps') or 0)})"
        )
        top_nodes = spec_gaps.get("top_nodes") or []
        if top_nodes:
            node_parts = ", ".join(f"{n['node_id']} ({n['count']})" for n in top_nodes[:5])
            lines.append(f"  Top spec-gap nodes: {node_parts}")

    loops = report.get("thrash_loops") or []
    if loops:
        lines.append("Same-branch thrash loops:")
        for item in loops:
            label = item["code"] if item.get("code") else "mixed blocks"
            lines.append(
                f"  - {item['branch']}: {item['count']}x {label} in {item['window_minutes']}m"
            )

    by_model = report.get("by_model") or []
    if by_model:
        lines.append("Per-model comparison (when RULE0_MODEL is tagged):")
        for row in by_model:
            lines.append(
                f"  - {row['model']}: events={row['events']}, blocks={row['blocks']}, "
                f"fails={row['fails']}, catches/branch={row['blocks_per_branch']:.2f}, "
                f"thrash_rate={row['thrash_rate'] * 100:.1f}%"
            )

    return "\n".join(lines)


def run_friction_report_cli(
    repo_root: Path,
    *,
    config: ProjectConfig,
    as_json: bool = False,
    since_days: Optional[float] = None,
) -> int:
    """Compute and print the local friction report, returning exit code 0 (or 2 on invalid --since)."""
    if since_days is not None and (not math.isfinite(since_days) or since_days < 0):
        print("ERROR: --since must be a finite number >= 0.", file=sys.stderr)
        return 2
    report = build_friction_report(
        repo_root,
        since_days=since_days,
        window_minutes=config.rule0.friction_thrash_window_minutes,
        config=config,
        include_process_drift=True,
    )
    parse_errors = int((report.get("process_drift") or {}).get("parse_error_count") or 0)
    if as_json:
        print(json.dumps(report, indent=2, allow_nan=False))
    else:
        print(format_friction_report_text(report))
        if parse_errors > 0:
            print(
                f"ERROR: Process drift inventory encountered {parse_errors} unparseable Python file(s).",
                file=sys.stderr,
            )
    return 1 if parse_errors > 0 else 0


def build_stats_parser() -> argparse.ArgumentParser:
    """Build argument parser for ``rule0 stats``."""
    parser = argparse.ArgumentParser(
        prog="rule0 stats",
        description="Read-only local friction telemetry report (human diagnostic signal; DEC-010).",
    )
    parser.add_argument("--repo-root", type=str, default=None, help="Target repository root (default: cwd)")
    parser.add_argument("--config", type=str, default=None, help="Explicit path to rule0.json")
    parser.add_argument("--since", type=float, default=None, metavar="DAYS", help="Filter to last DAYS days")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entrypoint for ``rule0 stats``."""
    args = build_stats_parser().parse_args(argv)
    root = Path(args.repo_root).resolve() if args.repo_root else Path.cwd().resolve()
    cfg = load_config(root, config_path=Path(args.config) if args.config else None)
    return run_friction_report_cli(root, config=cfg, as_json=args.json, since_days=args.since)


if __name__ == "__main__":
    raise SystemExit(main())
