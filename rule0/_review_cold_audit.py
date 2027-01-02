"""Pure-stdlib risk-triggered pre-merge Diff-Scoped Cold Audit & commit-bound attestation (`#289`).

Evaluates objective PR diff risk signals across `<merge_base_sha>..<git_head_sha>`:
  1. Added production lines under `rule0.strict_src_dirs` >= `rule0.cold_audit_min_prod_loc`
  2. Newly created production modules (`status == "A"`) under `rule0.strict_src_dirs`
  3. Touched files matching `rule0.cold_audit_trigger_globs`
  4. Newly added `# rule0-ok:` exemptions (`added_rule0_ok_count > 0`)
  5. High-risk boundary / tamper hotspots (`security_or_hook_boundary`, `ci_or_release_workflow`,
     `hazard_touch`, `accepted_spec_amendment`, `anti_spec_or_reopen_trigger_edit`)
  6. Optional plugin-contributed triggers via `Rule0Plugin.on_cold_audit_triggers`

Seals and verifies commit- and diff-SHA-256-bound Cold-Audit attestations fail-closed so any
subsequent commit invalidates prior audit sign-off.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from typing import Any, Dict, List, Mapping, Optional, Pattern, Sequence, Set, Tuple

from rule0._review_pillars import (
    SHA40_RE,
    collect_diff_name_status,
    inspect_working_tree_dirty_entries,
    is_under_any_dir_prefix,
    matches_module_glob,
    resolve_effective_base_ref,
    resolve_head_sha,
    resolve_merge_base_sha,
    resolve_repo_confined_relpath,
)
from rule0.config import ProjectConfig, build_canonical_git_diff_cmd, load_config
from rule0.plugins import PluginLoadError, run_plugin_cold_audit_triggers

_COLD_AUDIT_HOTSPOT_KINDS: frozenset[str] = frozenset(
    {
        "security_or_hook_boundary",
        "ci_or_release_workflow",
        "hazard_touch",
        "accepted_spec_amendment",
        "anti_spec_or_reopen_trigger_edit",
    }
)


def _reject_non_finite(const_str: str) -> Any:
    raise ValueError(f"Non-finite JSON constant forbidden in cold-audit attestation: {const_str!r}")


def normalize_base_ref_branch(ref: str) -> str:
    """Normalize local/remote ref spellings (`main`, `origin/main`, `refs/heads/main`, `refs/remotes/origin/main`)."""
    s = str(ref or "").strip()
    for prefix in ("refs/remotes/origin/", "refs/heads/", "origin/"):
        if s.startswith(prefix):
            return s[len(prefix) :]
    return s


def compute_cold_audit_attestation_sha256(payload: Mapping[str, Any]) -> str:
    """Compute canonical unkeyed SHA-256 over attestation fields excluding `attestation_sha256`."""
    body = {k: v for k, v in payload.items() if k != "attestation_sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_cold_audit_attestation(
    *,
    git_head_sha: str,
    base_ref: str,
    merge_base_sha: str,
    diff_sha256: str,
    findings_p0: int = 0,
    findings_p1: int = 0,
    auditor_mode: str = "diff_scoped_zero_context",
    notes: str = "",
) -> Dict[str, Any]:
    """Create a commit- and diff-SHA-256-bound Cold-Audit attestation payload."""
    for label, val in (("findings_p0", findings_p0), ("findings_p1", findings_p1)):
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise ValueError(f"{label} must be an integer >= 0, got {val!r}")
    mode_s = str(auditor_mode or "").strip()
    if not mode_s:
        raise ValueError("auditor_mode must be a non-empty string")
    if not SHA40_RE.fullmatch(git_head_sha):
        raise ValueError(f"Invalid git_head_sha: {git_head_sha!r}")
    if not SHA40_RE.fullmatch(merge_base_sha):
        raise ValueError(f"Invalid merge_base_sha: {merge_base_sha!r}")
    if len(diff_sha256) != 64 or any(c not in "0123456789abcdef" for c in diff_sha256):
        raise ValueError(f"Invalid diff_sha256: {diff_sha256!r}")

    payload: Dict[str, Any] = {
        "schema_version": "1.0",
        "git_head_sha": git_head_sha.lower(),
        "base_ref": str(base_ref).strip(),
        "merge_base_sha": merge_base_sha.lower(),
        "diff_sha256": diff_sha256.lower(),
        "findings_p0": findings_p0,
        "findings_p1": findings_p1,
        "auditor_mode": mode_s,
        "notes": str(notes or "").strip(),
    }
    payload["attestation_sha256"] = compute_cold_audit_attestation_sha256(payload)
    return payload


def validate_cold_audit_attestation(
    attestation: Any,
    *,
    expected_head_sha: str,
    expected_merge_base_sha: str,
    expected_diff_sha256: str,
    expected_base_ref: Optional[str] = None,
) -> List[str]:
    """Validate a Cold-Audit attestation fail-closed against live committed HEAD and diff digest."""
    errors: List[str] = []
    if not isinstance(attestation, Mapping):
        return ["[ColdAuditAttestationInvalid] Cold-audit attestation must be a JSON object"]

    required = (
        "schema_version",
        "git_head_sha",
        "base_ref",
        "merge_base_sha",
        "diff_sha256",
        "findings_p0",
        "findings_p1",
        "auditor_mode",
        "notes",
        "attestation_sha256",
    )
    missing = [k for k in required if k not in attestation]
    if missing:
        return [f"[ColdAuditAttestationInvalid] Missing required field(s): {', '.join(missing)}"]

    unknown = sorted(set(attestation.keys()) - set(required))
    if unknown:
        errors.append(f"[ColdAuditAttestationInvalid] Disallowed additional field(s): {', '.join(unknown)}")

    if attestation.get("schema_version") != "1.0":
        errors.append(
            f"[ColdAuditAttestationInvalid] Unsupported schema_version {attestation.get('schema_version')!r}; expected '1.0'"
        )

    rec_base_ref = attestation.get("base_ref")
    if not isinstance(rec_base_ref, str) or not rec_base_ref.strip():
        errors.append("[ColdAuditAttestationInvalid] base_ref must be a non-empty string")
    elif expected_base_ref is not None and normalize_base_ref_branch(rec_base_ref) != normalize_base_ref_branch(
        expected_base_ref
    ):
        errors.append(
            f"[ColdAuditStale] Attestation base_ref ({rec_base_ref!r}) does not match live base_ref ({expected_base_ref!r})"
        )

    rec_mode = attestation.get("auditor_mode")
    if not isinstance(rec_mode, str) or not rec_mode.strip():
        errors.append("[ColdAuditAttestationInvalid] auditor_mode must be a non-empty string")

    if not isinstance(attestation.get("notes"), str):
        errors.append("[ColdAuditAttestationInvalid] notes must be a string")

    rec_sha = attestation.get("attestation_sha256")
    if not isinstance(rec_sha, str) or len(rec_sha) != 64 or any(c not in "0123456789abcdef" for c in rec_sha):
        errors.append("[ColdAuditAttestationInvalid] Invalid attestation_sha256 format")
    else:
        try:
            computed = compute_cold_audit_attestation_sha256(attestation)
        except (TypeError, ValueError) as exc:
            errors.append(f"[ColdAuditAttestationInvalid] Failed hashing attestation: {exc}")
        else:
            if rec_sha != computed:
                errors.append(
                    f"[ColdAuditAttestationTampered] attestation_sha256 mismatch (recorded={rec_sha[:16]} vs computed={computed[:16]})"
                )

    rec_head = attestation.get("git_head_sha")
    if not isinstance(rec_head, str) or not SHA40_RE.match(rec_head):
        errors.append(f"[ColdAuditAttestationInvalid] Invalid git_head_sha format: {rec_head!r}")
    elif rec_head.lower() != expected_head_sha.lower():
        errors.append(
            f"[ColdAuditStale] Attestation git_head_sha ({rec_head}) "
            f"does not match live HEAD ({expected_head_sha})"
        )
    rec_mb = attestation.get("merge_base_sha")
    if not isinstance(rec_mb, str) or not SHA40_RE.match(rec_mb):
        errors.append(f"[ColdAuditAttestationInvalid] Invalid merge_base_sha format: {rec_mb!r}")
    elif rec_mb.lower() != expected_merge_base_sha.lower():
        errors.append(
            f"[ColdAuditStale] Attestation merge_base_sha ({rec_mb}) "
            f"does not match live merge-base ({expected_merge_base_sha})"
        )
    rec_diff = attestation.get("diff_sha256")
    if not isinstance(rec_diff, str) or len(rec_diff) != 64 or any(c not in "0123456789abcdef" for c in rec_diff):
        errors.append(f"[ColdAuditAttestationInvalid] Invalid diff_sha256 format: {rec_diff!r}")
    elif rec_diff.lower() != expected_diff_sha256.lower():
        errors.append(
            f"[ColdAuditStale] Attestation diff_sha256 ({rec_diff[:16]}) "
            f"does not match live diff ({expected_diff_sha256[:16]})"
        )

    p0 = attestation.get("findings_p0")
    p1 = attestation.get("findings_p1")
    if isinstance(p0, bool) or not isinstance(p0, int) or p0 < 0:
        errors.append(f"[ColdAuditAttestationInvalid] findings_p0 must be an integer >= 0, got {p0!r}")
    elif p0 > 0:
        errors.append(f"[ColdAuditFindingsOpen] Attestation reports {p0} unresolved P0 finding(s); fix before merge")

    if isinstance(p1, bool) or not isinstance(p1, int) or p1 < 0:
        errors.append(f"[ColdAuditAttestationInvalid] findings_p1 must be an integer >= 0, got {p1!r}")
    elif p1 > 0:
        errors.append(f"[ColdAuditFindingsOpen] Attestation reports {p1} unresolved P1 finding(s); fix before merge")

    return errors


def load_cold_audit_attestation_file(path: Path) -> Dict[str, Any]:
    """Load a JSON Cold-Audit attestation file fail-closed."""
    if not path.is_file():
        raise FileNotFoundError(f"Cold-audit attestation file does not exist: {path}")
    raw = path.read_text(encoding="utf-8")
    doc = json.loads(raw, parse_constant=_reject_non_finite)
    if not isinstance(doc, dict):
        raise ValueError(f"Cold-audit attestation {path} must contain a JSON object")
    return doc


def _count_added_prod_lines(
    root: Path,
    merge_base_sha: str,
    git_head_sha: str,
    strict_src_dirs: Sequence[str],
    test_dirs: Sequence[str],
    exclude_relpaths: Sequence[str] = (),
) -> int:
    try:
        proc = subprocess.run(
            build_canonical_git_diff_cmd(root, ["--numstat", f"{merge_base_sha}..{git_head_sha}"]),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15.0,
        )
    except subprocess.TimeoutExpired as exc:
        raise ValueError(f"[ColdAuditGitError] git diff --numstat timed out after {exc.timeout}s") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise ValueError(f"[ColdAuditGitError] git diff --numstat failed ({proc.returncode}): {detail}")
    excl = {p.replace("\\", "/") for p in exclude_relpaths}
    total = 0
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) != 3 or not parts[0].isdigit():
            continue
        added = int(parts[0])
        rel = parts[2].replace("\\", "/").strip()
        if rel in excl or is_under_any_dir_prefix(rel, test_dirs):
            continue
        if is_under_any_dir_prefix(rel, strict_src_dirs):
            total += added
    return total


def evaluate_cold_audit_gate(
    root: Path,
    cfg: ProjectConfig,
    *,
    merge_base_sha: str,
    git_head_sha: str,
    diff_sha256: str,
    diff_entries: Sequence[Tuple[str, Optional[str], str]],
    attention_hotspots: Sequence[Mapping[str, Any]],
    added_rule0_ok_count: int,
    attestation: Optional[Mapping[str, Any]] = None,
    attestation_error: Optional[str] = None,
    exclude_relpaths: Sequence[str] = (),
    expected_base_ref: Optional[str] = None,
) -> Dict[str, Any]:
    """Evaluate Tier-1 risk-triggered Diff-Scoped Cold Audit triggers and optional attestation."""
    policy = cfg.rule0.cold_audit_policy
    min_loc = cfg.rule0.cold_audit_min_prod_loc
    trigger_globs = cfg.rule0.cold_audit_trigger_globs
    strict_dirs = cfg.rule0.strict_src_dirs
    test_dirs = cfg.test_audit.test_dirs

    added_prod_loc = _count_added_prod_lines(
        root,
        merge_base_sha,
        git_head_sha,
        strict_dirs,
        test_dirs,
        exclude_relpaths=exclude_relpaths,
    )
    new_prod_modules = sorted(
        new_p
        for status, old_p, new_p in diff_entries
        if (
            status == "A"
            or (
                status.startswith("R")
                and (old_p is None or not is_under_any_dir_prefix(old_p, strict_dirs))
            )
        )
        and is_under_any_dir_prefix(new_p, strict_dirs)
        and not is_under_any_dir_prefix(new_p, test_dirs)
    )
    matched_glob_files = sorted(
        {
            p
            for _status, old_p, new_p in diff_entries
            for p in ((new_p, old_p) if old_p is not None else (new_p,))
            if any(matches_module_glob(p, pat) for pat in trigger_globs)
        }
    )
    boundary_kinds = sorted(
        {
            str(h.get("kind"))
            for h in attention_hotspots
            if isinstance(h, Mapping) and str(h.get("kind") or "") in _COLD_AUDIT_HOTSPOT_KINDS
        }
    )

    triggers: List[str] = []
    if added_prod_loc >= min_loc:
        triggers.append(f"prod_loc_threshold:{added_prod_loc}>={min_loc}")
    if new_prod_modules:
        triggers.append(f"new_prod_module:{','.join(new_prod_modules[:3])}")
    if matched_glob_files:
        triggers.append(f"trigger_glob:{','.join(matched_glob_files[:3])}")
    if added_rule0_ok_count > 0:
        triggers.append(f"rule0_ok_exemption:{added_rule0_ok_count}")
    for bk in boundary_kinds:
        triggers.append(f"hotspot:{bk}")

    plugin_ctx = {
        "merge_base_sha": merge_base_sha,
        "git_head_sha": git_head_sha,
        "diff_entries": list(diff_entries),
        "changed_files": [new_p for _st, _old, new_p in diff_entries],
        "attention_hotspots": [dict(h) for h in attention_hotspots],
    }
    try:
        plugin_triggers = run_plugin_cold_audit_triggers(root, cfg, plugin_ctx)
    except PluginLoadError as exc:
        if policy != "off":
            safe_att = (
                dict(attestation)
                if isinstance(attestation, Mapping)
                and not validate_cold_audit_attestation(
                    attestation,
                    expected_head_sha=git_head_sha,
                    expected_merge_base_sha=merge_base_sha,
                    expected_diff_sha256=diff_sha256,
                    expected_base_ref=expected_base_ref,
                )
                else None
            )
            return {
                "policy": policy,
                "triggered": True,
                "triggers": sorted(set(triggers)),
                "added_prod_loc": added_prod_loc,
                "new_prod_modules": new_prod_modules,
                "attestation": safe_att,
                "ok": False,
                "status": "PLUGIN_ERROR",
                "violations": [f"[ColdAuditPluginError] {exc}"],
            }
        plugin_triggers = []
    for pt in plugin_triggers:
        if pt not in triggers:
            triggers.append(pt)

    triggers = sorted(set(triggers))
    triggered = len(triggers) > 0
    violations: List[str] = []

    if attestation_error is not None:
        violations.append(f"[ColdAuditAttestationInvalid] {attestation_error}")
        return {
            "policy": policy,
            "triggered": triggered,
            "triggers": triggers,
            "added_prod_loc": added_prod_loc,
            "new_prod_modules": new_prod_modules,
            "attestation": None,
            "ok": False,
            "status": "INVALID_ATTESTATION",
            "violations": violations,
        }

    if attestation is not None:
        att_errors = validate_cold_audit_attestation(
            attestation,
            expected_head_sha=git_head_sha,
            expected_merge_base_sha=merge_base_sha,
            expected_diff_sha256=diff_sha256,
            expected_base_ref=expected_base_ref,
        )
        if att_errors:
            violations.extend(att_errors)
            return {
                "policy": policy,
                "triggered": triggered,
                "triggers": triggers,
                "added_prod_loc": added_prod_loc,
                "new_prod_modules": new_prod_modules,
                "attestation": None,
                "ok": False,
                "status": "INVALID_ATTESTATION",
                "violations": violations,
            }
        return {
            "policy": policy,
            "triggered": triggered,
            "triggers": triggers,
            "added_prod_loc": added_prod_loc,
            "new_prod_modules": new_prod_modules,
            "attestation": dict(attestation),
            "ok": True,
            "status": "PASSED",
            "violations": [],
        }

    if policy == "off":
        return {
            "policy": policy,
            "triggered": triggered,
            "triggers": triggers,
            "added_prod_loc": added_prod_loc,
            "new_prod_modules": new_prod_modules,
            "attestation": None,
            "ok": True,
            "status": "NOT_APPLICABLE",
            "violations": [],
        }

    if not triggered:
        return {
            "policy": policy,
            "triggered": False,
            "triggers": [],
            "added_prod_loc": added_prod_loc,
            "new_prod_modules": new_prod_modules,
            "attestation": None,
            "ok": True,
            "status": "NOT_TRIGGERED",
            "violations": [],
        }

    if policy == "advise":
        return {
            "policy": policy,
            "triggered": True,
            "triggers": triggers,
            "added_prod_loc": added_prod_loc,
            "new_prod_modules": new_prod_modules,
            "attestation": None,
            "ok": True,
            "status": "ADVISED",
            "violations": [],
        }

    # policy == "enforce" and triggered and no attestation supplied
    violations.append(
        f"[ColdAuditRequired] High-risk PR triggered pre-merge Diff-Scoped Cold Audit ({', '.join(triggers)}); "
        "run Mode B in skills/looking-for-trouble/SKILL.md and pass --cold-audit-attestation <path>"
    )
    return {
        "policy": policy,
        "triggered": True,
        "triggers": triggers,
        "added_prod_loc": added_prod_loc,
        "new_prod_modules": new_prod_modules,
        "attestation": None,
        "ok": False,
        "status": "MISSING_ATTESTATION",
        "violations": violations,
    }


def parse_round_counts_arg(raw: str) -> List[int]:
    """Parse a comma- or whitespace-separated list of ASCII non-negative integer cold-audit round counts (#401)."""
    text = str(raw or "").strip()
    if not text:
        raise ValueError("Round P1 counts must not be empty (expected e.g. '5,6,6')")
    if "," in text:
        raw_tokens = text.split(",")
        tokens: List[str] = []
        for part in raw_tokens:
            cleaned = part.strip()
            if not cleaned:
                raise ValueError(f"Round P1 counts contains empty comma-separated entry in {raw!r}")
            tokens.append(cleaned)
    else:
        tokens = text.split()
    if not tokens:
        raise ValueError("Round P1 counts must contain at least one integer")
    counts: List[int] = []
    for tok in tokens:
        if not (tok.isascii() and tok.isdigit()):
            raise ValueError(f"Round P1 count must be an ASCII non-negative integer, got {tok!r}")
        counts.append(int(tok))
    return counts


def evaluate_cold_audit_oscillation(
    round_p1_counts: Sequence[int],
    *,
    max_stalled_transitions: int = 2,
    trigger_on_rebound: bool = True,
) -> Dict[str, Any]:
    """Detect Mode B cold-audit P1 oscillation or stall and trigger an architectural step-back (#401).

    Evaluates an ordered trajectory of blocking finding counts (e.g. `P0 + P1` or `P1` per round):
      - Final count `== 0` -> `CONVERGED` (`triggered=False`)
      - Single round `> 0` -> `INITIAL` (`triggered=False`)
      - Triggers `CIRCUIT_BREAKER_TRIGGERED` when either:
          * trailing non-decreasing transitions (`counts[i] >= counts[i - 1]`) >= `max_stalled_transitions`, or
          * `trigger_on_rebound` is True, an active upward rebound occurred (`counts[i] > counts[i - 1]` with
            `counts[i - 1] > 0`), and the current count has not beaten the pre-rebound minimum (`counts[-1] >= min(counts[:-1])`).
      - Strictly decreasing below prior minimum after an earlier rebound -> `RECOVERING` (`triggered=False`).
      - Strictly decreasing without prior rebounds -> `CONVERGING` (`triggered=False`).
    """
    if isinstance(max_stalled_transitions, bool) or not isinstance(max_stalled_transitions, int) or max_stalled_transitions < 1:
        raise ValueError(f"max_stalled_transitions must be an integer >= 1, got {max_stalled_transitions!r}")
    if not isinstance(trigger_on_rebound, bool):
        raise ValueError(f"trigger_on_rebound must be a boolean, got {type(trigger_on_rebound).__name__}")

    rounds: List[int] = []
    for idx, val in enumerate(round_p1_counts):
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise ValueError(f"round_p1_counts[{idx}] must be an integer >= 0, got {val!r}")
        rounds.append(val)

    if not rounds:
        return {
            "schema_version": "1.0",
            "rounds": [],
            "round_count": 0,
            "status": "INITIAL",
            "triggered": False,
            "reasons": [],
            "trailing_non_decreasing": 0,
            "historical_rebounds": [],
            "min_p1_seen": None,
            "current_p1": None,
            "recommendation": "No cold-audit rounds recorded yet.",
        }

    current_p1 = rounds[-1]
    min_p1_seen = min(rounds)
    historical_rebounds = [
        i + 1 for i in range(1, len(rounds)) if rounds[i] > rounds[i - 1]
    ]

    if current_p1 == 0:
        return {
            "schema_version": "1.0",
            "rounds": rounds,
            "round_count": len(rounds),
            "status": "CONVERGED",
            "triggered": False,
            "reasons": [],
            "trailing_non_decreasing": 0,
            "historical_rebounds": historical_rebounds,
            "min_p1_seen": min_p1_seen,
            "current_p1": 0,
            "recommendation": "Blocking findings converged to 0.",
        }

    if len(rounds) == 1:
        return {
            "schema_version": "1.0",
            "rounds": rounds,
            "round_count": 1,
            "status": "INITIAL",
            "triggered": False,
            "reasons": [],
            "trailing_non_decreasing": 0,
            "historical_rebounds": [],
            "min_p1_seen": min_p1_seen,
            "current_p1": current_p1,
            "recommendation": "Initial cold-audit round recorded; apply targeted fixes and re-audit.",
        }

    trailing_non_decreasing = 0
    for i in range(len(rounds) - 1, 0, -1):
        if rounds[i] >= rounds[i - 1]:
            trailing_non_decreasing += 1
        else:
            break

    reasons: List[str] = []
    if trailing_non_decreasing >= max_stalled_transitions:
        reasons.append(
            f"non_decreasing_stall:{trailing_non_decreasing}_consecutive_transitions_without_improvement"
        )
    if trigger_on_rebound and historical_rebounds:
        last_rebound_idx = historical_rebounds[-1] - 1
        pre_rebound_floor = min(rounds[:last_rebound_idx])
        if current_p1 >= pre_rebound_floor:
            if rounds[-1] > rounds[-2]:
                reasons.append(f"upward_rebound:round_{len(rounds)}_{rounds[-2]}->{rounds[-1]}")
            else:
                reasons.append(
                    f"post_rebound_plateau:current_{current_p1}_not_below_pre_rebound_floor_{pre_rebound_floor}"
                )

    if reasons:
        return {
            "schema_version": "1.0",
            "rounds": rounds,
            "round_count": len(rounds),
            "status": "CIRCUIT_BREAKER_TRIGGERED",
            "triggered": True,
            "reasons": reasons,
            "trailing_non_decreasing": trailing_non_decreasing,
            "historical_rebounds": historical_rebounds,
            "min_p1_seen": min_p1_seen,
            "current_p1": current_p1,
            "recommendation": (
                "PAUSE local patching: Mode B P1 counts stalled or rebounded. Step back to a simpler "
                "structural design pattern (e.g., Trusted Choke-Point / Gateway + narrow AST ban, "
                "immutable value object, or table-driven FSM) before running another audit round."
            ),
        }

    if historical_rebounds:
        return {
            "schema_version": "1.0",
            "rounds": rounds,
            "round_count": len(rounds),
            "status": "RECOVERING",
            "triggered": False,
            "reasons": [],
            "trailing_non_decreasing": trailing_non_decreasing,
            "historical_rebounds": historical_rebounds,
            "min_p1_seen": min_p1_seen,
            "current_p1": current_p1,
            "recommendation": "Blocking findings dropped strictly below the pre-rebound floor; continue converging to 0.",
        }

    return {
        "schema_version": "1.0",
        "rounds": rounds,
        "round_count": len(rounds),
        "status": "CONVERGING",
        "triggered": False,
        "reasons": [],
        "trailing_non_decreasing": trailing_non_decreasing,
        "historical_rebounds": [],
        "min_p1_seen": min_p1_seen,
        "current_p1": current_p1,
        "recommendation": "Blocking findings are converging; continue targeted fixes until 0.",
    }


_MAX_UNTRACKED_BRIEF_BYTES = 262_144
_DOC_FILE_SUFFIXES: frozenset[str] = frozenset({".md", ".markdown", ".rst", ".txt"})

_COLD_AUDIT_RISK_SURFACES: Tuple[Dict[str, Any], ...] = (
    {
        "id": "signals_and_subprocesses",
        "title": "Signals, Process Lifecycles & Subprocess Preemption",
        "scope": "non_test",
        "path_patterns": (),
        "token_re": re.compile(
            r"\b(?:signal\.signal|setitimer|SIGALRM|SIGTERM|SIGINT|SIGKILL|SIG_DFL|SIG_IGN|"
            r"multiprocessing|ProcessPoolExecutor|os\.fork|subprocess|killpg|start_new_session|"
            r"terminate|waitpid)\b"
        ),
        "hypothesis": (
            "Assume a timeout (SIGALRM / wall-clock) or SIGTERM arrives mid-execution inside the deepest callee, "
            "including forked/spawned workers or blocking C/I/O teardown. Trace signal-handler inheritance across "
            "fork/Pool, verify every signal-raised exception inherits from BaseException (never Exception), and prove "
            "whether any callee `except Exception:` can swallow termination and deadlock `join()`/`wait()`."
        ),
        "two_hop_pull": (
            "Inspect the class hierarchy of every exception raised in signal/timeout handlers, every process-wide "
            "`signal.signal(...)` registration in the runtime entrypoint, and every `except` block inside direct "
            "callees or worker pool targets outside the diff."
        ),
    },
    {
        "id": "concurrency_and_locks",
        "title": "Concurrency, Locks & Cancellation Races",
        "scope": "non_test",
        "path_patterns": (),
        "token_re": re.compile(
            r"\b(?:threading|asyncio|RLock|Semaphore|fcntl|flock|ThreadPoolExecutor|"
            r"create_task|gather|acquire|release)\b|\b(?:Lock|Queue|Pool)\s*\("
        ),
        "hypothesis": (
            "Assume two workers/threads race, cancel, or crash while holding a lock or waiting on a queue/pipe. "
            "Trace lock release under BaseException, re-entrancy, lock-ordering cycles, and whether cancellation "
            "can leak a lock, drop work, or orphan child tasks."
        ),
        "two_hop_pull": (
            "Inspect all callers sharing the same lock/queue/file-lock resource and their `finally`/`__exit__` "
            "cleanup paths outside the diff."
        ),
    },
    {
        "id": "persistence_and_partial_state",
        "title": "Crash Recovery, Persistence & Partial-State Ordering",
        "scope": "non_test",
        "path_patterns": (),
        "token_re": re.compile(
            r"\b(?:sqlite3|os\.replace|write_text|write_bytes|rmtree|shutil\.|checkpoint|"
            r"watermark|manifest|put_object|upload_file)\b|\.(?:commit|unlink)\s*\("
        ),
        "hypothesis": (
            "Assume the process crashes or raises midway between disk/DB/remote writes and watermark/manifest "
            "advancement. Trace whether partial/corrupt artifacts remain readable, whether watermarks advance before "
            "durable verification, or whether non-fatal post-commit cleanup aborts receipt recording."
        ),
        "two_hop_pull": (
            "Inspect every reader, writer, pruner, repairer, and crash-replay path consuming the same persisted "
            "file, table, or schema outside the diff."
        ),
    },
    {
        "id": "timeouts_and_retries",
        "title": "Timeouts, Retries & Clock-Domain Boundaries",
        "scope": "non_test",
        "path_patterns": (),
        "token_re": re.compile(
            r"\b(?:timeout|deadline|backoff|retry|retries|monotonic|perf_counter|"
            r"datetime\.now|time\.time)\b|\bsleep\s*\("
        ),
        "hypothesis": (
            "Assume an upstream call hangs indefinitely, fails repeatedly, or crosses a UTC/naive/DST/year-end "
            "or wall-vs-monotonic clock boundary. Trace whether retries can amplify load unboundedly, starve "
            "downstream tasks, or compare incompatible clock domains."
        ),
        "two_hop_pull": (
            "Inspect enclosing outer timeout/retry budgets and clock providers outside the diff to confirm inner "
            "and outer deadlines cannot invert."
        ),
    },
    {
        "id": "parsers_and_boundaries",
        "title": "Parsers, Path Confinement & Numeric Boundaries",
        "scope": "non_test",
        "path_patterns": (),
        "token_re": re.compile(
            r"\b(?:re\.compile|ast\.parse|json\.loads?|yaml|PurePosixPath)\b|"
            r"\b(?:float|int|Path)\s*\(|\.(?:resolve|lstrip|strip)\s*\("
        ),
        "hypothesis": (
            "Feed adversarial inputs: empty, None, bool-as-int, NaN/inf, >308-digit integers, CRLF (`\\r\\n`), "
            "trailing newline (`$` vs `\\Z`), `..`/symlink escapes, or dot-directories (`.github/`). Trace whether "
            "any parser fails open, overflows, or silently corrupts paths or values."
        ),
        "two_hop_pull": (
            "Inspect sibling parsers/validators handling the same schema or file format outside the diff to confirm "
            "option parity and confinement checks."
        ),
    },
    {
        "id": "exception_handling_and_fallbacks",
        "title": "Fail-Open Exception Handlers & Fallback Masking",
        "scope": "non_test",
        "path_patterns": (),
        "token_re": re.compile(
            r"\bexcept\b|rule0-ok\b|\b(?:fallback|setdefault|getattr)\b"
        ),
        "hypothesis": (
            "Assume a real corruption, permission, schema, or invariant failure occurs inside each `try` block or "
            "fallback branch. Trace whether any handler masks the failure, fabricates a passing/empty default, or "
            "swallows BaseException/control signals."
        ),
        "two_hop_pull": (
            "Inspect upstream callers' handling of None/empty/default return values outside the diff to verify they "
            "fail closed rather than treating errors as valid empty results."
        ),
    },
    {
        "id": "ci_security_and_hooks",
        "title": "CI Workflows, Lifecycle Hooks & Security Boundaries",
        "scope": "non_test",
        "path_patterns": (".github/workflows/**", "**/hooks/**", "**/*hook*", "**/pre-commit", "**/pre-push"),
        "token_re": re.compile(
            r"\bshell\s*=\s*True\b|\$\{\{|\b(?:gh\s+(?:pr|issue|api)|token|secret|auth|permission|author)\b"
        ),
        "hypothesis": (
            "Assume an untrusted PR, malicious branch/filename, missing input, or dirty worktree hits this "
            "workflow/hook/security gate. Trace whether shell quoting, `${{ ... }}` interpolation, default-branch "
            "fallbacks, or author/head-SHA checks can be bypassed."
        ),
        "two_hop_pull": (
            "Inspect every workflow, hook installer, or CLI caller invoking this gate outside the diff and verify "
            "fail-closed exit codes on missing or malformed inputs."
        ),
    },
    {
        "id": "test_harness_honesty",
        "title": "Test Harness Honesty & Negative Calibration",
        "scope": "test_or_harness",
        "path_patterns": (),
        "token_re": re.compile(
            r"\b(?:unittest\.mock|MagicMock|monkeypatch|simulator|emulator)\b|\bpatch\s*\("
        ),
        "hypothesis": (
            "Assume the System Under Test is broken in the exact way this diff's tests claim to guard. Trace "
            "whether any mock, fixture, or simulator silently clamps/normalizes illegal inputs, omits governing "
            "constraints (signals, latency, races, quotas), or lacks a negative calibration test proving failure."
        ),
        "two_hop_pull": (
            "Inspect the real production callee signatures and error types being mocked/simulated outside the diff "
            "to confirm parity with production failure modes."
        ),
    },
)


_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def _is_link_or_junction_path(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        st = os.lstat(path)
        attrs = getattr(st, "st_file_attributes", 0)
        return bool(attrs & 0x0400)
    except OSError:
        return True


def _path_has_link_or_junction(root: Path, rel_posix: str) -> bool:
    cur = root
    for part in rel_posix.split("/"):
        if not part:
            continue
        cur = cur / part
        if _is_link_or_junction_path(cur):
            return True
    return False


def _matches_skip_dirs(rel_posix: str, skip_dirs: Sequence[str]) -> bool:
    if not skip_dirs:
        return False
    parts = [p for p in rel_posix.replace("\\", "/").split("/") if p and p != "."]
    parent_parts = parts[:-1]
    single_names: Set[str] = set()
    multi_prefixes: List[str] = []
    for raw in skip_dirs:
        norm_parts = [p for p in str(raw).replace("\\", "/").split("/") if p and p != "."]
        if not norm_parts:
            continue
        if len(norm_parts) == 1:
            single_names.add(norm_parts[0])
        else:
            multi_prefixes.append("/".join(norm_parts))
    if any(p in single_names for p in parent_parts):
        return True
    norm = "/".join(parts)
    for pref in multi_prefixes:
        if norm == pref or norm.startswith(f"{pref}/"):
            return True
    return False


def _extract_added_lines_by_file(diff_text: str) -> Dict[str, List[str]]:
    """Parse canonical unified diff text (`diff.noprefix=false`) with hunk-count tracking into `{rel: [added_lines]}`."""
    by_file: Dict[str, List[str]] = {}
    cur_file: Optional[str] = None
    old_rem = 0
    new_rem = 0
    raw_lines = diff_text.split("\n")
    if raw_lines and raw_lines[-1] == "":
        raw_lines = raw_lines[:-1]
    for raw_line in raw_lines:
        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
        if old_rem > 0 or new_rem > 0:
            if line.startswith("\\ No newline at end of file"):
                continue
            if line.startswith("+"):
                if cur_file is not None:
                    by_file[cur_file].append(line[1:])
                new_rem = max(0, new_rem - 1)
                continue
            if line.startswith("-"):
                old_rem = max(0, old_rem - 1)
                continue
            if line.startswith(" "):
                old_rem = max(0, old_rem - 1)
                new_rem = max(0, new_rem - 1)
                continue
            # Unexpected non-hunk line (e.g. truncated/binary diff); reset hunk state cleanly
            old_rem = 0
            new_rem = 0

        if line.startswith("diff --git "):
            cur_file = None
            continue
        if line.startswith("+++ "):
            target = line[4:].strip()
            if target == "/dev/null":
                cur_file = None
            else:
                if target.startswith("b/"):
                    target = target[2:]
                cur_file = target.replace("\\", "/")
                by_file.setdefault(cur_file, [])
            continue
        hm = _HUNK_HEADER_RE.match(line)
        if hm:
            old_rem = int(hm.group(2)) if hm.group(2) is not None else 1
            new_rem = int(hm.group(4)) if hm.group(4) is not None else 1
    return by_file


def _collect_working_tree_name_status(root: Path, merge_base_sha: str) -> List[str]:
    """Collect repo-relative paths modified/added/deleted between ``merge_base_sha`` and working tree."""
    try:
        proc = subprocess.run(
            build_canonical_git_diff_cmd(root, ["--name-status", "-z", merge_base_sha]),
            capture_output=True,
            check=False,
            timeout=15.0,
        )
    except subprocess.TimeoutExpired as exc:
        raise ValueError(f"[ColdAuditBriefGitError] git diff --name-status timed out after {exc.timeout}s") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or b"").decode("utf-8", errors="replace").strip()
        raise ValueError(f"[ColdAuditBriefGitError] git diff --name-status failed ({proc.returncode}): {detail}")
    tokens = [tok.decode("utf-8", errors="replace") for tok in proc.stdout.split(b"\x00") if tok]
    rels: List[str] = []
    idx = 0
    while idx < len(tokens):
        status = tokens[idx]
        idx += 1
        if status.startswith(("R", "C")):
            if idx + 1 < len(tokens):
                rels.append(tokens[idx].replace("\\", "/"))
                rels.append(tokens[idx + 1].replace("\\", "/"))
                idx += 2
            else:
                break
        else:
            if idx < len(tokens):
                rels.append(tokens[idx].replace("\\", "/"))
                idx += 1
            else:
                break
    return rels


def _collect_brief_diff_payload(
    root: Path,
    cfg: ProjectConfig,
    *,
    merge_base_sha: str,
    git_head_sha: str,
    allow_dirty: bool,
    exclude_relpaths: Sequence[str] = (),
) -> Tuple[List[str], Dict[str, List[str]]]:
    """Collect changed relative paths and added lines across commit range (+ working tree when allow_dirty)."""
    excl = {p.replace("\\", "/") for p in exclude_relpaths}
    diff_entries = collect_diff_name_status(
        root,
        merge_base_sha,
        git_head_sha,
        exclude_relpaths=exclude_relpaths,
    )
    changed_set: Set[str] = {
        new_p for _st, _old_p, new_p in diff_entries if new_p not in excl
    }
    if allow_dirty:
        for rel in _collect_working_tree_name_status(root, merge_base_sha):
            if rel and rel not in excl:
                changed_set.add(rel)

    diff_spec = merge_base_sha if allow_dirty else f"{merge_base_sha}..{git_head_sha}"
    try:
        proc = subprocess.run(
            build_canonical_git_diff_cmd(root, ["-U0", diff_spec]),
            capture_output=True,
            check=False,
            timeout=15.0,
        )
    except subprocess.TimeoutExpired as exc:
        raise ValueError(f"[ColdAuditBriefGitError] git diff timed out after {exc.timeout}s") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or b"").decode("utf-8", errors="replace").strip()
        raise ValueError(f"[ColdAuditBriefGitError] git diff failed ({proc.returncode}): {detail}")

    added_by_file = _extract_added_lines_by_file(proc.stdout.decode("utf-8", errors="replace"))
    for rel in list(added_by_file.keys()):
        if rel in excl:
            del added_by_file[rel]
        else:
            changed_set.add(rel)

    if allow_dirty:
        try:
            untracked_proc = subprocess.run(
                ["git", "-C", str(root), "ls-files", "--others", "--exclude-standard", "-z"],
                capture_output=True,
                check=False,
                timeout=15.0,
            )
        except subprocess.TimeoutExpired as exc:
            raise ValueError(f"[ColdAuditBriefGitError] git ls-files timed out after {exc.timeout}s") from exc
        if untracked_proc.returncode != 0:
            detail = (untracked_proc.stderr or untracked_proc.stdout or b"").decode("utf-8", errors="replace").strip()
            raise ValueError(f"[ColdAuditBriefGitError] git ls-files failed ({untracked_proc.returncode}): {detail}")
        resolved_root = root.resolve()
        for raw_rel in untracked_proc.stdout.split(b"\x00"):
            if not raw_rel:
                continue
            rel = raw_rel.decode("utf-8", errors="replace").strip().replace("\\", "/")
            if not rel or rel in excl or _matches_skip_dirs(rel, cfg.rule0.skip_dirs):
                continue
            if _path_has_link_or_junction(root, rel):
                continue
            fp = root / rel
            try:
                rfp = fp.resolve()
            except OSError:
                continue
            if not rfp.is_relative_to(resolved_root) or not rfp.is_file():
                continue
            changed_set.add(rel)
            try:
                st = rfp.stat()
                if st.st_size > _MAX_UNTRACKED_BRIEF_BYTES:
                    continue
                with rfp.open("rb") as fh:
                    raw_bytes = fh.read(_MAX_UNTRACKED_BRIEF_BYTES + 1)
            except OSError:
                continue
            if len(raw_bytes) > _MAX_UNTRACKED_BRIEF_BYTES or b"\x00" in raw_bytes[:4096]:
                continue
            added_by_file.setdefault(rel, []).extend(
                raw_bytes.decode("utf-8", errors="replace").splitlines()
            )

    return sorted(changed_set), added_by_file


def _match_risk_surfaces(
    changed_files: Sequence[str],
    added_by_file: Mapping[str, Sequence[str]],
    test_dirs: Sequence[str],
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Derive deterministic, symptom-seeded attack hypotheses and 2-hop pull directives from diff content."""
    matched_hypotheses: List[Dict[str, Any]] = []
    two_hop_targets: List[str] = []

    for spec in _COLD_AUDIT_RISK_SURFACES:
        scope = spec["scope"]
        token_re: Pattern[str] = spec["token_re"]
        path_patterns: Tuple[str, ...] = spec["path_patterns"]
        matched_files: List[str] = []
        matched_tokens: List[str] = []
        seen_toks: Set[str] = set()

        for rel in changed_files:
            rel_lower = rel.lower()
            is_doc = any(rel_lower.endswith(ext) for ext in _DOC_FILE_SUFFIXES)
            if is_doc:
                continue
            is_test = is_under_any_dir_prefix(rel, test_dirs) or (
                "/test_" in f"/{rel}" or rel.endswith("_test.py") or rel.startswith("tests/")
            )
            if scope == "non_test" and is_test:
                continue
            if scope == "test_or_harness" and not (
                is_test or "sim" in rel.lower() or "harness" in rel.lower() or "fixture" in rel.lower()
            ):
                continue

            path_hit = any(matches_module_glob(rel, pat) for pat in path_patterns)
            file_tok_hit = False
            for line in added_by_file.get(rel, ()):
                for m in token_re.finditer(line):
                    file_tok_hit = True
                    tok = m.group(0).strip().rstrip("(")
                    if tok and tok not in seen_toks and len(matched_tokens) < 8:
                        seen_toks.add(tok)
                        matched_tokens.append(tok)
            if path_hit or file_tok_hit:
                matched_files.append(rel)

        if matched_files:
            matched_hypotheses.append(
                {
                    "surface_id": spec["id"],
                    "title": spec["title"],
                    "matched_files": sorted(set(matched_files)),
                    "matched_tokens": matched_tokens,
                    "hypothesis": spec["hypothesis"],
                    "two_hop_pull": spec["two_hop_pull"],
                }
            )
            two_hop_targets.append(f"[{spec['title']}] {spec['two_hop_pull']}")

    if not matched_hypotheses:
        matched_hypotheses.append(
            {
                "surface_id": "core_invariant_inversion",
                "title": "Core Invariant & Caller-Contract Inversion",
                "matched_files": list(changed_files),
                "matched_tokens": [],
                "hypothesis": (
                    "Assume this change silently violates a caller contract, edge-case input, or fail-closed "
                    "invariant in production. Trace backward from the worst plausible runtime failure to prove "
                    "how an input or state transition can break it."
                ),
                "two_hop_pull": (
                    "Inspect direct callers, callees, and shared data contracts touched by the changed symbols "
                    "outside the diff hunk."
                ),
            }
        )
        two_hop_targets.append(
            "[Core Invariant & Caller-Contract Inversion] Inspect direct callers, callees, and shared data "
            "contracts touched by the changed symbols outside the diff hunk."
        )

    return matched_hypotheses, two_hop_targets


def render_cold_audit_brief_markdown(brief: Mapping[str, Any]) -> str:
    """Render a ready-to-use Presumption-of-Guilt Cold-Audit subagent prompt in Markdown."""
    lines: List[str] = [
        "# Zero-Context Adversarial Cold-Audit Brief (Failure-Inversion Mode)",
        "",
        f"- **Base Ref:** `{brief['base_ref']}` (merge-base `{str(brief['merge_base_sha'])[:12]}`)",
        f"- **Target HEAD:** `{str(brief['git_head_sha'])[:12]}`"
        + (" *(includes working-tree changes)*" if brief.get("includes_working_tree") else ""),
        f"- **Changed Files ({len(brief['changed_files'])}):** "
        + (", ".join(f"`{p}`" for p in brief["changed_files"][:12]) if brief["changed_files"] else "_none_"),
    ]
    if len(brief["changed_files"]) > 12:
        lines.append(f"  *(+ {len(brief['changed_files']) - 12} more file(s))*")
    if brief.get("domain_probes_path"):
        lines.append(f"- **Domain Probes Checklist:** `{brief['domain_probes_path']}` (read before auditing)")
    if brief.get("has_spec_dir"):
        lines.append(
            "- **SDID Invariants:** run `sdid spec --repo-root . --context-for <changed_files>` before auditing"
        )

    lines.extend(
        [
            "",
            "## Mandate — Presume a Latent P0/P1 Exists",
            "Do **not** scan the diff passively looking for style nits. Assume **at least one production-breaking "
            "`P0`/`P1` defect is hiding in this change or its cross-module seams**. Work backward from each failure "
            "hypothesis below to construct a concrete break trace.",
            "",
            "## Diff-Tailored Attack Hypotheses",
        ]
    )
    for idx, hyp in enumerate(brief["attack_hypotheses"], start=1):
        files_str = ", ".join(f"`{f}`" for f in hyp["matched_files"][:6])
        if len(hyp["matched_files"]) > 6:
            files_str += f", *(+{len(hyp['matched_files']) - 6} more)*"
        tok_str = (
            f" | signals: {', '.join(f'`{t}`' for t in hyp['matched_tokens'][:6])}"
            if hyp.get("matched_tokens")
            else ""
        )
        lines.append(f"{idx}. **{hyp['title']}** ({files_str}{tok_str})")
        lines.append(f"   - **Attack:** {hyp['hypothesis']}")
        lines.append(f"   - **2-Hop Pull:** {hyp['two_hop_pull']}")

    lines.extend(
        [
            "",
            "## Proof-of-Breakage & Anti-Hallucination Output Contract",
            "1. **Report exact counts:** `P0=<n>, P1=<n>, P2=<n>`.",
            "2. **Every `P0`/`P1` MUST include an exact causal execution trace:** "
            "`Trigger -> File:Line A -> Cross-Boundary Propagation -> File:Line B -> Observable Failure`. "
            "Reject speculative *'could potentially'* claims without a verified code path.",
            "3. **Anti-Hallucination Release Valve (`P0=0, P1=0`):** You are explicitly allowed and rewarded to "
            "return `P0=0, P1=0` **only** if you include a **Disproved Attack Hypotheses** table listing every "
            "hypothesis above you attempted to break and the exact `file:line` mechanism that defeats it.",
        ]
    )
    return "\n".join(lines) + "\n"


def build_cold_audit_brief(
    repo_root: Path,
    *,
    base_ref: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
    allow_dirty: bool = False,
    output_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Assemble a deterministic, diff-tailored Failure-Inversion Cold-Audit Brief."""
    root = Path(repo_root).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Target repository root does not exist: {root}")
    cfg = config if config is not None else load_config(root)

    rel_out = resolve_repo_confined_relpath(root, output_path) if output_path is not None else None
    excl = (rel_out,) if rel_out is not None else ()
    dirty_entries = inspect_working_tree_dirty_entries(
        root,
        ignore_untracked_relpaths=excl,
        ignore_untracked_skip_dirs=cfg.rule0.skip_dirs,
    )
    if dirty_entries and not allow_dirty:
        raise ValueError(
            f"[ColdAuditBriefDirtyTree] Working tree is dirty ({', '.join(dirty_entries[:5])}); "
            "commit changes first or pass --allow-dirty"
        )

    git_head_sha = resolve_head_sha(root)
    eff_base_ref = resolve_effective_base_ref(root, cfg, base_ref)
    merge_base_sha, mb_err = resolve_merge_base_sha(root, eff_base_ref)
    if mb_err is not None or merge_base_sha is None:
        raise ValueError(f"[ColdAuditBriefBaseRef] {mb_err or f'Unable to resolve merge-base for {eff_base_ref!r}'}")

    changed_files, added_by_file = _collect_brief_diff_payload(
        root,
        cfg,
        merge_base_sha=merge_base_sha.lower(),
        git_head_sha=git_head_sha.lower(),
        allow_dirty=allow_dirty,
        exclude_relpaths=excl,
    )
    hypotheses, two_hop_targets = _match_risk_surfaces(
        changed_files,
        added_by_file,
        cfg.test_audit.test_dirs,
    )
    probes_rel = cfg.rule0.domain_probes_doc
    probes_path = probes_rel if probes_rel and (root / probes_rel).is_file() else None
    has_spec_dir = (root / cfg.spec.spec_dir).is_dir()

    brief: Dict[str, Any] = {
        "schema_version": "1.0",
        "mode": "failure_inversion_zero_context",
        "base_ref": eff_base_ref,
        "merge_base_sha": merge_base_sha.lower(),
        "git_head_sha": git_head_sha.lower(),
        "includes_working_tree": bool(allow_dirty and dirty_entries),
        "changed_files": changed_files,
        "risk_surfaces": [h["surface_id"] for h in hypotheses],
        "attack_hypotheses": hypotheses,
        "two_hop_pull_targets": two_hop_targets,
        "domain_probes_path": probes_path,
        "has_spec_dir": has_spec_dir,
        "output_contract": {
            "require_causal_trace_for_p0_p1": True,
            "require_disproved_hypotheses_for_clean_pass": True,
            "trace_format": "Trigger -> File:Line A -> Cross-Boundary Propagation -> File:Line B -> Observable Failure",
        },
    }
    brief["prompt_markdown"] = render_cold_audit_brief_markdown(brief)
    return brief
