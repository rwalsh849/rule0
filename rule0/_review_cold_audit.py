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
from pathlib import Path
import subprocess
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from rule0._review_pillars import SHA40_RE, is_under_any_dir_prefix, matches_module_glob
from rule0.config import ProjectConfig, build_canonical_git_diff_cmd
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
