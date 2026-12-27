"""Pure-stdlib schema validation, canonical SHA-256 hashing, and Markdown rendering for `rule0.review_pack` (`DEC-012`).

Provides:
  - Deterministic JSON Schema validation against `spec/schemas/review_receipt.schema.json`
    (with an embedded identical fallback schema so packaged wheels and consumer repositories
    without `rule0`'s own `spec/schemas/` tree still enforce 100% schema conformance).
  - Canonical `receipt_sha256` computation (`sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False`).
  - 30-second scannable Markdown PR Review Card rendering with embedded canonical JSON block.
  - Fail-closed extraction of canonical JSON receipts from `.json` or Markdown files (`--verify-receipt`).
"""

from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from rule0.config import safe_finite_float

RECEIPT_BEGIN_MARKER = "<!-- rule0-review-receipt:begin -->"
RECEIPT_END_MARKER = "<!-- rule0-review-receipt:end -->"
COLD_AUDIT_ATTESTATION_BEGIN_MARKER = "<!-- rule0-cold-audit-attestation:begin -->"
COLD_AUDIT_ATTESTATION_END_MARKER = "<!-- rule0-cold-audit-attestation:end -->"
PR_COMMENT_MAX_CHARS = 60_000

_RECEIPT_BEGIN_LINE_RE = re.compile(rf"^[ \t]*{re.escape(RECEIPT_BEGIN_MARKER)}[ \t]*$", re.MULTILINE)
_RECEIPT_END_LINE_RE = re.compile(rf"^[ \t]*{re.escape(RECEIPT_END_MARKER)}[ \t]*$", re.MULTILINE)
_ATTESTATION_BEGIN_LINE_RE = re.compile(
    rf"^[ \t]*{re.escape(COLD_AUDIT_ATTESTATION_BEGIN_MARKER)}[ \t]*$", re.MULTILINE
)
_ATTESTATION_END_LINE_RE = re.compile(
    rf"^[ \t]*{re.escape(COLD_AUDIT_ATTESTATION_END_MARKER)}[ \t]*$", re.MULTILINE
)
_DETAILS_BLOCK_RE = re.compile(r"\n*<details>.*?</details>\s*$", re.DOTALL)

_ATTENTION_HOTSPOT_KINDS: Tuple[str, ...] = (
    "rule0_ok_exemption",
    "accepted_spec_amendment",
    "anti_spec_or_reopen_trigger_edit",
    "hazard_touch",
    "test_deleted",
    "test_skipped",
    "test_assertion_weakened",
    "untested_code_diff",
    "mock_target",
    "security_or_hook_boundary",
    "ci_or_release_workflow",
    "decision_co_amendment_check",
)

FALLBACK_REVIEW_RECEIPT_SCHEMA: Dict[str, Any] = {
    "title": "Commit-Bound 3-Pillar PR Review Receipt (review_receipt)",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema_version",
        "git_head_sha",
        "base_ref",
        "merge_base_sha",
        "diff_sha256",
        "risk_tier",
        "risk_reasons",
        "attention_hotspots",
        "pillar_design",
        "pillar_testing",
        "pillar_evaluation",
        "receipt_sha256",
    ],
    "properties": {
        "schema_version": {"type": "string", "enum": ["1.0"]},
        "git_head_sha": {"type": "string", "pattern": "^[0-9a-f]{40}$"},
        "base_ref": {"type": "string", "minLength": 1},
        "merge_base_sha": {"type": "string", "pattern": "^[0-9a-f]{40}$"},
        "diff_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        "risk_tier": {"type": "integer", "enum": [0, 1, 2]},
        "risk_reasons": {"type": "array", "items": {"type": "string", "minLength": 1}},
        "attention_hotspots": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["kind", "path", "detail"],
                "properties": {
                    "kind": {"type": "string", "enum": list(_ATTENTION_HOTSPOT_KINDS)},
                    "path": {"type": "string", "minLength": 1},
                    "line": {"type": ["integer", "null"], "minimum": 1},
                    "symbol": {"type": ["string", "null"]},
                    "detail": {"type": "string", "minLength": 1},
                },
            },
        },
        "pillar_design": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "ok",
                "workflow_mode",
                "lineage",
                "boundaries",
                "api_drift",
                "tamper_alerts",
                "index_hygiene",
                "violations",
            ],
            "properties": {
                "ok": {"type": "boolean"},
                "workflow_mode": {"type": "string", "enum": ["iterative", "spec_first"]},
                "lineage": {"type": "array", "items": {"type": "object"}},
                "boundaries": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": [
                        "ok",
                        "graph_import_violations",
                        "module_coverage_violations",
                        "polyglot_root_violations",
                    ],
                    "properties": {
                        "ok": {"type": "boolean"},
                        "graph_import_violations": {"type": "array", "items": {"type": "string"}},
                        "module_coverage_violations": {"type": "array", "items": {"type": "string"}},
                        "polyglot_root_violations": {"type": "array", "items": {"type": "string"}},
                    },
                },
                "api_drift": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["ok", "changed_symbols", "changed_schemas", "no_spec_change_ack", "violations"],
                    "properties": {
                        "ok": {"type": "boolean"},
                        "changed_symbols": {"type": "array", "items": {"type": "string"}},
                        "changed_schemas": {"type": "array", "items": {"type": "string"}},
                        "no_spec_change_ack": {"type": "boolean"},
                        "violations": {"type": "array", "items": {"type": "string"}},
                    },
                },
                "tamper_alerts": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["amended_accepted_specs", "anti_spec_or_trigger_edits", "touched_hazards"],
                    "properties": {
                        "amended_accepted_specs": {"type": "array", "items": {"type": "string"}},
                        "anti_spec_or_trigger_edits": {"type": "array", "items": {"type": "string"}},
                        "touched_hazards": {"type": "array", "items": {"type": "string"}},
                    },
                },
                "index_hygiene": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["ok", "index_fresh", "pending_fragments", "violations"],
                    "properties": {
                        "ok": {"type": "boolean"},
                        "index_fresh": {"type": "boolean"},
                        "pending_fragments": {"type": "array", "items": {"type": "string"}},
                        "violations": {"type": "array", "items": {"type": "string"}},
                    },
                },
                "external_contracts": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["ok", "lock_path", "verified_contracts", "violations"],
                    "properties": {
                        "ok": {"type": "boolean"},
                        "lock_path": {"type": ["string", "null"]},
                        "verified_contracts": {"type": "integer", "minimum": 0},
                        "violations": {"type": "array", "items": {"type": "string"}},
                    },
                },
                "co_amendment_prompts": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": [
                            "decision_id",
                            "decision_path",
                            "untouched_capabilities",
                            "untouched_companion_refs",
                            "message",
                        ],
                        "properties": {
                            "decision_id": {"type": "string", "minLength": 1},
                            "decision_path": {"type": "string", "minLength": 1},
                            "untouched_capabilities": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "additionalProperties": False,
                                    "required": ["id", "path"],
                                    "properties": {
                                        "id": {"type": "string", "minLength": 1},
                                        "path": {"type": "string", "minLength": 1},
                                    },
                                },
                            },
                            "untouched_companion_refs": {
                                "type": "array",
                                "items": {"type": "string", "minLength": 1},
                            },
                            "message": {"type": "string", "minLength": 1},
                        },
                    },
                },
                "violations": {"type": "array", "items": {"type": "string"}},
            },
        },
        "pillar_testing": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "ok",
                "verified_test_nodes",
                "negative_test_nodes",
                "added_rule0_ok_count",
                "deleted_or_skipped_tests",
                "mock_targets",
                "static_audit",
                "mutation_audit",
                "violations",
            ],
            "properties": {
                "ok": {"type": "boolean"},
                "verified_test_nodes": {"type": "array", "items": {"type": "string"}},
                "negative_test_nodes": {"type": "array", "items": {"type": "string"}},
                "added_rule0_ok_count": {"type": "integer", "minimum": 0},
                "deleted_or_skipped_tests": {"type": "array", "items": {"type": "string"}},
                "mock_targets": {"type": "array", "items": {"type": "string"}},
                "static_audit": {"type": ["object", "null"]},
                "mutation_audit": {"type": ["object", "null"]},
                "violations": {"type": "array", "items": {"type": "string"}},
            },
        },
        "pillar_evaluation": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "applicable",
                "ok",
                "status",
                "baseline_run_id",
                "candidate_run_id",
                "split_audit_status",
                "env_world_sha256_match",
                "git_dirty",
                "layer_diffs",
                "violations",
            ],
            "properties": {
                "applicable": {"type": "boolean"},
                "ok": {"type": "boolean"},
                "status": {
                    "type": "string",
                    "enum": [
                        "NOT_APPLICABLE",
                        "MATCH",
                        "ENV_DRIFT",
                        "ENV_PROVENANCE_MISSING",
                        "ENV_PROVENANCE_INVALID",
                    ],
                },
                "baseline_run_id": {"type": ["string", "null"]},
                "candidate_run_id": {"type": ["string", "null"]},
                "split_audit_status": {
                    "type": "string",
                    "enum": ["NOT_APPLICABLE", "CLEAN", "MISSING", "FAILED"],
                },
                "env_world_sha256_match": {"type": ["boolean", "null"]},
                "git_dirty": {"type": ["boolean", "null"]},
                "layer_diffs": {"type": ["object", "null"]},
                "violations": {"type": "array", "items": {"type": "string"}},
            },
        },
        "cold_audit": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "policy",
                "triggered",
                "triggers",
                "added_prod_loc",
                "new_prod_modules",
                "attestation",
                "ok",
                "status",
                "violations",
            ],
            "properties": {
                "policy": {"type": "string", "enum": ["off", "advise", "enforce"]},
                "triggered": {"type": "boolean"},
                "triggers": {"type": "array", "items": {"type": "string"}},
                "added_prod_loc": {"type": "integer", "minimum": 0},
                "new_prod_modules": {"type": "array", "items": {"type": "string"}},
                "attestation": {
                    "type": ["object", "null"],
                    "additionalProperties": False,
                    "required": [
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
                    ],
                    "properties": {
                        "schema_version": {"type": "string", "const": "1.0"},
                        "git_head_sha": {"type": "string", "pattern": "^[0-9a-f]{40}$"},
                        "base_ref": {"type": "string", "minLength": 1},
                        "merge_base_sha": {"type": "string", "pattern": "^[0-9a-f]{40}$"},
                        "diff_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                        "findings_p0": {"type": "integer", "minimum": 0},
                        "findings_p1": {"type": "integer", "minimum": 0},
                        "auditor_mode": {"type": "string", "minLength": 1},
                        "notes": {"type": "string"},
                        "attestation_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                    },
                },
                "ok": {"type": "boolean"},
                "status": {
                    "type": "string",
                    "enum": [
                        "NOT_APPLICABLE",
                        "NOT_TRIGGERED",
                        "ADVISED",
                        "PASSED",
                        "MISSING_ATTESTATION",
                        "INVALID_ATTESTATION",
                        "PLUGIN_ERROR",
                    ],
                },
                "violations": {"type": "array", "items": {"type": "string"}},
            },
        },
        "receipt_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    },
}

_TIER_BADGES: Dict[int, str] = {
    0: "🟢 Tier 0 (Fast-Track / Internal)",
    1: "🟡 Tier 1 (Contract / Spec Delta)",
    2: "🔴 Tier 2 (Deep Human Audit Required)",
}


def _reject_non_finite_constant(const_str: str) -> Any:
    raise ValueError(f"Non-finite JSON constant forbidden in review receipt: {const_str!r}")


def load_review_receipt_schema() -> Dict[str, Any]:
    """Load `spec/schemas/review_receipt.schema.json` from checkout when available, else fallback dict."""
    checkout_schema = Path(__file__).resolve().parent.parent / "spec" / "schemas" / "review_receipt.schema.json"
    if checkout_schema.is_file():
        raw = checkout_schema.read_text(encoding="utf-8")
        loaded = json.loads(raw, parse_constant=_reject_non_finite_constant)
        if isinstance(loaded, dict):
            return loaded
    return FALLBACK_REVIEW_RECEIPT_SCHEMA


def _matches_json_type(val: Any, expected: str) -> bool:
    if expected == "null":
        return val is None
    if expected == "boolean":
        return isinstance(val, bool)
    if expected == "integer":
        return isinstance(val, int) and not isinstance(val, bool)
    if expected == "number":
        return safe_finite_float(val) is not None
    if expected == "string":
        return isinstance(val, str)
    if expected == "array":
        return isinstance(val, list)
    if expected == "object":
        return isinstance(val, dict)
    return False


def _validate_node_against_schema(
    value: Any,
    schema: Mapping[str, Any],
    path_label: str,
    errors: List[str],
) -> None:
    if isinstance(value, float) and not math.isfinite(value):
        errors.append(f"[ReceiptSchema] '{path_label}' contains non-finite float {value!r}")
        return

    expected_type = schema.get("type")
    if expected_type is not None:
        allowed_types = expected_type if isinstance(expected_type, list) else [expected_type]
        if not any(_matches_json_type(value, str(t)) for t in allowed_types):
            errors.append(
                f"[ReceiptSchema] '{path_label}' expected type {allowed_types}, got {type(value).__name__}"
            )
            return

    if "const" in schema:
        const_val = schema["const"]
        if type(value) is not type(const_val) or value != const_val:
            errors.append(f"[ReceiptSchema] '{path_label}' value {value!r} != const {const_val!r}")

    enum_vals = schema.get("enum")
    if isinstance(enum_vals, list) and value not in enum_vals:
        errors.append(f"[ReceiptSchema] '{path_label}' value {value!r} not in enum {enum_vals}")

    if isinstance(value, str):
        min_len = schema.get("minLength")
        if isinstance(min_len, int) and len(value) < min_len:
            errors.append(f"[ReceiptSchema] '{path_label}' length {len(value)} < minLength {min_len}")
        pattern = schema.get("pattern")
        if isinstance(pattern, str) and not re.match(pattern, value):
            errors.append(f"[ReceiptSchema] '{path_label}' value {value!r} does not match pattern {pattern!r}")

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        minimum = schema.get("minimum")
        if isinstance(minimum, (int, float)) and value < minimum:
            errors.append(f"[ReceiptSchema] '{path_label}' value {value!r} < minimum {minimum}")

    if isinstance(value, dict):
        props = schema.get("properties")
        props_dict = props if isinstance(props, Mapping) else {}
        required = schema.get("required")
        if isinstance(required, list):
            for req_key in required:
                if req_key not in value:
                    errors.append(f"[ReceiptSchema] '{path_label}' missing required key {req_key!r}")
        if schema.get("additionalProperties") is False:
            unknown = sorted(set(value.keys()) - set(props_dict.keys()))
            if unknown:
                errors.append(f"[ReceiptSchema] '{path_label}' has disallowed additional key(s) {unknown}")
        for k, v in value.items():
            sub_schema = props_dict.get(k)
            child_label = f"{path_label}.{k}" if path_label != "$" else f"$.{k}"
            if isinstance(sub_schema, Mapping):
                _validate_node_against_schema(v, sub_schema, child_label, errors)
            else:
                _check_finite_recursive(v, child_label, errors)
    elif isinstance(value, list):
        item_schema = schema.get("items")
        if isinstance(item_schema, Mapping):
            for idx, item in enumerate(value):
                _validate_node_against_schema(item, item_schema, f"{path_label}[{idx}]", errors)
        else:
            for idx, item in enumerate(value):
                _check_finite_recursive(item, f"{path_label}[{idx}]", errors)


def _check_finite_recursive(value: Any, path_label: str, errors: List[str]) -> None:
    if isinstance(value, float) and not math.isfinite(value):
        errors.append(f"[ReceiptSchema] '{path_label}' contains non-finite float {value!r}")
    elif isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                errors.append(f"[ReceiptSchema] '{path_label}' contains non-string dict key {k!r}")
            _check_finite_recursive(v, f"{path_label}.{k}", errors)
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _check_finite_recursive(item, f"{path_label}[{idx}]", errors)


def validate_review_receipt_schema(
    receipt: Any,
    *,
    schema: Optional[Mapping[str, Any]] = None,
) -> List[str]:
    """Validate ``receipt`` strictly against `spec/schemas/review_receipt.schema.json`."""
    eff_schema = schema if schema is not None else load_review_receipt_schema()
    errors: List[str] = []
    _validate_node_against_schema(receipt, eff_schema, "$", errors)
    return errors


def compute_receipt_sha256(receipt: Mapping[str, Any]) -> str:
    """Compute canonical JSON SHA-256 over ``receipt`` excluding ``receipt_sha256``."""
    payload = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _extract_fenced_json_block(block: str) -> str:
    lines = block.strip().splitlines()
    if lines and lines[0].strip().startswith("```"):
        lines = lines[1:]
    if lines and lines[-1].strip() == "```":
        lines = lines[:-1]
    return "\n".join(lines).strip()


def extract_receipt_payload_from_text(raw_text: str, *, source: str = "<receipt>") -> Dict[str, Any]:
    """Extract and parse a review receipt JSON object from raw JSON or Markdown with embedded receipt markers.

    Markers are matched strictly on standalone lines (ignoring inline/backticked prose mentions, `#303`).
    """
    normalized = raw_text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    stripped = normalized.strip()
    if not stripped:
        raise ValueError(f"[ReceiptParseError] Empty receipt file: {source}")

    begin_matches = list(_RECEIPT_BEGIN_LINE_RE.finditer(normalized))
    end_matches = list(_RECEIPT_END_LINE_RE.finditer(normalized))
    begin_count = len(begin_matches)
    end_count = len(end_matches)

    if begin_count > 0 or end_count > 0:
        if begin_count != 1 or end_count != 1:
            raise ValueError(
                f"[ReceiptParseError] {source}: expected exactly one {RECEIPT_BEGIN_MARKER!r} and "
                f"one {RECEIPT_END_MARKER!r} block (found begin={begin_count}, end={end_count})"
            )
        start_idx = begin_matches[0].end()
        end_idx = end_matches[0].start()
        if end_idx <= start_idx:
            raise ValueError(f"[ReceiptParseError] {source}: receipt end marker precedes begin marker")
        json_blob = _extract_fenced_json_block(normalized[start_idx:end_idx])
    elif stripped.startswith("{"):
        json_blob = stripped
    else:
        raise ValueError(
            f"[ReceiptParseError] {source}: file is neither a JSON object nor a Markdown receipt containing "
            f"{RECEIPT_BEGIN_MARKER}"
        )

    try:
        parsed = json.loads(json_blob, parse_constant=_reject_non_finite_constant)
    except json.JSONDecodeError as exc:
        raise ValueError(f"[ReceiptParseError] {source}: invalid JSON: {exc}") from exc

    if not isinstance(parsed, dict):
        raise ValueError(f"[ReceiptParseError] {source}: expected JSON object, got {type(parsed).__name__}")
    return parsed


def extract_cold_audit_attestation_from_text(
    raw_text: str,
    *,
    source: str = "<pr_body>",
) -> Optional[Dict[str, Any]]:
    """Extract a cold-audit attestation dict from a standalone attestation block (`#300`) or embedded receipt."""
    normalized = raw_text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    att_begins = list(_ATTESTATION_BEGIN_LINE_RE.finditer(normalized))
    att_ends = list(_ATTESTATION_END_LINE_RE.finditer(normalized))
    if att_begins or att_ends:
        if len(att_begins) != 1 or len(att_ends) != 1:
            raise ValueError(
                f"[ColdAuditParseError] {source}: expected exactly one {COLD_AUDIT_ATTESTATION_BEGIN_MARKER!r} "
                f"and one {COLD_AUDIT_ATTESTATION_END_MARKER!r} block "
                f"(found begin={len(att_begins)}, end={len(att_ends)})"
            )
        start_idx = att_begins[0].end()
        end_idx = att_ends[0].start()
        if end_idx <= start_idx:
            raise ValueError(f"[ColdAuditParseError] {source}: attestation end marker precedes begin marker")
        json_blob = _extract_fenced_json_block(normalized[start_idx:end_idx])
        try:
            parsed = json.loads(json_blob, parse_constant=_reject_non_finite_constant)
        except json.JSONDecodeError as exc:
            raise ValueError(f"[ColdAuditParseError] {source}: invalid attestation JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError(
                f"[ColdAuditParseError] {source}: expected JSON object, got {type(parsed).__name__}"
            )
        return parsed

    if _RECEIPT_BEGIN_LINE_RE.search(normalized):
        receipt = extract_receipt_payload_from_text(normalized, source=source)
        cold = receipt.get("cold_audit")
        if isinstance(cold, dict) and isinstance(cold.get("attestation"), dict):
            return dict(cold["attestation"])
    return None


def render_pr_comment_card(
    live_receipt_md: str,
    *,
    marker: str = "<!-- rule0-review-pack-card -->",
    max_chars: int = PR_COMMENT_MAX_CHARS,
) -> str:
    """Render sticky PR comment body guarded against GitHub's 65,536-char limit (`#300`).

    When the full card exceeds ``max_chars``, omits the embedded ``<details>`` raw JSON block
    while keeping the full human-readable review card and pointing to ``$GITHUB_STEP_SUMMARY``.
    """
    if isinstance(max_chars, bool) or not isinstance(max_chars, int) or max_chars < 1:
        raise ValueError(f"max_chars must be a positive integer, got {max_chars!r}")
    full = f"{marker}\n{live_receipt_md}"
    if len(full) <= max_chars:
        return full
    compact_body = _DETAILS_BLOCK_RE.sub("", live_receipt_md).rstrip()
    note = (
        "\n\n> **Note (`#300`):** Full canonical receipt JSON omitted from this PR comment to stay "
        "within GitHub's 65,536-character limit. See the complete commit-bound JSON receipt in "
        "the GitHub Actions Job Summary (`$GITHUB_STEP_SUMMARY`).\n"
    )
    compact = f"{marker}\n{compact_body}{note}"
    if len(compact) <= max_chars:
        return compact
    trunc_suffix = "\n\n_(Truncated to fit GitHub's comment size limit; see `$GITHUB_STEP_SUMMARY` for full card.)_\n"
    budget = max(0, max_chars - len(trunc_suffix))
    return compact[:budget].rstrip() + trunc_suffix


def _md_escape(val: Any) -> str:
    return str(val).replace("|", "\\|").replace("\n", " ").strip()


def _render_violations_block(violations: Sequence[str]) -> List[str]:
    if not violations:
        return []
    out = ["", "**Violations:**"]
    for v in violations:
        out.append(f"- `{_md_escape(v)}`")
    return out


def render_review_receipt_markdown(receipt: Mapping[str, Any]) -> str:
    """Render a 30-second scannable Markdown PR Review Card with embedded commit-bound JSON receipt."""
    tier = int(receipt["risk_tier"])
    badge = _TIER_BADGES.get(tier, f"Tier {tier}")
    head_sha = str(receipt["git_head_sha"])
    base_ref = str(receipt["base_ref"])
    mb_sha = str(receipt["merge_base_sha"])
    diff_sha = str(receipt["diff_sha256"])
    rec_sha = str(receipt["receipt_sha256"])

    p1 = receipt["pillar_design"]
    p2 = receipt["pillar_testing"]
    p3 = receipt["pillar_evaluation"]
    hotspots: Sequence[Mapping[str, Any]] = receipt["attention_hotspots"]

    p1_status = "PASS" if p1["ok"] else "FAIL"
    p2_status = "PASS" if p2["ok"] else "FAIL"
    p3_status = "N/A" if not p3["applicable"] else ("PASS" if p3["ok"] else f"FAIL ({p3['status']})")

    lines: List[str] = [
        f"# PR Review Receipt — {badge}",
        "",
        f"- **HEAD Commit:** `{head_sha}` (merge-base `{mb_sha[:12]}` against `{base_ref}`)",
        f"- **Diff SHA-256:** `{diff_sha}`",
        f"- **Receipt SHA-256:** `{rec_sha}`",
        "- **Risk Routing Rationale:**",
    ]
    for reason in receipt["risk_reasons"]:
        lines.append(f"  - {_md_escape(reason)}")

    lines.extend(
        [
            "",
            f"## Attention Hotspots ({len(hotspots)})",
            "",
        ]
    )
    if not hotspots:
        lines.append("_0 high-risk hotspots detected across `<merge-base>..HEAD`._")
    else:
        lines.extend(
            [
                "| Kind | Location | Symbol | Detail |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for hs in hotspots:
            loc = f"{hs['path']}:{hs['line']}" if hs.get("line") is not None else str(hs["path"])
            sym = f"`{_md_escape(hs['symbol'])}`" if hs.get("symbol") else "-"
            lines.append(
                f"| `{_md_escape(hs['kind'])}` | `{_md_escape(loc)}` | {sym} | {_md_escape(hs['detail'])} |"
            )

    lines.extend(
        [
            "",
            "## 3-Pillar Proof Summary",
            "",
            "| Pillar | Status | Key Mechanical Signals |",
            "| :--- | :--- | :--- |",
            (
                f"| **1. Proof of Design (SDID)** | **{p1_status}** | "
                f"mode=`{p1['workflow_mode']}`, boundaries=`{'OK' if p1['boundaries']['ok'] else 'FAIL'}`, "
                f"api_drift=`{'OK' if p1['api_drift']['ok'] else 'FAIL'}` "
                f"({len(p1['api_drift']['changed_symbols'])} symbol(s), {len(p1['api_drift']['changed_schemas'])} schema(s)), "
                f"index_fresh=`{p1['index_hygiene']['index_fresh']}`"
                + (
                    f", external_contracts=`{'OK' if p1['external_contracts']['ok'] else 'FAIL'}` "
                    f"({p1['external_contracts']['verified_contracts']} lock(s))"
                    if isinstance(p1.get("external_contracts"), Mapping)
                    else ""
                )
                + (
                    f", co_amendment_prompts=`{len(p1['co_amendment_prompts'])}`"
                    if isinstance(p1.get("co_amendment_prompts"), list) and p1["co_amendment_prompts"]
                    else ""
                )
                + " |"
            ),
            (
                f"| **2. Proof of Testing** | **{p2_status}** | "
                f"`{len(p2['verified_test_nodes'])}` verified test node(s), "
                f"`{len(p2['negative_test_nodes'])}` negative test node(s), "
                f"`{p2['added_rule0_ok_count']}` added `# rule0-ok:`, "
                f"`{len(p2['deleted_or_skipped_tests'])}` deleted/skipped, "
                f"`{len(p2['mock_targets'])}` mock target(s) |"
            ),
            (
                f"| **3. Proof of Evaluation** | **{p3_status}** | "
                + (
                    "No experiment ledger comparison applicable (`NOT_APPLICABLE`)"
                    if not p3["applicable"]
                    else (
                        f"`{_md_escape(p3['baseline_run_id'])}` -> `{_md_escape(p3['candidate_run_id'])}`, "
                        f"world=`{p3['status']}`, split_audit=`{p3['split_audit_status']}`, "
                        f"git_dirty=`{p3['git_dirty']}`"
                    )
                )
                + " |"
            ),
        ]
    )

    # Pillar 1 section
    lines.extend(["", "### Pillar 1 — Proof of Design (SDID)", ""])
    tamper = p1["tamper_alerts"]
    if tamper["amended_accepted_specs"] or tamper["anti_spec_or_trigger_edits"] or tamper["touched_hazards"]:
        lines.append("**Tamper / Boundary Alerts:**")
        for item in tamper["amended_accepted_specs"]:
            lines.append(f"- Amended accepted spec: `{_md_escape(item)}`")
        for item in tamper["anti_spec_or_trigger_edits"]:
            lines.append(f"- Edited `anti_specs` / `reopen_triggers`: `{_md_escape(item)}`")
        for item in tamper["touched_hazards"]:
            lines.append(f"- Touched `HAZ-*` hazard: `{_md_escape(item)}`")
        lines.append("")

    lineage: Sequence[Mapping[str, Any]] = p1["lineage"]
    if lineage:
        lines.extend(
            [
                "| Node (`tier`) | Issues | Decisions -> Capabilities | Changed Modules | Verified Tests (+ / -) |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for row in lineage:
            nid_lbl = f"`{_md_escape(row.get('node_id', '-'))}` (`{_md_escape(row.get('tier', '-'))}`)"
            issues_lbl = ", ".join(f"#{i}" if str(i).isdigit() else str(i) for i in (row.get("source_issues") or ())) or "-"
            decs_lbl = ", ".join(row.get("decisions") or ()) or "-"
            caps_lbl = ", ".join(row.get("capabilities") or ()) or "-"
            mods_lbl = ", ".join(f"`{m}`" for m in (row.get("changed_modules") or ())) or "-"
            pos_n = len(row.get("verification_tests") or ())
            neg_n = len(row.get("negative_verification_tests") or ())
            lines.append(
                f"| {nid_lbl} | {_md_escape(issues_lbl)} | `{_md_escape(decs_lbl)}` -> `{_md_escape(caps_lbl)}` | "
                f"{_md_escape(mods_lbl)} | `{pos_n}` pos / `{neg_n}` neg |"
            )
    else:
        lines.append("_No governed module or SDID node lineage changes in diff._")
    ext_contracts = p1.get("external_contracts")
    if isinstance(ext_contracts, Mapping):
        ec_status = "OK" if ext_contracts.get("ok") else "FAIL"
        ec_lock = f" (`{_md_escape(ext_contracts['lock_path'])}`)" if ext_contracts.get("lock_path") else ""
        lines.append(
            f"- **External Contract Locks:** `{ec_status}` "
            f"({int(ext_contracts.get('verified_contracts') or 0)} verified contract(s)){ec_lock}"
        )
    co_prompts = p1.get("co_amendment_prompts")
    if isinstance(co_prompts, list) and co_prompts:
        lines.extend(["", "**Decision Co-Amendment Prompts (Advisory):**"])
        for prompt in co_prompts:
            if not isinstance(prompt, Mapping):
                continue
            dec_id = _md_escape(prompt.get("decision_id", "-"))
            msg = _md_escape(prompt.get("message", ""))
            lines.append(f"- `{dec_id}`: {msg}")
    lines.extend(_render_violations_block(p1["violations"]))

    # Pillar 2 section
    lines.extend(["", "### Pillar 2 — Proof of Testing", ""])
    lines.append(
        f"- **AST-Verified Positive Test Nodes (`{len(p2['verified_test_nodes'])}`):** "
        + (
            ", ".join(f"`{t}`" for t in p2["verified_test_nodes"][:8])
            + (f" (+{len(p2['verified_test_nodes']) - 8} more)" if len(p2["verified_test_nodes"]) > 8 else "")
            if p2["verified_test_nodes"]
            else "none"
        )
    )
    lines.append(
        f"- **AST-Verified Negative Test Nodes (`{len(p2['negative_test_nodes'])}`):** "
        + (
            ", ".join(f"`{t}`" for t in p2["negative_test_nodes"][:8])
            + (f" (+{len(p2['negative_test_nodes']) - 8} more)" if len(p2["negative_test_nodes"]) > 8 else "")
            if p2["negative_test_nodes"]
            else "none"
        )
    )
    static_aud = p2.get("static_audit")
    if isinstance(static_aud, Mapping):
        lines.append(
            f"- **Static Quality Audit (`DEC-013`):** `{'PASS' if static_aud.get('ok') else 'FAIL'}` "
            f"(no_assertion=`{static_aud.get('no_assertion_count', 0)}`, "
            f"mock_tautology=`{static_aud.get('mock_tautology_count', 0)}`, "
            f"assertion_weakened=`{static_aud.get('assertion_weakened_count', 0)}`)"
        )
    mut_aud = p2.get("mutation_audit")
    if isinstance(mut_aud, Mapping):
        lines.append(f"- **Diff Micro-Mutation (`DEC-014`):** {_md_escape(mut_aud.get('summary_line', ''))}")
    lines.extend(_render_violations_block(p2["violations"]))

    # Pillar 3 section
    lines.extend(["", "### Pillar 3 — Proof of Evaluation", ""])
    if not p3["applicable"]:
        lines.append("- **Status:** `NOT_APPLICABLE` (no benchmark/ledger run comparison requested).")
    else:
        lines.append(
            f"- **Comparison:** `{p3['baseline_run_id']}` -> `{p3['candidate_run_id']}` "
            f"(`status={p3['status']}`, `split_audit={p3['split_audit_status']}`, "
            f"`env_world_sha256_match={p3['env_world_sha256_match']}`, `git_dirty={p3['git_dirty']}`)"
        )
        layer_diffs = p3.get("layer_diffs")
        if isinstance(layer_diffs, Mapping):
            caps_match = (layer_diffs.get("capabilities") or {}).get("match")
            arts_match = (layer_diffs.get("artifacts") or {}).get("match")
            code_match = (layer_diffs.get("runtime_code") or {}).get("match")
            lines.append(
                f"- **4-Layer Ablation Parity (`DEC-011`):** "
                f"capabilities_match=`{caps_match}`, artifacts_match=`{arts_match}`, runtime_code_match=`{code_match}`"
            )
    lines.extend(_render_violations_block(p3["violations"]))

    cold_aud = receipt.get("cold_audit")
    if isinstance(cold_aud, Mapping):
        lines.extend(["", "### Pre-Merge Diff-Scoped Cold Audit (`#289`)", ""])
        trig_txt = ", ".join(f"`{_md_escape(t)}`" for t in (cold_aud.get("triggers") or ())) or "none"
        lines.append(
            f"- **Policy / Status:** `{cold_aud.get('policy')}` / `{cold_aud.get('status')}` "
            f"(ok=`{cold_aud.get('ok')}`, added_prod_loc=`{cold_aud.get('added_prod_loc', 0)}`)"
        )
        lines.append(f"- **Triggers:** {trig_txt}")
        att = cold_aud.get("attestation")
        if isinstance(att, Mapping):
            lines.append(
                f"- **Attestation:** `head={str(att.get('git_head_sha', ''))[:12]}`, "
                f"`p0={att.get('findings_p0')}`, `p1={att.get('findings_p1')}`, "
                f"`mode={_md_escape(att.get('auditor_mode', ''))}`"
            )
        elif cold_aud.get("status") == "ADVISED":
            lines.append(
                "- **Action Recommended:** Run Mode B in `skills/looking-for-trouble/SKILL.md` "
                "(diff-scoped zero-context review) and seal via `rule0 review-pack --record-cold-audit <path>`."
            )
        lines.extend(_render_violations_block(cold_aud.get("violations") or ()))

    # Embedded canonical receipt footer
    canonical_pretty = json.dumps(receipt, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False)
    lines.extend(
        [
            "",
            "<details>",
            "<summary>Commit-Bound Canonical Receipt JSON (verify via <code>rule0 review-pack --verify-receipt</code>)</summary>",
            "",
            RECEIPT_BEGIN_MARKER,
            "```json",
            canonical_pretty,
            "```",
            RECEIPT_END_MARKER,
            "",
            "</details>",
            "",
        ]
    )
    return "\n".join(lines)
