"""Validation and lineage checks for optional `DEC-*.md` tradeoff, envelope, and lineage metadata (`DEC-019`).

Pure Python standard library; depends only on `rule0._spec_yaml`.
"""

from __future__ import annotations

import math
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union

from rule0._spec_yaml import (
    SpecGuardError,
    collect_field,
    require_nonempty_str,
    require_str_list,
    resolve_inside_root,
)

VALID_ALTERNATIVE_STATUSES: frozenset[str] = frozenset(
    {
        "selected",
        "rejected",
        "deferred",
        "superseded",
    }
)

VALID_ALTERNATIVE_KEYS: frozenset[str] = frozenset(
    {
        "option",
        "status",
        "tradeoffs",
        "rejected_reason",
    }
)

NON_EMPIRICAL_EVIDENCE_PREFIXES: Tuple[str, ...] = (
    "datasheet:",
    "estimate:",
    "assumption:",
)

_ENVELOPE_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
_DEC_ID_RE = re.compile(r"^DEC-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*$")
_ISSUE_OR_PR_REF_RE = re.compile(r"^(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?#?([1-9][0-9]*)$")
_TICKET_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*-[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*$")
_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")


def validate_decision_evidence_refs(
    *,
    did: str,
    rel: str,
    status: str,
    evidence_refs: Sequence[str],
    repo_root: Any,
    ledger_outcomes: Optional[Mapping[str, Set[str]]],
    errors: List[str],
) -> None:
    """Validate `DEC-*.md` evidence_refs prefixes, file existence, ledger outcomes, and accepted-status backing."""
    cited_ledger_runs: List[str] = []
    concrete_ref_count = 0
    for ref in evidence_refs:
        if ref.startswith("run:"):
            concrete_ref_count += 1
            run_id = ref[len("run:") :].strip()
            if not run_id:
                errors.append(f"[Decisions] {rel}: empty run_id in evidence_ref {ref!r}")
                continue
            cited_ledger_runs.append(run_id)
            if ledger_outcomes is not None and run_id not in ledger_outcomes:
                errors.append(f"[Decisions] {rel}: evidence_ref {ref!r} (run_id={run_id!r}) not found in ledger(s)")
        elif ref.startswith("pr:"):
            concrete_ref_count += 1
            val = ref[len("pr:") :].strip()
            if not _ISSUE_OR_PR_REF_RE.match(val):
                errors.append(
                    f"[Decisions] {rel}: invalid pr evidence_ref {ref!r} (expected positive integer or owner/repo#N)"
                )
        elif ref.startswith("issue:"):
            concrete_ref_count += 1
            val = ref[len("issue:") :].strip()
            if not (_ISSUE_OR_PR_REF_RE.match(val) or _TICKET_KEY_RE.match(val)):
                errors.append(
                    f"[Decisions] {rel}: invalid issue evidence_ref {ref!r} "
                    "(expected positive integer, owner/repo#N, or ticket key like ENG-142 / bd-a1b2)"
                )
        elif ref.startswith("commit:"):
            concrete_ref_count += 1
            sha = ref[len("commit:") :].strip()
            if not _COMMIT_SHA_RE.match(sha):
                errors.append(f"[Decisions] {rel}: invalid commit evidence_ref {ref!r} (expected 7-40 hex chars)")
        elif ref.startswith(("doc:", "test:", "audit:")):
            concrete_ref_count += 1
            prefix, rel_target = ref.split(":", 1)
            rel_target = rel_target.strip()
            if not rel_target:
                errors.append(f"[Decisions] {rel}: empty path in {prefix} evidence_ref {ref!r}")
                continue
            try:
                resolved = resolve_inside_root(rel_target, repo_root, field=f"evidence_refs[{prefix}]", source=rel)
            except SpecGuardError as exc:
                errors.append(f"[Decisions] {exc}")
                continue
            if not resolved.is_file():
                errors.append(f"[Decisions] {rel}: {prefix} evidence_ref {ref!r} does not exist on disk")
        elif ref.startswith(NON_EMPIRICAL_EVIDENCE_PREFIXES):
            prefix, raw_val = ref.split(":", 1)
            if not raw_val.strip():
                errors.append(f"[Decisions] {rel}: empty reference in {prefix} evidence_ref {ref!r}")
        else:
            # Bare unprefixed reference defaults to a ledger run_id for backwards compatibility
            concrete_ref_count += 1
            cited_ledger_runs.append(ref)
            if ledger_outcomes is not None and ref not in ledger_outcomes:
                errors.append(f"[Decisions] {rel}: evidence_ref {ref!r} not found in ledger run_ids")

    if status == "accepted" and evidence_refs and concrete_ref_count == 0:
        errors.append(
            f"[Decisions] {rel}: accepted decision {did!r} cannot rely solely on non-empirical evidence_refs "
            "(include at least one run:, test:, doc:, audit:, pr:, issue:, or commit: reference)"
        )

    # Semantic outcome check: an accepted decision citing ledger runs cannot rely solely on rejected_dead_end runs
    if status == "accepted" and ledger_outcomes is not None and cited_ledger_runs:
        present_runs = [rid for rid in cited_ledger_runs if rid in ledger_outcomes]
        if present_runs and all(
            ledger_outcomes[rid] and ledger_outcomes[rid] <= {"rejected_dead_end"} for rid in present_runs
        ):
            errors.append(
                f"[Decisions] {rel}: accepted decision {did!r} cites only rejected_dead_end ledger run(s): {present_runs}"
            )


def _validate_alternatives_considered(
    fm: Mapping[str, Any],
    *,
    rel: str,
    errors: List[str],
) -> List[Dict[str, str]]:
    if "alternatives_considered" not in fm or fm["alternatives_considered"] is None:
        return []
    raw_alts = fm["alternatives_considered"]
    if not isinstance(raw_alts, list):
        errors.append(f"[Decisions] {rel}: Field 'alternatives_considered' must be a list of objects")
        return []

    parsed_alts: List[Dict[str, str]] = []
    seen_options: Set[str] = set()
    for idx, raw_alt in enumerate(raw_alts):
        alt_src = f"{rel}:alternatives_considered[{idx}]"
        if not isinstance(raw_alt, dict):
            errors.append(f"[Decisions] {alt_src}: entry must be a mapping object")
            continue
        unknown = sorted(set(raw_alt.keys()) - VALID_ALTERNATIVE_KEYS)
        if unknown:
            errors.append(f"[Decisions] {alt_src}: unknown key(s) {unknown}")
            continue

        if "option" not in raw_alt:
            errors.append(f"[Decisions] {alt_src}: missing required field 'option'")
            ok_opt, option = False, ""
        else:
            ok_opt, option = collect_field(
                require_nonempty_str, raw_alt["option"], field="option", source=alt_src, errors=errors, prefix="[Decisions]", default=""
            )
        if ok_opt and option in seen_options:
            errors.append(f"[Decisions] {alt_src}: duplicate alternative option {option!r}")
            ok_opt = False
        elif ok_opt:
            seen_options.add(option)

        if "status" not in raw_alt:
            errors.append(f"[Decisions] {alt_src}: missing required field 'status'")
            ok_st, status = False, ""
        else:
            ok_st, status = collect_field(
                require_nonempty_str, raw_alt["status"], field="status", source=alt_src, errors=errors, prefix="[Decisions]", default=""
            )
            if ok_st and status not in VALID_ALTERNATIVE_STATUSES:
                errors.append(
                    f"[Decisions] {alt_src}: invalid status {status!r}; allowed={sorted(VALID_ALTERNATIVE_STATUSES)}"
                )
                ok_st = False

        if "tradeoffs" not in raw_alt:
            errors.append(f"[Decisions] {alt_src}: missing required field 'tradeoffs'")
            ok_tr, tradeoffs = False, ""
        else:
            ok_tr, tradeoffs = collect_field(
                require_nonempty_str, raw_alt["tradeoffs"], field="tradeoffs", source=alt_src, errors=errors, prefix="[Decisions]", default=""
            )

        rejected_reason: str | None = None
        ok_rr = True
        if "rejected_reason" in raw_alt and raw_alt["rejected_reason"] is not None:
            ok_rr, rejected_reason = collect_field(
                require_nonempty_str,
                raw_alt["rejected_reason"],
                field="rejected_reason",
                source=alt_src,
                errors=errors,
                prefix="[Decisions]",
            )
        elif ok_st and status == "rejected":
            errors.append(f"[Decisions] {alt_src}: status 'rejected' requires non-empty 'rejected_reason'")
            ok_rr = False

        if all([ok_opt, ok_st, ok_tr, ok_rr]):
            item: Dict[str, str] = {
                "option": option,
                "status": status,
                "tradeoffs": tradeoffs,
            }
            if rejected_reason is not None:
                item["rejected_reason"] = rejected_reason
            parsed_alts.append(item)

    return parsed_alts


def _validate_operating_envelope(
    fm: Mapping[str, Any],
    *,
    rel: str,
    errors: List[str],
) -> Dict[str, Union[int, float, str]] | None:
    if "operating_envelope" not in fm or fm["operating_envelope"] is None:
        return None
    raw_env = fm["operating_envelope"]
    if not isinstance(raw_env, dict):
        errors.append(f"[Decisions] {rel}: Field 'operating_envelope' must be a flat key/value mapping")
        return None
    if not raw_env:
        errors.append(f"[Decisions] {rel}: Field 'operating_envelope' must be non-empty when provided")
        return None

    out: Dict[str, Union[int, float, str]] = {}
    ok_all = True
    for raw_k in sorted(raw_env.keys()):
        if not isinstance(raw_k, str) or not _ENVELOPE_KEY_RE.match(raw_k.strip()):
            errors.append(f"[Decisions] {rel}: invalid operating_envelope key {raw_k!r}")
            ok_all = False
            continue
        k = raw_k.strip()
        v = raw_env[raw_k]
        if isinstance(v, bool) or v is None:
            errors.append(
                f"[Decisions] {rel}: operating_envelope[{k!r}] must be a finite number or non-empty string, got {v!r}"
            )
            ok_all = False
            continue
        if isinstance(v, int):
            out[k] = v
        elif isinstance(v, float):
            if not math.isfinite(v):
                errors.append(f"[Decisions] {rel}: operating_envelope[{k!r}] must be finite, got {v!r}")
                ok_all = False
                continue
            out[k] = v
        elif isinstance(v, str) and v.strip():
            out[k] = v.strip()
        else:
            errors.append(
                f"[Decisions] {rel}: operating_envelope[{k!r}] must be a finite number or non-empty string, got {v!r}"
            )
            ok_all = False
    return out if ok_all else None


def _validate_lineage_ref_list(
    fm: Mapping[str, Any],
    *,
    field: str,
    did: str,
    rel: str,
    errors: List[str],
) -> List[str] | None:
    if field not in fm or fm[field] is None:
        return None
    ok, refs = collect_field(
        require_str_list,
        fm[field],
        field=field,
        source=rel,
        allow_empty=True,
        errors=errors,
        prefix="[Decisions]",
        default=[],
    )
    if not ok:
        return None
    deduped: List[str] = []
    seen: Set[str] = set()
    valid = True
    for ref in refs:
        if not _DEC_ID_RE.match(ref):
            errors.append(f"[Decisions] {rel}: invalid decision ID {ref!r} in '{field}' (expected DEC-*)")
            valid = False
            continue
        if ref == did:
            errors.append(f"[CrossLink] {rel}: Decision {did!r} cannot reference itself in '{field}'")
            valid = False
            continue
        if ref not in seen:
            seen.add(ref)
            deduped.append(ref)
    if not valid or not deduped:
        return None
    return sorted(deduped)


def validate_decision_metadata(
    fm: Mapping[str, Any],
    *,
    did: str,
    rel: str,
    errors: List[str],
) -> Dict[str, Any]:
    """Validate optional `DEC-019` frontmatter keys (`alternatives_considered`, `operating_envelope`, `extends`, `supersedes`)."""
    meta: Dict[str, Any] = {}
    alts = _validate_alternatives_considered(fm, rel=rel, errors=errors)
    if alts:
        meta["alternatives_considered"] = alts
    envelope = _validate_operating_envelope(fm, rel=rel, errors=errors)
    if envelope is not None:
        meta["operating_envelope"] = envelope
    for field in ("extends", "supersedes"):
        refs = _validate_lineage_ref_list(fm, field=field, did=did, rel=rel, errors=errors)
        if refs is not None:
            meta[field] = refs
    return meta


def _find_lineage_cycles(
    decs: Mapping[str, Mapping[str, Any]],
    *,
    fields: Tuple[str, ...],
    label: str,
    errors: List[str],
) -> bool:
    state: Dict[str, int] = {}
    stack: List[str] = []
    found_cycle = False

    def _visit(node: str) -> None:
        nonlocal found_cycle
        st = state.get(node, 0)
        if st == 2:
            return
        if st == 1:
            start = stack.index(node)
            cycle = " -> ".join([*stack[start:], node])
            errors.append(f"[CrossLink] Cycle detected in decision lineage ({label}): {cycle}")
            found_cycle = True
            return
        state[node] = 1
        stack.append(node)
        dec = decs.get(node) or {}
        neighbors: List[str] = []
        for field in fields:
            for nxt in dec.get(field) or ():
                if nxt in decs and nxt not in neighbors:
                    neighbors.append(nxt)
        for nxt in sorted(neighbors):
            _visit(nxt)
        stack.pop()
        state[node] = 2

    for did in sorted(decs):
        if state.get(did, 0) == 0:
            _visit(did)
    return found_cycle


def validate_decision_lineage(
    decs: Mapping[str, Mapping[str, Any]],
    errors: List[str],
) -> None:
    """Validate `extends` / `supersedes` targets exist and form an acyclic lineage DAG."""
    for did, dec in sorted(decs.items()):
        for field in ("extends", "supersedes"):
            for target in dec.get(field) or ():
                if target not in decs:
                    errors.append(
                        f"[CrossLink] Decision {did!r} references unknown decision {target!r} in '{field}'"
                    )

    had_extends_cycle = _find_lineage_cycles(decs, fields=("extends",), label="extends", errors=errors)
    had_supersedes_cycle = _find_lineage_cycles(decs, fields=("supersedes",), label="supersedes", errors=errors)
    if not had_extends_cycle and not had_supersedes_cycle:
        _find_lineage_cycles(decs, fields=("extends", "supersedes"), label="extends/supersedes", errors=errors)


def render_decision_metadata_context_lines(dec: Mapping[str, Any]) -> List[str]:
    """Render optional `DEC-019` lineage, operating_envelope, and alternatives lines for `--context-for`."""
    lines: List[str] = []
    if dec.get("extends"):
        lines.append(f"  - extends: {', '.join(dec['extends'])}")
    if dec.get("supersedes"):
        lines.append(f"  - supersedes: {', '.join(dec['supersedes'])}")
    if dec.get("operating_envelope"):
        env_str = ", ".join(f"{k}={v}" for k, v in sorted(dec["operating_envelope"].items()))
        lines.append(f"  - operating_envelope: {env_str}")
    if dec.get("alternatives_considered"):
        lines.append("  - alternatives_considered:")
        for alt in dec["alternatives_considered"]:
            rr = f" — rejected: {alt['rejected_reason']}" if alt.get("rejected_reason") else ""
            lines.append(f"    - `{alt['option']}` (`{alt['status']}`): {alt['tradeoffs']}{rr}")
    return lines


def render_decision_lineage_and_alternatives_index_lines(
    decisions: Sequence[Mapping[str, Any]],
    md_cell_fn: Any,
) -> List[str]:
    """Render optional `SPEC_INDEX.md` sections for `DEC-019` lineage, envelopes, and alternatives."""
    lines: List[str] = []
    lineage_or_env_decs = [
        dec for dec in decisions if dec.get("extends") or dec.get("supersedes") or dec.get("operating_envelope")
    ]
    if lineage_or_env_decs:
        lines.extend(
            [
                "",
                "### Decision Lineage & Operating Envelopes",
                "",
                "| Decision ID | Extends | Supersedes | Operating Envelope |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for dec in lineage_or_env_decs:
            env_str = (
                ", ".join(f"{k}={v}" for k, v in sorted(dec["operating_envelope"].items()))
                if dec.get("operating_envelope")
                else "-"
            )
            lines.append(
                f"| `{md_cell_fn(dec['id'])}` | "
                f"{md_cell_fn(', '.join(dec.get('extends') or ()) or '-')} | "
                f"{md_cell_fn(', '.join(dec.get('supersedes') or ()) or '-')} | "
                f"{md_cell_fn(env_str)} |"
            )

    alt_decs = [dec for dec in decisions if dec.get("alternatives_considered")]
    if alt_decs:
        lines.extend(
            [
                "",
                "### Decision Alternatives & Tradeoffs",
                "",
                "| Decision ID | Option | Status | Tradeoffs | Rejected Reason |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for dec in alt_decs:
            for alt in dec["alternatives_considered"]:
                lines.append(
                    f"| `{md_cell_fn(dec['id'])}` | {md_cell_fn(alt['option'])} | `{md_cell_fn(alt['status'])}` | "
                    f"{md_cell_fn(alt['tradeoffs'])} | {md_cell_fn(alt.get('rejected_reason') or '-')} |"
                )
    return lines
