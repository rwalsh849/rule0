"""Fail-closed Spec-Driven Iterative Development (SDID) validator and deterministic index compiler.

Pure Python standard library (`>= 3.12`) enforcing the 5-layer clean-room `spec/` architecture
plus optional Layer 6 Hazard / FMEA registries:
  1. `spec/architecture/system_graph.json` (acyclic DAG, tier allowlist, forbidden dependencies)
  2. `spec/schemas/*.schema.json` (finite JSON Schema objects with title, type, properties)
  3. `spec/capabilities/CAP-*.md` (YAML-subset frontmatter, required H2 sections, path-safe refs)
  4. `spec/decisions/DEC-*.md` (evidence_refs, reopen_triggers, anti_specs, ledger verification)
  5. `spec/contracts/` + deterministic compiled `spec/spec_graph.json` and `spec/SPEC_INDEX.md`
  6. `spec/hazards/HAZ-*.md` *(optional)* (severity/status FMEA invariants, `--hazards`, `--context-for`)
"""

from __future__ import annotations

import argparse
import glob as globlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

sys.dont_write_bytecode = True

if __package__ in (None, ""):
    _THIS_DIR = str(Path(__file__).resolve().parent)
    _THIS_ROOT = str(Path(__file__).resolve().parent.parent)
    # Remove script directory so modules like `rule0/queue.py` cannot shadow stdlib `queue`.
    sys.path[:] = [p for p in sys.path if p and str(Path(p).resolve()) != _THIS_DIR]
    if _THIS_ROOT not in sys.path:
        sys.path.insert(0, _THIS_ROOT)

from rule0._spec_analysis import (
    HAZARD_SEVERITY_ORDER as _HAZARD_SEVERITY_ORDER,
    audit_accepted_spec_amendments_impl,
    audit_spec_api_drift_impl,
    audit_spec_first_diff_impl,
    audit_spec_graph_imports_impl,
    audit_spec_module_coverage_impl,
    audit_unmapped_source_roots_impl,
    build_spec_context_from_validated,
    group_hazards_by_node as _group_hazards_by_node,
    match_module_glob,
    render_compiled_index,
    render_context_markdown,
    render_hazards_markdown,
)
from rule0._spec_brownfield import (
    handle_scaffold_missing_caps_cli,
    scaffold_missing_caps_impl,
    validate_brownfield_spec_ratchet,
)
from rule0._spec_parity import (
    parity_disk_cache_session,
    validate_optional_test_field,
    validate_verification_test_refs,
)
from rule0._spec_pending import (
    check_no_pending_fragments_impl,
    compute_pending_diff_sha256,
    compute_spec_diff_sha256,
    defrag_pending_fragments_impl,
    elicit_decision_impl,
    render_elicit_decision_markdown,
    validate_pending_fragments_impl,
)
from rule0._spec_snapshot import (
    add_snapshot_args,
    compute_spec_tree_sha256,
    export_sdid_snapshot,
    handle_snapshot_cli,
    load_ledger_outcomes,
    parse_semver,
    validate_snapshot_args,
    validate_snapshot_ledger_if_present,
    verify_snapshot_ledger,
    verify_spec_version,
)
from rule0._spec_yaml import (
    ParsedMarkdownSpec,
    SpecGuardError,
    VALID_BLOCKING_FOR,
    VALID_OPEN_QUESTION_KEYS,
    collect_field as _collect_field,
    ensure_path_inside_root as _ensure_path_inside_root,
    load_json_object as _load_json_object,
    normalize_ref_list as _normalize_ref_list,
    parse_yaml_subset_frontmatter,
    require_nonempty_str as _require_nonempty_str,
    require_str_list as _require_str_list,
    resolve_inside_root,
    validate_blocking_for as _validate_blocking_for,
    validate_tracking_issue as _validate_tracking_issue,
)
from rule0.config import ProjectConfig, infer_friction_source, load_config, record_friction_event

VALID_TIERS: frozenset[str] = frozenset(
    {
        "core",
        "domain",
        "service",
        "adapter",
        "interface",
        "runtime",
        "infra",
        "data",
        "eval",
        "tooling",
    }
)

VALID_HAZARD_SEVERITIES: frozenset[str] = frozenset(
    {
        "critical",
        "high",
        "medium",
        "low",
    }
)

VALID_HAZARD_STATUSES: frozenset[str] = frozenset(
    {
        "mitigated",
        "accepted_risk",
        "open",
    }
)

_HAZARD_ID_RE = re.compile(r"^HAZ-[A-Z0-9]+(?:-[A-Z0-9]+)*$")

HAZ_REQUIRED_FRONTMATTER_KEYS: Tuple[str, ...] = (
    "id",
    "title",
    "severity",
    "status",
    "affected_nodes",
    "capabilities",
    "mitigated_by_decisions",
    "mitigating_contracts",
    "verification_tests",
    "reopen_triggers",
)

VALID_DECISION_STATUSES: frozenset[str] = frozenset(
    {
        "accepted",
        "provisional",
        "pending_decision",
        "superseded",
        "rejected",
    }
)


TYPED_EVIDENCE_PREFIXES: Tuple[str, ...] = (
    "run:",
    "pr:",
    "issue:",
    "commit:",
    "doc:",
    "test:",
    "audit:",
)

_ISSUE_OR_PR_REF_RE = re.compile(r"^(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?#?([1-9][0-9]*)$")
_TICKET_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*-[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*$")
_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")

CAP_REQUIRED_FRONTMATTER_KEYS: Tuple[str, ...] = (
    "id",
    "title",
    "status",
    "owner_node",
    "tier",
    "schemas",
    "decisions",
    "contracts",
    "source_issues",
    "source_prs",
)

CAP_REQUIRED_HEADINGS: Tuple[str, ...] = (
    "## Purpose & Behavior",
    "## Fail-Closed Invariants",
    "## Abstract Operator Affordances",
)

DEC_REQUIRED_FRONTMATTER_KEYS: Tuple[str, ...] = (
    "id",
    "title",
    "status",
    "evidence_refs",
    "reopen_triggers",
    "anti_specs",
    "capabilities",
    "source_issues",
    "source_prs",
)

DEC_REQUIRED_HEADINGS: Tuple[str, ...] = (
    "## Context & Evidence",
    "## Decision",
    "## Anti-Specs (Do Not Rebuild)",
)

NODE_REQUIRED_KEYS: Tuple[str, ...] = (
    "id",
    "name",
    "tier",
    "purpose",
    "depends_on",
    "forbidden_deps",
    "capabilities",
)


def _validate_system_graph(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    errors: List[str],
) -> Dict[str, Dict[str, Any]]:
    graph_file = spec_path / "architecture" / "system_graph.json"
    source = f"{spec_rel}/architecture/system_graph.json"
    try:
        resolved_graph, source = _ensure_path_inside_root(graph_file, repo_root, source=source)
    except SpecGuardError as exc:
        errors.append(f"[Architecture] {exc}")
        return {}
    if not resolved_graph.is_file():
        errors.append(f"[Architecture] Missing required file {source}")
        return {}

    try:
        payload = _load_json_object(resolved_graph, source=source)
    except SpecGuardError as exc:
        errors.append(f"[Architecture] {exc}")
        return {}

    if "spec_version" in payload and payload["spec_version"] is not None:
        raw_spec_ver = payload["spec_version"]
        if not isinstance(raw_spec_ver, str) or not raw_spec_ver.strip():
            errors.append(f"[Architecture] {source}: 'spec_version' must be a non-empty SemVer string")
        elif parse_semver(raw_spec_ver.strip()) is None:
            errors.append(
                f"[Architecture] {source}: 'spec_version' {raw_spec_ver.strip()!r} is not valid SemVer (expected X.Y.Z)"
            )

    nodes_raw = payload.get("nodes")
    if not isinstance(nodes_raw, list) or not nodes_raw:
        errors.append(f"[Architecture] {source}: 'nodes' must be a non-empty list")
        return {}

    nodes_by_id: Dict[str, Dict[str, Any]] = {}
    for idx, raw_node in enumerate(nodes_raw):
        node_src = f"{source}:nodes[{idx}]"
        if not isinstance(raw_node, dict):
            errors.append(f"[Architecture] {node_src}: node entry must be an object")
            continue
        missing = [k for k in NODE_REQUIRED_KEYS if k not in raw_node]
        if missing:
            errors.append(f"[Architecture] {node_src}: missing required keys {missing}")
            continue
        try:
            nid = _require_nonempty_str(raw_node["id"], field="id", source=node_src)
            name = _require_nonempty_str(raw_node["name"], field="name", source=node_src)
            tier = _require_nonempty_str(raw_node["tier"], field="tier", source=node_src)
            purpose = _require_nonempty_str(raw_node["purpose"], field="purpose", source=node_src)
            depends_on = _require_str_list(raw_node["depends_on"], field="depends_on", source=node_src)
            forbidden_deps = _require_str_list(raw_node["forbidden_deps"], field="forbidden_deps", source=node_src)
            capabilities = _require_str_list(raw_node["capabilities"], field="capabilities", source=node_src)
            module_globs = (
                _require_str_list(raw_node["module_globs"], field="module_globs", source=node_src)
                if "module_globs" in raw_node
                else []
            )
        except SpecGuardError as exc:
            errors.append(f"[Architecture] {exc}")
            continue

        if tier not in VALID_TIERS:
            errors.append(f"[Architecture] {node_src}: invalid tier {tier!r}; allowed={sorted(VALID_TIERS)}")
        if nid in nodes_by_id:
            errors.append(f"[Architecture] {source}: duplicate node id {nid!r}")
            continue

        node_entry: Dict[str, Any] = {
            "id": nid,
            "name": name,
            "tier": tier,
            "purpose": purpose,
            "depends_on": depends_on,
            "forbidden_deps": forbidden_deps,
            "capabilities": capabilities,
        }
        if module_globs:
            node_entry["module_globs"] = module_globs
        nodes_by_id[nid] = node_entry

    for nid, node in sorted(nodes_by_id.items()):
        for dep in node["depends_on"]:
            if dep == nid:
                errors.append(f"[Architecture] Node {nid!r} has self-dependency in depends_on")
            elif dep not in nodes_by_id:
                errors.append(f"[Architecture] Node {nid!r} depends_on unknown node {dep!r}")
        for fdep in node["forbidden_deps"]:
            if fdep == nid:
                errors.append(f"[Architecture] Node {nid!r} lists itself in forbidden_deps")
            elif fdep not in nodes_by_id:
                errors.append(f"[Architecture] Node {nid!r} forbidden_deps references unknown node {fdep!r}")
        overlap = sorted(set(node["depends_on"]) & set(node["forbidden_deps"]))
        if overlap:
            errors.append(f"[Architecture] Node {nid!r} both depends_on and forbids {overlap}")

    # Cycle detection (3-color DFS)
    state: Dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
    reported_cycles: Set[Tuple[str, ...]] = set()

    def _dfs_cycle(curr: str, stack: List[str]) -> None:
        state[curr] = 1
        stack.append(curr)
        for nxt in nodes_by_id[curr]["depends_on"]:
            if nxt not in nodes_by_id or nxt == curr:
                continue
            nxt_state = state.get(nxt, 0)
            if nxt_state == 1:
                cyc_start = stack.index(nxt)
                cyc = tuple(stack[cyc_start:] + [nxt])
                if cyc not in reported_cycles:
                    reported_cycles.add(cyc)
                    errors.append(f"[Architecture] Dependency cycle detected: {' -> '.join(cyc)}")
            elif nxt_state == 0:
                _dfs_cycle(nxt, stack)
        stack.pop()
        state[curr] = 2

    for nid in sorted(nodes_by_id):
        if state.get(nid, 0) == 0:
            _dfs_cycle(nid, [])

    # Transitive forbidden_deps check (only on reachable nodes; safe even if cycles exist)
    for nid, node in sorted(nodes_by_id.items()):
        forbidden_set = set(node["forbidden_deps"])
        if not forbidden_set:
            continue
        visited: Set[str] = set()
        queue: List[str] = [d for d in node["depends_on"] if d in nodes_by_id and d != nid]
        while queue:
            cur = queue.pop(0)
            if cur in visited:
                continue
            visited.add(cur)
            if cur in forbidden_set and cur not in node["depends_on"]:
                errors.append(f"[Architecture] Node {nid!r} transitively depends on forbidden node {cur!r}")
            for nxt in nodes_by_id[cur]["depends_on"]:
                if nxt in nodes_by_id and nxt not in visited and nxt != nid:
                    queue.append(nxt)

    return nodes_by_id


def _validate_schemas(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    errors: List[str],
) -> Dict[str, Dict[str, Any]]:
    schemas_dir = spec_path / "schemas"
    try:
        resolved_dir, _ = _ensure_path_inside_root(schemas_dir, repo_root, source=f"{spec_rel}/schemas")
    except SpecGuardError as exc:
        errors.append(f"[Schemas] {exc}")
        return {}
    if not resolved_dir.is_dir():
        errors.append(f"[Schemas] Missing directory {spec_rel}/schemas")
        return {}

    out: Dict[str, Dict[str, Any]] = {}
    for schema_file in sorted(resolved_dir.glob("*.schema.json")):
        try:
            resolved_schema, rel = _ensure_path_inside_root(
                schema_file, repo_root, source=f"{spec_rel}/schemas/{schema_file.name}"
            )
            obj = _load_json_object(resolved_schema, source=rel)
            title = _require_nonempty_str(obj.get("title"), field="title", source=rel)
            schema_type = _require_nonempty_str(obj.get("type"), field="type", source=rel)
            props = obj.get("properties")
            if not isinstance(props, dict):
                raise SpecGuardError(f"{rel}: Field 'properties' must be a JSON object")
        except SpecGuardError as exc:
            errors.append(f"[Schemas] {exc}")
            continue
        out[rel] = {
            "path": rel,
            "title": title,
            "type": schema_type,
            "properties": sorted(str(k) for k in props.keys()),
        }
    return out


def _validate_optional_verification_tests(
    fm: Mapping[str, Any],
    *,
    repo_root: Path,
    rel: str,
    prefix: str,
    errors: List[str],
) -> Optional[List[str]]:
    return validate_optional_test_field(
        fm, field="verification_tests", repo_root=repo_root, rel=rel, prefix=prefix, errors=errors
    )


def _validate_optional_negative_tests(
    fm: Mapping[str, Any],
    *,
    repo_root: Path,
    rel: str,
    prefix: str,
    errors: List[str],
) -> Optional[List[str]]:
    return validate_optional_test_field(
        fm,
        field="negative_verification_tests",
        repo_root=repo_root,
        rel=rel,
        prefix=prefix,
        errors=errors,
        require_node_id=True,
        require_negative_assertion=True,
    )


def _validate_capabilities(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    nodes_by_id: Mapping[str, Mapping[str, Any]],
    schemas_by_path: Mapping[str, Mapping[str, Any]],
    errors: List[str],
) -> Tuple[Dict[str, Dict[str, Any]], Set[str]]:
    cap_dir = spec_path / "capabilities"
    try:
        resolved_dir, _ = _ensure_path_inside_root(cap_dir, repo_root, source=f"{spec_rel}/capabilities")
    except SpecGuardError as exc:
        errors.append(f"[Capabilities] {exc}")
        return {}, set()
    if not resolved_dir.is_dir():
        errors.append(f"[Capabilities] Missing directory {spec_rel}/capabilities")
        return {}, set()

    root_res = repo_root.resolve()
    caps: Dict[str, Dict[str, Any]] = {}
    contracts: Set[str] = set()

    for cap_file in sorted(resolved_dir.glob("CAP-*.md")):
        try:
            resolved_cap, rel = _ensure_path_inside_root(
                cap_file, repo_root, source=f"{spec_rel}/capabilities/{cap_file.name}"
            )
            raw = resolved_cap.read_text(encoding="utf-8")
            parsed = parse_yaml_subset_frontmatter(raw, source=rel)
        except (OSError, UnicodeDecodeError, SpecGuardError) as exc:
            errors.append(f"[Capabilities] {exc}")
            continue

        fm = parsed.frontmatter
        missing_keys = [k for k in CAP_REQUIRED_FRONTMATTER_KEYS if k not in fm]
        if missing_keys:
            errors.append(f"[Capabilities] {rel}: missing required frontmatter keys {missing_keys}")
            continue

        ok_id, cid = _collect_field(_require_nonempty_str, fm["id"], field="id", source=rel, errors=errors, prefix="[Capabilities]", default="")
        ok_title, title = _collect_field(_require_nonempty_str, fm["title"], field="title", source=rel, errors=errors, prefix="[Capabilities]", default="")
        ok_status, status = _collect_field(_require_nonempty_str, fm["status"], field="status", source=rel, errors=errors, prefix="[Capabilities]", default="")
        ok_owner, owner_node = _collect_field(_require_nonempty_str, fm["owner_node"], field="owner_node", source=rel, errors=errors, prefix="[Capabilities]", default="")
        ok_tier, tier = _collect_field(_require_nonempty_str, fm["tier"], field="tier", source=rel, errors=errors, prefix="[Capabilities]", default="")
        ok_schemas, schema_refs = _collect_field(_require_str_list, fm["schemas"], field="schemas", source=rel, errors=errors, prefix="[Capabilities]", default=[])
        ok_decs, decision_refs = _collect_field(_require_str_list, fm["decisions"], field="decisions", source=rel, errors=errors, prefix="[Capabilities]", default=[])
        ok_contracts, contract_refs = _collect_field(_require_str_list, fm["contracts"], field="contracts", source=rel, errors=errors, prefix="[Capabilities]", default=[])
        ok_issues, source_issues = _collect_field(_normalize_ref_list, fm["source_issues"], field="source_issues", source=rel, errors=errors, prefix="[Capabilities]", default=[])
        ok_prs, source_prs = _collect_field(_normalize_ref_list, fm["source_prs"], field="source_prs", source=rel, errors=errors, prefix="[Capabilities]", default=[])
        if not all([ok_id, ok_title, ok_status, ok_owner, ok_tier, ok_schemas, ok_decs, ok_contracts, ok_issues, ok_prs]):
            for req_h in CAP_REQUIRED_HEADINGS:
                if req_h not in parsed.headings:
                    errors.append(f"[Capabilities] {rel}: missing required body heading {req_h!r}")
            continue

        if cid != cap_file.stem:
            errors.append(f"[Capabilities] {rel}: id {cid!r} must match filename stem {cap_file.stem!r}")
        if cid in caps:
            errors.append(f"[Capabilities] {rel}: duplicate capability id {cid!r}")
            continue
        if tier not in VALID_TIERS:
            errors.append(f"[Capabilities] {rel}: invalid tier {tier!r}; allowed={sorted(VALID_TIERS)}")
        if owner_node not in nodes_by_id:
            errors.append(f"[Capabilities] {rel}: unknown owner_node {owner_node!r}")

        norm_schemas: List[str] = []
        for s_ref in schema_refs:
            try:
                resolved = resolve_inside_root(s_ref, repo_root, field="schemas", source=rel)
            except SpecGuardError as exc:
                errors.append(f"[Capabilities] {exc}")
                continue
            s_rel = resolved.relative_to(root_res).as_posix()
            if not resolved.is_file():
                errors.append(f"[Capabilities] {rel}: referenced schema does not exist: {s_ref!r}")
            elif s_rel not in schemas_by_path:
                errors.append(f"[Capabilities] {rel}: schema {s_ref!r} is not a validated spec schema")
            norm_schemas.append(s_rel)

        norm_contracts: List[str] = []
        for c_ref in contract_refs:
            try:
                resolved = resolve_inside_root(c_ref, repo_root, field="contracts", source=rel)
            except SpecGuardError as exc:
                errors.append(f"[Capabilities] {exc}")
                continue
            c_rel = resolved.relative_to(root_res).as_posix()
            if not resolved.is_file():
                errors.append(f"[Capabilities] {rel}: referenced contract does not exist: {c_ref!r}")
            else:
                contracts.add(c_rel)
            norm_contracts.append(c_rel)

        for req_h in CAP_REQUIRED_HEADINGS:
            if req_h not in parsed.headings:
                errors.append(f"[Capabilities] {rel}: missing required body heading {req_h!r}")

        vtests = _validate_optional_verification_tests(
            fm, repo_root=repo_root, rel=rel, prefix="[Capabilities]", errors=errors
        )
        neg_vtests = _validate_optional_negative_tests(
            fm, repo_root=repo_root, rel=rel, prefix="[Capabilities]", errors=errors
        )

        cap_entry: Dict[str, Any] = {
            "id": cid,
            "path": rel,
            "title": title,
            "status": status,
            "owner_node": owner_node,
            "tier": tier,
            "schemas": sorted(set(norm_schemas)),
            "decisions": sorted(set(decision_refs)),
            "contracts": sorted(set(norm_contracts)),
            "source_issues": sorted(set(source_issues)),
            "source_prs": sorted(set(source_prs)),
        }
        if vtests is not None:
            cap_entry["verification_tests"] = vtests
        if neg_vtests is not None:
            cap_entry["negative_verification_tests"] = neg_vtests
        caps[cid] = cap_entry

    return caps, contracts


def _validate_decision_evidence_refs(
    *,
    did: str,
    rel: str,
    status: str,
    evidence_refs: Sequence[str],
    repo_root: Path,
    ledger_outcomes: Optional[Mapping[str, Set[str]]],
    errors: List[str],
) -> None:
    cited_ledger_runs: List[str] = []
    for ref in evidence_refs:
        if ref.startswith("run:"):
            run_id = ref[len("run:") :].strip()
            if not run_id:
                errors.append(f"[Decisions] {rel}: empty run_id in evidence_ref {ref!r}")
                continue
            cited_ledger_runs.append(run_id)
            if ledger_outcomes is not None and run_id not in ledger_outcomes:
                errors.append(f"[Decisions] {rel}: evidence_ref {ref!r} (run_id={run_id!r}) not found in ledger(s)")
        elif ref.startswith("pr:"):
            val = ref[len("pr:") :].strip()
            if not _ISSUE_OR_PR_REF_RE.match(val):
                errors.append(
                    f"[Decisions] {rel}: invalid pr evidence_ref {ref!r} (expected positive integer or owner/repo#N)"
                )
        elif ref.startswith("issue:"):
            val = ref[len("issue:") :].strip()
            if not (_ISSUE_OR_PR_REF_RE.match(val) or _TICKET_KEY_RE.match(val)):
                errors.append(
                    f"[Decisions] {rel}: invalid issue evidence_ref {ref!r} "
                    "(expected positive integer, owner/repo#N, or ticket key like ENG-142 / bd-a1b2)"
                )
        elif ref.startswith("commit:"):
            sha = ref[len("commit:") :].strip()
            if not _COMMIT_SHA_RE.match(sha):
                errors.append(f"[Decisions] {rel}: invalid commit evidence_ref {ref!r} (expected 7-40 hex chars)")
        elif ref.startswith(("doc:", "test:", "audit:")):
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
        else:
            # Bare unprefixed reference defaults to a ledger run_id for backwards compatibility
            cited_ledger_runs.append(ref)
            if ledger_outcomes is not None and ref not in ledger_outcomes:
                errors.append(f"[Decisions] {rel}: evidence_ref {ref!r} not found in ledger run_ids")

    # Semantic outcome check: an accepted decision citing ledger runs cannot rely solely on rejected_dead_end runs
    if status == "accepted" and ledger_outcomes is not None and cited_ledger_runs:
        present_runs = [rid for rid in cited_ledger_runs if rid in ledger_outcomes]
        if present_runs and all(
            ledger_outcomes[rid] and ledger_outcomes[rid] <= {"rejected_dead_end"} for rid in present_runs
        ):
            errors.append(
                f"[Decisions] {rel}: accepted decision {did!r} cites only rejected_dead_end ledger run(s): {present_runs}"
            )


def _validate_decision_pending_fields(
    fm: Mapping[str, Any],
    *,
    did: str,
    rel: str,
    status: str,
    errors: List[str],
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    extra: Dict[str, Any] = {}
    is_pending = status == "pending_decision"

    if is_pending or ("default_in_code" in fm and fm["default_in_code"] is not None):
        if "default_in_code" not in fm:
            errors.append(f"[Decisions] {rel}: pending_decision requires non-empty 'default_in_code'")
        else:
            ok, val = _collect_field(
                _require_nonempty_str, fm["default_in_code"], field="default_in_code", source=rel, errors=errors, prefix="[Decisions]"
            )
            if ok:
                extra["default_in_code"] = val

    if is_pending or ("blocking_for" in fm and fm["blocking_for"] is not None):
        if "blocking_for" not in fm:
            errors.append(
                f"[Decisions] {rel}: pending_decision requires 'blocking_for' in {sorted(VALID_BLOCKING_FOR)}"
            )
        else:
            ok, val = _collect_field(
                _validate_blocking_for, fm["blocking_for"], field="blocking_for", source=rel, errors=errors, prefix="[Decisions]"
            )
            if ok:
                extra["blocking_for"] = val

    if is_pending or ("options" in fm and fm["options"] is not None):
        if "options" not in fm:
            errors.append(f"[Decisions] {rel}: pending_decision requires non-empty 'options' list")
        else:
            ok, val = _collect_field(
                _require_str_list,
                fm["options"],
                field="options",
                source=rel,
                allow_empty=False,
                errors=errors,
                prefix="[Decisions]",
            )
            if ok:
                extra["options"] = val

    if "tracking_issue" in fm and fm["tracking_issue"] is not None:
        ok, val = _collect_field(
            _validate_tracking_issue, fm["tracking_issue"], field="tracking_issue", source=rel, errors=errors, prefix="[Decisions]"
        )
        if ok:
            extra["tracking_issue"] = val

    open_questions: List[Dict[str, Any]] = []
    if "open_questions" in fm:
        raw_oqs = fm["open_questions"]
        if not isinstance(raw_oqs, list):
            errors.append(f"[Decisions] {rel}: Field 'open_questions' must be a list of objects")
        else:
            seen_oq_ids: Set[str] = set()
            for idx, raw_oq in enumerate(raw_oqs):
                oq_src = f"{rel}:open_questions[{idx}]"
                if not isinstance(raw_oq, dict):
                    errors.append(f"[Decisions] {oq_src}: entry must be a mapping object")
                    continue
                unknown = sorted(set(raw_oq.keys()) - VALID_OPEN_QUESTION_KEYS)
                if unknown:
                    errors.append(f"[Decisions] {oq_src}: unknown key(s) {unknown}")
                    continue

                if "id" in raw_oq:
                    ok_id, oq_id = _collect_field(
                        _require_nonempty_str, raw_oq["id"], field="id", source=oq_src, errors=errors, prefix="[Decisions]", default=""
                    )
                else:
                    ok_id, oq_id = True, f"{did}-OQ{idx + 1}"
                if ok_id and oq_id in seen_oq_ids:
                    errors.append(f"[Decisions] {oq_src}: duplicate open_question id {oq_id!r}")
                    ok_id = False
                elif ok_id:
                    seen_oq_ids.add(oq_id)

                if "question" not in raw_oq:
                    errors.append(f"[Decisions] {oq_src}: missing required field 'question'")
                    ok_q, question = False, ""
                else:
                    ok_q, question = _collect_field(
                        _require_nonempty_str, raw_oq["question"], field="question", source=oq_src, errors=errors, prefix="[Decisions]", default=""
                    )

                if "default_in_code" not in raw_oq:
                    errors.append(f"[Decisions] {oq_src}: missing required field 'default_in_code'")
                    ok_def, default_in_code = False, ""
                else:
                    ok_def, default_in_code = _collect_field(
                        _require_nonempty_str,
                        raw_oq["default_in_code"],
                        field="default_in_code",
                        source=oq_src,
                        errors=errors,
                        prefix="[Decisions]",
                        default="",
                    )

                if "blocking_for" not in raw_oq:
                    errors.append(f"[Decisions] {oq_src}: missing required field 'blocking_for'")
                    ok_blk, blocking_for = False, ""
                else:
                    ok_blk, blocking_for = _collect_field(
                        _validate_blocking_for,
                        raw_oq["blocking_for"],
                        field="blocking_for",
                        source=oq_src,
                        errors=errors,
                        prefix="[Decisions]",
                        default="",
                    )

                if "options" not in raw_oq:
                    errors.append(f"[Decisions] {oq_src}: missing required field 'options'")
                    ok_opts, options = False, []
                else:
                    ok_opts, options = _collect_field(
                        _require_str_list,
                        raw_oq["options"],
                        field="options",
                        source=oq_src,
                        allow_empty=False,
                        errors=errors,
                        prefix="[Decisions]",
                        default=[],
                    )

                tracking_issue: Optional[str] = None
                ok_ti = True
                if "tracking_issue" in raw_oq and raw_oq["tracking_issue"] is not None:
                    ok_ti, tracking_issue = _collect_field(
                        _validate_tracking_issue,
                        raw_oq["tracking_issue"],
                        field="tracking_issue",
                        source=oq_src,
                        errors=errors,
                        prefix="[Decisions]",
                    )

                if all([ok_id, ok_q, ok_def, ok_blk, ok_opts, ok_ti]):
                    oq_entry: Dict[str, Any] = {
                        "id": oq_id,
                        "question": question,
                        "default_in_code": default_in_code,
                        "blocking_for": blocking_for,
                        "options": options,
                    }
                    if tracking_issue is not None:
                        oq_entry["tracking_issue"] = tracking_issue
                    open_questions.append(oq_entry)

    return extra, open_questions


def _validate_decisions(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    ledger_outcomes: Optional[Mapping[str, Set[str]]],
    errors: List[str],
) -> Dict[str, Dict[str, Any]]:
    dec_dir = spec_path / "decisions"
    try:
        resolved_dir, _ = _ensure_path_inside_root(dec_dir, repo_root, source=f"{spec_rel}/decisions")
    except SpecGuardError as exc:
        errors.append(f"[Decisions] {exc}")
        return {}
    if not resolved_dir.is_dir():
        errors.append(f"[Decisions] Missing directory {spec_rel}/decisions")
        return {}

    decs: Dict[str, Dict[str, Any]] = {}
    for dec_file in sorted(resolved_dir.glob("DEC-*.md")):
        try:
            resolved_dec, rel = _ensure_path_inside_root(
                dec_file, repo_root, source=f"{spec_rel}/decisions/{dec_file.name}"
            )
            raw = resolved_dec.read_text(encoding="utf-8")
            parsed = parse_yaml_subset_frontmatter(raw, source=rel)
        except (OSError, UnicodeDecodeError, SpecGuardError) as exc:
            errors.append(f"[Decisions] {exc}")
            continue

        fm = parsed.frontmatter
        missing_keys = [k for k in DEC_REQUIRED_FRONTMATTER_KEYS if k not in fm]
        if missing_keys:
            errors.append(f"[Decisions] {rel}: missing required frontmatter keys {missing_keys}")
            continue

        ok_id, did = _collect_field(_require_nonempty_str, fm["id"], field="id", source=rel, errors=errors, prefix="[Decisions]", default="")
        ok_title, title = _collect_field(_require_nonempty_str, fm["title"], field="title", source=rel, errors=errors, prefix="[Decisions]", default="")
        ok_status, status = _collect_field(_require_nonempty_str, fm["status"], field="status", source=rel, errors=errors, prefix="[Decisions]", default="")
        ok_ev, evidence_refs = _collect_field(_require_str_list, fm["evidence_refs"], field="evidence_refs", source=rel, allow_empty=False, errors=errors, prefix="[Decisions]", default=[])
        ok_rt, reopen_triggers = _collect_field(_require_str_list, fm["reopen_triggers"], field="reopen_triggers", source=rel, allow_empty=False, errors=errors, prefix="[Decisions]", default=[])
        ok_anti, anti_specs = _collect_field(_require_str_list, fm["anti_specs"], field="anti_specs", source=rel, errors=errors, prefix="[Decisions]", default=[])
        ok_caps, cap_refs = _collect_field(_require_str_list, fm["capabilities"], field="capabilities", source=rel, errors=errors, prefix="[Decisions]", default=[])
        ok_issues, source_issues = _collect_field(_normalize_ref_list, fm["source_issues"], field="source_issues", source=rel, errors=errors, prefix="[Decisions]", default=[])
        ok_prs, source_prs = _collect_field(_normalize_ref_list, fm["source_prs"], field="source_prs", source=rel, errors=errors, prefix="[Decisions]", default=[])
        if not all([ok_id, ok_title, ok_status, ok_ev, ok_rt, ok_anti, ok_caps, ok_issues, ok_prs]):
            for req_h in DEC_REQUIRED_HEADINGS:
                if req_h not in parsed.headings:
                    errors.append(f"[Decisions] {rel}: missing required body heading {req_h!r}")
            continue

        if did != dec_file.stem:
            errors.append(f"[Decisions] {rel}: id {did!r} must match filename stem {dec_file.stem!r}")
        if did in decs:
            errors.append(f"[Decisions] {rel}: duplicate decision id {did!r}")
            continue
        if status not in VALID_DECISION_STATUSES:
            errors.append(
                f"[Decisions] {rel}: invalid status {status!r}; allowed={sorted(VALID_DECISION_STATUSES)}"
            )

        _validate_decision_evidence_refs(
            did=did,
            rel=rel,
            status=status,
            evidence_refs=evidence_refs,
            repo_root=repo_root,
            ledger_outcomes=ledger_outcomes,
            errors=errors,
        )

        extra_fields, open_questions = _validate_decision_pending_fields(
            fm,
            did=did,
            rel=rel,
            status=status,
            errors=errors,
        )

        for req_h in DEC_REQUIRED_HEADINGS:
            if req_h not in parsed.headings:
                errors.append(f"[Decisions] {rel}: missing required body heading {req_h!r}")

        vtests = _validate_optional_verification_tests(
            fm, repo_root=repo_root, rel=rel, prefix="[Decisions]", errors=errors
        )
        neg_vtests = _validate_optional_negative_tests(
            fm, repo_root=repo_root, rel=rel, prefix="[Decisions]", errors=errors
        )

        dec_entry: Dict[str, Any] = {
            "id": did,
            "path": rel,
            "title": title,
            "status": status,
            "evidence_refs": sorted(set(evidence_refs)),
            "reopen_triggers": list(reopen_triggers),
            "anti_specs": list(anti_specs),
            "capabilities": sorted(set(cap_refs)),
            "source_issues": sorted(set(source_issues)),
            "source_prs": sorted(set(source_prs)),
        }
        if vtests is not None:
            dec_entry["verification_tests"] = vtests
        if neg_vtests is not None:
            dec_entry["negative_verification_tests"] = neg_vtests
        dec_entry.update(extra_fields)
        if open_questions:
            dec_entry["open_questions"] = open_questions
        decs[did] = dec_entry

    return decs


def _validate_cross_links(
    nodes_by_id: Mapping[str, Mapping[str, Any]],
    caps: Mapping[str, Mapping[str, Any]],
    decs: Mapping[str, Mapping[str, Any]],
    errors: List[str],
) -> None:
    # Node <-> Capability symmetry
    for nid, node in sorted(nodes_by_id.items()):
        for cid in node["capabilities"]:
            if cid not in caps:
                errors.append(f"[CrossLink] Node {nid!r} references unknown capability {cid!r}")
            elif caps[cid]["owner_node"] != nid:
                errors.append(
                    f"[CrossLink] Node {nid!r} lists capability {cid!r}, "
                    f"but {cid!r} has owner_node={caps[cid]['owner_node']!r}"
                )

    for cid, cap in sorted(caps.items()):
        owner = cap["owner_node"]
        if owner in nodes_by_id and cid not in nodes_by_id[owner]["capabilities"]:
            errors.append(
                f"[CrossLink] Capability {cid!r} declares owner_node={owner!r}, "
                f"but node {owner!r} omits {cid!r} from capabilities"
            )
        for did in cap["decisions"]:
            if did not in decs:
                errors.append(f"[CrossLink] Capability {cid!r} references unknown decision {did!r}")
            elif cid not in decs[did]["capabilities"]:
                errors.append(
                    f"[CrossLink] Capability {cid!r} references decision {did!r}, "
                    f"but {did!r} omits {cid!r} from capabilities"
                )

    for did, dec in sorted(decs.items()):
        for cid in dec["capabilities"]:
            if cid not in caps:
                errors.append(f"[CrossLink] Decision {did!r} references unknown capability {cid!r}")
            elif did not in caps[cid]["decisions"]:
                errors.append(
                    f"[CrossLink] Decision {did!r} references capability {cid!r}, "
                    f"but {cid!r} omits {did!r} from decisions"
                )


def _resolve_ledger_paths(
    root: Path,
    *,
    ledger_path: Optional[Path] = None,
    ledger_paths: Sequence[Path | str] = (),
    verify_ledger: bool = False,
    cfg: Optional[ProjectConfig] = None,
    errors: List[str],
) -> Optional[List[Path]]:
    raw_specs: List[Tuple[str | Path, bool]] = []
    if ledger_path is not None:
        raw_specs.append((ledger_path, False))
    for lp in ledger_paths:
        raw_specs.append((lp, False))

    if not raw_specs and verify_ledger:
        eff_cfg = cfg if cfg is not None else load_config(root)
        if eff_cfg.spec.ledger_paths:
            for lp in eff_cfg.spec.ledger_paths:
                raw_specs.append((lp, True))
        else:
            raw_specs.append((eff_cfg.ledger.default_ledger_relpath, True))

    if not raw_specs:
        return None

    resolved_files: List[Path] = []
    seen: Set[Path] = set()
    for raw, confine_to_root in raw_specs:
        raw_str = str(raw)
        if any(ch in raw_str for ch in ("*", "?", "[")):
            pattern = raw_str if os.path.isabs(raw_str) else str(root / raw_str)
            matches = sorted(Path(p).resolve() for p in globlib.glob(pattern, recursive=True) if Path(p).is_file())
            if not matches:
                errors.append(f"[Ledger] Ledger glob pattern matched 0 files: {raw_str!r}")
                continue
            for m in matches:
                if confine_to_root:
                    try:
                        _ensure_path_inside_root(m, root, source="spec.ledger_paths")
                    except SpecGuardError as exc:
                        errors.append(f"[Ledger] {exc}")
                        continue
                if m not in seen:
                    seen.add(m)
                    resolved_files.append(m)
        else:
            cand = Path(raw_str)
            if not cand.is_absolute():
                cand = (root / cand).resolve()
            else:
                cand = cand.resolve()
            if confine_to_root:
                try:
                    _ensure_path_inside_root(cand, root, source="spec.ledger_paths")
                except SpecGuardError as exc:
                    errors.append(f"[Ledger] {exc}")
                    continue
            if not cand.is_file():
                errors.append(f"[Ledger] Ledger file does not exist: {cand}")
                continue
            if cand not in seen:
                seen.add(cand)
                resolved_files.append(cand)
    return resolved_files


def _build_coverage(
    caps: Mapping[str, Mapping[str, Any]],
    decs: Mapping[str, Mapping[str, Any]],
) -> Dict[str, Any]:
    issue_map: Dict[str, Dict[str, List[str]]] = {}
    pr_map: Dict[str, Dict[str, List[str]]] = {}

    def _record(target: Dict[str, Dict[str, List[str]]], ref: str, kind: str, item_id: str) -> None:
        bucket = target.setdefault(ref, {"capabilities": [], "decisions": []})
        if item_id not in bucket[kind]:
            bucket[kind].append(item_id)

    for cid, cap in sorted(caps.items()):
        for issue_ref in cap["source_issues"]:
            _record(issue_map, issue_ref, "capabilities", cid)
        for pr_ref in cap["source_prs"]:
            _record(pr_map, pr_ref, "capabilities", cid)

    for did, dec in sorted(decs.items()):
        for issue_ref in dec["source_issues"]:
            _record(issue_map, issue_ref, "decisions", did)
        for pr_ref in dec["source_prs"]:
            _record(pr_map, pr_ref, "decisions", did)

    for mapping in (issue_map, pr_map):
        for bucket in mapping.values():
            bucket["capabilities"].sort()
            bucket["decisions"].sort()

    sorted_issues = sorted(issue_map.keys())
    sorted_prs = sorted(pr_map.keys())
    return {
        "source_issues": sorted_issues,
        "source_prs": sorted_prs,
        "issue_count": len(sorted_issues),
        "pr_count": len(sorted_prs),
        "issues": {k: issue_map[k] for k in sorted_issues},
        "prs": {k: pr_map[k] for k in sorted_prs},
    }


def _collect_pending_decisions(decs: Mapping[str, Mapping[str, Any]]) -> List[Dict[str, Any]]:
    pending: List[Dict[str, Any]] = []
    for did in sorted(decs):
        dec = decs[did]
        if dec["status"] == "pending_decision":
            entry: Dict[str, Any] = {
                "kind": "pending_decision",
                "decision_id": did,
                "item_id": did,
                "path": dec["path"],
                "summary": dec["title"],
                "default_in_code": dec.get("default_in_code", ""),
                "blocking_for": dec.get("blocking_for", "none"),
                "options": list(dec.get("options") or ()),
            }
            if dec.get("tracking_issue") is not None:
                entry["tracking_issue"] = dec["tracking_issue"]
            pending.append(entry)
        for oq in dec.get("open_questions") or ():
            oq_entry: Dict[str, Any] = {
                "kind": "open_question",
                "decision_id": did,
                "item_id": oq["id"],
                "path": dec["path"],
                "summary": oq["question"],
                "default_in_code": oq["default_in_code"],
                "blocking_for": oq["blocking_for"],
                "options": list(oq["options"]),
            }
            if oq.get("tracking_issue") is not None:
                oq_entry["tracking_issue"] = oq["tracking_issue"]
            pending.append(oq_entry)
    pending.sort(key=lambda item: (item["decision_id"], item["kind"], item["item_id"]))
    return pending


def _validate_hazards(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    nodes_by_id: Mapping[str, Mapping[str, Any]],
    caps: Mapping[str, Mapping[str, Any]],
    decs: Mapping[str, Mapping[str, Any]],
    errors: List[str],
    *,
    configured_hazards_dir: Optional[str] = None,
) -> Tuple[Dict[str, Dict[str, Any]], Set[str]]:
    if configured_hazards_dir is not None:
        try:
            resolved_dir = resolve_inside_root(
                configured_hazards_dir, repo_root, field="hazards_dir", source="Hazards"
            )
        except SpecGuardError as exc:
            errors.append(f"[Hazards] {exc}")
            return {}, set()
        if not resolved_dir.is_dir():
            errors.append(f"[Hazards] Configured hazards directory does not exist: {configured_hazards_dir!r}")
            return {}, set()
    else:
        default_dir = spec_path / "hazards"
        if not (default_dir.exists() or default_dir.is_symlink()):
            return {}, set()
        try:
            resolved_dir, _ = _ensure_path_inside_root(default_dir, repo_root, source=f"{spec_rel}/hazards")
        except SpecGuardError as exc:
            errors.append(f"[Hazards] {exc}")
            return {}, set()
        if not resolved_dir.is_dir():
            errors.append(f"[Hazards] Hazards path is not a directory: {spec_rel}/hazards")
            return {}, set()

    root_res = repo_root.resolve()
    hazards: Dict[str, Dict[str, Any]] = {}
    referenced_contracts: Set[str] = set()

    for haz_file in sorted(resolved_dir.glob("HAZ-*.md")):
        try:
            resolved_haz, rel = _ensure_path_inside_root(
                haz_file, repo_root, source=f"{haz_file.parent.name}/{haz_file.name}"
            )
            raw = resolved_haz.read_text(encoding="utf-8")
            parsed = parse_yaml_subset_frontmatter(raw, source=rel)
        except (OSError, UnicodeDecodeError, SpecGuardError) as exc:
            errors.append(f"[Hazards] {exc}")
            continue

        if not parsed.body.strip():
            errors.append(f"[Hazards] {rel}: hazard body must not be empty")

        fm = parsed.frontmatter
        missing_keys = [k for k in HAZ_REQUIRED_FRONTMATTER_KEYS if k not in fm]
        if missing_keys:
            errors.append(f"[Hazards] {rel}: missing required frontmatter keys {missing_keys}")
            continue

        ok_id, hid = _collect_field(_require_nonempty_str, fm["id"], field="id", source=rel, errors=errors, prefix="[Hazards]", default="")
        ok_title, title = _collect_field(_require_nonempty_str, fm["title"], field="title", source=rel, errors=errors, prefix="[Hazards]", default="")
        ok_sev, severity = _collect_field(_require_nonempty_str, fm["severity"], field="severity", source=rel, errors=errors, prefix="[Hazards]", default="")
        ok_status, status = _collect_field(_require_nonempty_str, fm["status"], field="status", source=rel, errors=errors, prefix="[Hazards]", default="")
        ok_nodes, affected_nodes = _collect_field(_require_str_list, fm["affected_nodes"], field="affected_nodes", source=rel, errors=errors, prefix="[Hazards]", default=[], allow_empty=False)
        ok_caps, cap_refs = _collect_field(_require_str_list, fm["capabilities"], field="capabilities", source=rel, errors=errors, prefix="[Hazards]", default=[])
        ok_decs, dec_refs = _collect_field(_require_str_list, fm["mitigated_by_decisions"], field="mitigated_by_decisions", source=rel, errors=errors, prefix="[Hazards]", default=[])
        ok_ctrs, ctr_refs = _collect_field(_require_str_list, fm["mitigating_contracts"], field="mitigating_contracts", source=rel, errors=errors, prefix="[Hazards]", default=[])
        ok_tests, test_refs = _collect_field(_require_str_list, fm["verification_tests"], field="verification_tests", source=rel, errors=errors, prefix="[Hazards]", default=[])
        ok_triggers, reopen_triggers = _collect_field(_require_str_list, fm["reopen_triggers"], field="reopen_triggers", source=rel, errors=errors, prefix="[Hazards]", default=[], allow_empty=False)

        tracking_issues: List[str] = []
        ok_tracking = True
        if "tracking_issues" in fm and fm["tracking_issues"] is not None:
            raw_ti = fm["tracking_issues"]
            if not isinstance(raw_ti, list):
                errors.append(f"[Hazards] {rel}: Field 'tracking_issues' must be a list")
                ok_tracking = False
            else:
                for idx_ti, item in enumerate(raw_ti):
                    ok_one, norm_ti = _collect_field(
                        _validate_tracking_issue,
                        item,
                        field=f"tracking_issues[{idx_ti}]",
                        source=rel,
                        errors=errors,
                        prefix="[Hazards]",
                        default="",
                    )
                    if ok_one:
                        tracking_issues.append(norm_ti)
                    else:
                        ok_tracking = False

        if not all([ok_id, ok_title, ok_sev, ok_status, ok_nodes, ok_caps, ok_decs, ok_ctrs, ok_tests, ok_triggers, ok_tracking]):
            continue

        if not _HAZARD_ID_RE.match(hid):
            errors.append(f"[Hazards] {rel}: id {hid!r} must match {_HAZARD_ID_RE.pattern}")
        if hid != haz_file.stem:
            errors.append(f"[Hazards] {rel}: id {hid!r} must match filename stem {haz_file.stem!r}")
        if hid in hazards:
            errors.append(f"[Hazards] {rel}: duplicate hazard id {hid!r}")
            continue
        if severity not in VALID_HAZARD_SEVERITIES:
            errors.append(f"[Hazards] {rel}: invalid severity {severity!r}; allowed={sorted(VALID_HAZARD_SEVERITIES)}")
        if status not in VALID_HAZARD_STATUSES:
            errors.append(f"[Hazards] {rel}: invalid status {status!r}; allowed={sorted(VALID_HAZARD_STATUSES)}")

        for nid in affected_nodes:
            if nid not in nodes_by_id:
                errors.append(f"[Hazards] {rel}: unknown affected_node {nid!r}")
        for cid in cap_refs:
            if cid not in caps:
                errors.append(f"[Hazards] {rel}: unknown capability {cid!r}")
        for did in dec_refs:
            if did not in decs:
                errors.append(f"[Hazards] {rel}: unknown mitigating decision {did!r}")

        norm_contracts: List[str] = []
        for c_ref in ctr_refs:
            try:
                resolved_c = resolve_inside_root(c_ref, repo_root, field="mitigating_contracts", source=rel)
            except SpecGuardError as exc:
                errors.append(f"[Hazards] {exc}")
                continue
            c_rel = resolved_c.relative_to(root_res).as_posix()
            if not resolved_c.is_file():
                errors.append(f"[Hazards] {rel}: mitigating_contract does not exist: {c_ref!r}")
            else:
                referenced_contracts.add(c_rel)
            norm_contracts.append(c_rel)

        norm_tests = validate_verification_test_refs(
            test_refs, repo_root=repo_root, rel=rel, prefix="[Hazards]", field="verification_tests", errors=errors
        )
        neg_vtests = _validate_optional_negative_tests(
            fm, repo_root=repo_root, rel=rel, prefix="[Hazards]", errors=errors
        )

        if status == "mitigated":
            if not dec_refs:
                errors.append(f"[Hazards] {rel}: status 'mitigated' requires non-empty 'mitigated_by_decisions'")
            if not test_refs:
                errors.append(f"[Hazards] {rel}: status 'mitigated' requires non-empty 'verification_tests'")
            if not neg_vtests:
                errors.append(
                    f"[Hazards] [SpecNegativeVerificationTest] {rel}: status 'mitigated' requires non-empty "
                    "'negative_verification_tests' (node IDs with negative assertions)"
                )
        if status == "open" and severity in ("critical", "high") and not tracking_issues:
            errors.append(
                f"[Hazards] {rel}: status 'open' with severity {severity!r} requires non-empty 'tracking_issues'"
            )

        haz_entry: Dict[str, Any] = {
            "id": hid,
            "path": rel,
            "title": title,
            "severity": severity,
            "status": status,
            "affected_nodes": sorted(set(affected_nodes)),
            "capabilities": sorted(set(cap_refs)),
            "mitigated_by_decisions": sorted(set(dec_refs)),
            "mitigating_contracts": sorted(set(norm_contracts)),
            "verification_tests": norm_tests,
            "reopen_triggers": list(reopen_triggers),
            "tracking_issues": sorted(set(tracking_issues)),
        }
        if neg_vtests is not None:
            haz_entry["negative_verification_tests"] = neg_vtests
        hazards[hid] = haz_entry

    return hazards, referenced_contracts


def validate_spec(
    repo_root: Path,
    *,
    spec_dir: Optional[str] = None,
    hazards_dir: Optional[str] = None,
    ledger_path: Optional[Path] = None,
    ledger_paths: Sequence[Path | str] = (),
    verify_ledger: bool = False,
    config: Optional[ProjectConfig] = None,
    use_cache: bool = True,
) -> Dict[str, Any]:
    """Validate all 5 core layers (plus optional Layer 6 `hazards/`) of `spec/` fail-closed."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    eff_hazards_dir = hazards_dir if hazards_dir is not None else cfg.spec.hazards_dir
    errors: List[str] = []

    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="CLI")
    except SpecGuardError as exc:
        return {
            "ok": False,
            "errors": [f"[SpecDir] {exc}"],
            "repo_root": root.as_posix(),
            "spec_dir": eff_spec_dir,
        }

    if not spec_path.is_dir():
        return {
            "ok": False,
            "errors": [f"[SpecDir] Spec directory does not exist: {spec_path.relative_to(root).as_posix()}"],
            "repo_root": root.as_posix(),
            "spec_dir": spec_path.relative_to(root).as_posix(),
        }

    spec_rel = spec_path.relative_to(root).as_posix()
    ledger_files = _resolve_ledger_paths(
        root,
        ledger_path=ledger_path,
        ledger_paths=ledger_paths,
        verify_ledger=verify_ledger,
        cfg=cfg,
        errors=errors,
    )
    ledger_outcomes: Optional[Dict[str, Set[str]]] = (
        load_ledger_outcomes(ledger_files, errors, cfg=cfg) if ledger_files is not None else None
    )
    validate_snapshot_ledger_if_present(spec_path, root, spec_rel, errors)

    with parity_disk_cache_session(root, enabled=bool(use_cache and cfg.rule0.use_ast_cache)):
        nodes_by_id = _validate_system_graph(spec_path, root, spec_rel, errors)
        schemas_by_path = _validate_schemas(spec_path, root, spec_rel, errors)
        caps, contracts = _validate_capabilities(spec_path, root, spec_rel, nodes_by_id, schemas_by_path, errors)
        decs = _validate_decisions(spec_path, root, spec_rel, ledger_outcomes, errors)
        hazards, haz_contracts = _validate_hazards(
            spec_path,
            root,
            spec_rel,
            nodes_by_id,
            caps,
            decs,
            errors,
            configured_hazards_dir=eff_hazards_dir,
        )
    contracts.update(haz_contracts)

    contracts_dir = spec_path / "contracts"
    if contracts_dir.exists() or contracts_dir.is_symlink():
        try:
            resolved_contracts_dir, _ = _ensure_path_inside_root(
                contracts_dir, root, source=f"{spec_rel}/contracts"
            )
            if resolved_contracts_dir.is_dir():
                for cf in sorted(resolved_contracts_dir.iterdir()):
                    if cf.name.startswith("."):
                        continue
                    try:
                        resolved_cf, rel_cf = _ensure_path_inside_root(
                            cf, root, source=f"{spec_rel}/contracts/{cf.name}"
                        )
                    except SpecGuardError as exc:
                        errors.append(f"[Contracts] {exc}")
                        continue
                    if resolved_cf.is_file():
                        contracts.add(rel_cf)
        except SpecGuardError as exc:
            errors.append(f"[Contracts] {exc}")

    _validate_cross_links(nodes_by_id, caps, decs, errors)
    validate_brownfield_spec_ratchet(nodes_by_id, caps, decs, cfg, errors)
    coverage = _build_coverage(caps, decs)
    pending_decisions = _collect_pending_decisions(decs)

    return {
        "ok": not errors,
        "errors": errors,
        "repo_root": root.as_posix(),
        "spec_dir": spec_rel,
        "nodes": {k: nodes_by_id[k] for k in sorted(nodes_by_id)},
        "schemas": {k: schemas_by_path[k] for k in sorted(schemas_by_path)},
        "capabilities": {k: caps[k] for k in sorted(caps)},
        "decisions": {k: decs[k] for k in sorted(decs)},
        "contracts": sorted(contracts),
        "hazards": {k: hazards[k] for k in sorted(hazards)},
        "coverage": coverage,
        "pending_decisions": pending_decisions,
    }


def compile_index(
    repo_root: Path,
    *,
    spec_dir: Optional[str] = None,
    hazards_dir: Optional[str] = None,
    ledger_path: Optional[Path] = None,
    ledger_paths: Sequence[Path | str] = (),
    verify_ledger: bool = False,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Validate `spec/` and deterministically write `spec/spec_graph.json` and `spec/SPEC_INDEX.md`."""
    validated = validate_spec(
        repo_root,
        spec_dir=spec_dir,
        hazards_dir=hazards_dir,
        ledger_path=ledger_path,
        ledger_paths=ledger_paths,
        verify_ledger=verify_ledger,
        config=config,
    )
    if not validated["ok"]:
        return {"ok": False, "errors": validated["errors"], "written": []}

    root = Path(repo_root).resolve()
    spec_path = root / validated["spec_dir"]
    graph_json, index_md = render_compiled_index(validated)
    try:
        graph_out, graph_rel = _ensure_path_inside_root(
            spec_path / "spec_graph.json", root, source=f"{validated['spec_dir']}/spec_graph.json"
        )
        index_out, index_rel = _ensure_path_inside_root(
            spec_path / "SPEC_INDEX.md", root, source=f"{validated['spec_dir']}/SPEC_INDEX.md"
        )
    except SpecGuardError as exc:
        return {"ok": False, "errors": [f"[CompileIndex] {exc}"], "written": []}

    for out_path, content in ((graph_out, graph_json), (index_out, index_md)):
        fd, tmp_name = tempfile.mkstemp(dir=str(out_path.parent), prefix=f".{out_path.name}.", suffix=".tmp")
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
            os.replace(tmp_path, out_path)
        except Exception:  # rule0-ok: clean up temp index file before re-raising
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass  # rule0-ok: best-effort cleanup while propagating original error
            raise
    return {
        "ok": True,
        "errors": [],
        "written": [graph_rel, index_rel],
    }


def check_index_fresh(
    repo_root: Path,
    *,
    spec_dir: Optional[str] = None,
    hazards_dir: Optional[str] = None,
    ledger_path: Optional[Path] = None,
    ledger_paths: Sequence[Path | str] = (),
    verify_ledger: bool = False,
    config: Optional[ProjectConfig] = None,
    use_cache: bool = True,
) -> Dict[str, Any]:
    """Fail closed if `spec/spec_graph.json` or `spec/SPEC_INDEX.md` is missing or stale."""
    validated = validate_spec(
        repo_root,
        spec_dir=spec_dir,
        hazards_dir=hazards_dir,
        ledger_path=ledger_path,
        ledger_paths=ledger_paths,
        verify_ledger=verify_ledger,
        config=config,
        use_cache=use_cache,
    )
    if not validated["ok"]:
        return {"ok": False, "errors": validated["errors"], "stale_files": []}

    root = Path(repo_root).resolve()
    spec_path = root / validated["spec_dir"]
    expected_json, expected_md = render_compiled_index(validated)

    errors: List[str] = []
    stale: List[str] = []
    for fname, expected in (("spec_graph.json", expected_json), ("SPEC_INDEX.md", expected_md)):
        candidate = spec_path / fname
        fallback_rel = f"{validated['spec_dir']}/{fname}"
        try:
            fpath, rel = _ensure_path_inside_root(candidate, root, source=fallback_rel)
        except SpecGuardError as exc:
            stale.append(fallback_rel)
            errors.append(f"[IndexFreshness] {exc}")
            continue
        if not fpath.is_file():
            stale.append(rel)
            errors.append(f"[IndexFreshness] Missing compiled index file: {rel}")
            continue
        try:
            actual = fpath.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            stale.append(rel)
            errors.append(f"[IndexFreshness] Unreadable compiled index file {rel}: {exc}")
            continue
        if actual != expected:
            stale.append(rel)
            errors.append(f"[IndexFreshness] Stale compiled index file (re-run --compile-index): {rel}")

    return {"ok": not errors, "errors": errors, "stale_files": stale}


def audit_spec_graph_imports(
    repo_root: Path, *, spec_dir: Optional[str] = None, config: Optional[ProjectConfig] = None, strict_undeclared_deps: Optional[bool] = None,
) -> List[str]:
    """Enforce `system_graph.json` `forbidden_deps` (and optional strict `depends_on`) against Python AST imports."""
    return audit_spec_graph_imports_impl(
        repo_root, validate_system_graph_fn=_validate_system_graph, spec_dir=spec_dir, config=config, strict_undeclared_deps=strict_undeclared_deps,
    )


def validate_pending_fragments(
    repo_root: Path, *, spec_dir: Optional[str] = None, pending_dir: Optional[str] = None, base_ref: Optional[str] = None, config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Validate all per-PR fragments under `<pending_dir>` fail-closed."""
    return validate_pending_fragments_impl(
        repo_root, validate_spec_fn=validate_spec, spec_dir=spec_dir, pending_dir=pending_dir, base_ref=base_ref, config=config,
    )


def check_no_pending_fragments(
    repo_root: Path, *, spec_dir: Optional[str] = None, pending_dir: Optional[str] = None, config: Optional[ProjectConfig] = None,
) -> List[str]:
    """Fail closed with `[SpecPendingFragments]` if any unmerged fragment remains in `<pending_dir>`."""
    return check_no_pending_fragments_impl(repo_root, spec_dir=spec_dir, pending_dir=pending_dir, config=config)


def defrag_pending_fragments(
    repo_root: Path, *, spec_dir: Optional[str] = None, pending_dir: Optional[str] = None, base_ref: Optional[str] = None, dry_run: bool = False, config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Fold pending fragments in Git merge/commit order into `spec/` and recompile indexes."""
    return defrag_pending_fragments_impl(
        repo_root, validate_spec_fn=validate_spec, compile_index_fn=compile_index, spec_dir=spec_dir, pending_dir=pending_dir, base_ref=base_ref, dry_run=dry_run, config=config,
    )


def elicit_decision(
    repo_root: Path,
    decision_id: str,
    *,
    spec_dir: Optional[str] = None,
    hazards_dir: Optional[str] = None,
    ledger_path: Optional[Path] = None,
    ledger_paths: Sequence[Path | str] = (),
    verify_ledger: bool = False,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Build a structured 3-question elicitation card payload for a `pending_decision` ADR or `DEC-*` `open_questions`."""
    validated = validate_spec(
        repo_root,
        spec_dir=spec_dir,
        hazards_dir=hazards_dir,
        ledger_path=ledger_path,
        ledger_paths=ledger_paths,
        verify_ledger=verify_ledger,
        config=config,
    )
    return elicit_decision_impl(decision_id, validated)


def audit_spec_api_drift(
    repo_root: Path, *, base_ref: str, spec_dir: Optional[str] = None, no_spec_change_manifest: Optional[Path | str] = None, config: Optional[ProjectConfig] = None,
) -> List[str]:
    """Fail closed when `<merge-base>..HEAD` adds public API symbols, mutates defaults/enums, or modifies constants without spec sync."""
    return audit_spec_api_drift_impl(
        repo_root, base_ref=base_ref, validate_spec_fn=validate_spec, spec_dir=spec_dir, no_spec_change_manifest=no_spec_change_manifest, config=config,
    )


def audit_spec_first_diff(
    repo_root: Path, *, base_ref: Optional[str] = None, spec_dir: Optional[str] = None, config: Optional[ProjectConfig] = None, force: bool = False, use_cache: bool = True,
) -> List[str]:
    """Fail closed with `[SpecFirstMissingSpec]` when `spec_first` mode adds unspec'd modules or public symbols."""
    return audit_spec_first_diff_impl(
        repo_root, validate_spec_fn=validate_spec, base_ref=base_ref, spec_dir=spec_dir, config=config, force=force, use_cache=use_cache,
    )


def scaffold_missing_caps(
    repo_root: Path, *, spec_dir: Optional[str] = None, target_nodes: Sequence[str] = (), dry_run: bool = False, config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Generate `status: provisional` `CAP-NNN.md` stubs for `caps=0` nodes (`DEC-018`)."""
    return scaffold_missing_caps_impl(
        repo_root, validate_system_graph_fn=_validate_system_graph, compile_index_fn=compile_index,
        spec_dir=spec_dir, target_nodes=target_nodes, dry_run=dry_run, config=config,
    )


def audit_accepted_spec_amendments(
    repo_root: Path, *, base_ref: str, spec_dir: Optional[str] = None, hazards_dir: Optional[str] = None, config: Optional[ProjectConfig] = None, fail_on_unacked: bool = False,
) -> Dict[str, Any]:
    """Audit `provisional -> accepted` / `open -> mitigated` promotions and already-`accepted` spec amendments."""
    return audit_accepted_spec_amendments_impl(
        repo_root, base_ref=base_ref, validate_spec_fn=validate_spec, spec_dir=spec_dir, hazards_dir=hazards_dir, config=config, fail_on_unacked=fail_on_unacked,
    )


def audit_unmapped_source_roots(
    repo_root: Path, *, spec_dir: Optional[str] = None, config: Optional[ProjectConfig] = None,
) -> List[str]:
    """Fail closed when top-level polyglot source roots carry unmapped non-Python source files."""
    return audit_unmapped_source_roots_impl(
        repo_root, validate_system_graph_fn=_validate_system_graph, spec_dir=spec_dir, config=config,
    )


def audit_spec_module_coverage(
    repo_root: Path,
    *,
    spec_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
    check_ambiguous: Optional[bool] = None,
) -> List[str]:
    """Fail closed when source modules under `rule0.strict_src_dirs` lack `system_graph.json` ownership."""
    return audit_spec_module_coverage_impl(
        repo_root,
        validate_system_graph_fn=_validate_system_graph,
        spec_dir=spec_dir,
        config=config,
        check_ambiguous=check_ambiguous,
    )


def query_spec_context(
    repo_root: Path,
    targets: Sequence[str],
    *,
    spec_dir: Optional[str] = None,
    hazards_dir: Optional[str] = None,
    ledger_path: Optional[Path] = None,
    ledger_paths: Sequence[Path | str] = (),
    verify_ledger: bool = False,
    include_bodies: bool = False,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Return the minimal SDID subgraph relevant to one or more file paths or spec IDs."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir

    if not targets:
        return {
            "ok": False,
            "errors": ["[ContextQuery] At least one --context-for target is required"],
            "spec_dir": eff_spec_dir,
        }

    validated = validate_spec(
        root,
        spec_dir=eff_spec_dir,
        hazards_dir=hazards_dir,
        ledger_path=ledger_path,
        ledger_paths=ledger_paths,
        verify_ledger=verify_ledger,
        config=cfg,
    )
    if not validated["ok"]:
        return {
            "ok": False,
            "errors": validated["errors"],
            "spec_dir": validated["spec_dir"],
        }
    return build_spec_context_from_validated(
        root,
        targets,
        validated,
        include_bodies=include_bodies,
    )

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="rule0 Spec-Driven Iterative Development (SDID) Guard & Index Compiler")
    parser.add_argument("--repo-root", type=str, default=".", help="Target repository root")
    parser.add_argument("--config", type=str, default=None, help="Explicit path to rule0.json")
    parser.add_argument(
        "--spec-dir",
        type=str,
        default=None,
        help="Spec directory relative to --repo-root (default: from rule0.json or 'spec')",
    )
    parser.add_argument(
        "--hazards-dir",
        type=str,
        default=None,
        help="Optional Layer 6 hazards directory relative to --repo-root (default: spec.hazards_dir or <spec_dir>/hazards if present)",
    )
    parser.add_argument("--check", action="store_true", help="Validate all 5 core clean-room spec layers (and optional Layer 6 hazards) fail-closed")
    parser.add_argument("--hazards", action="store_true", help="Emit subsystem-grouped Hazard / FMEA safety-case readout")
    parser.add_argument("--compile-index", action="store_true", help="Write spec_graph.json and SPEC_INDEX.md")
    parser.add_argument("--check-index-fresh", action="store_true", help="Verify compiled index files match spec/")
    parser.add_argument(
        "--ledger-path",
        action="append",
        default=[],
        help="JSONL experiment ledger path or glob (repeatable)",
    )
    parser.add_argument(
        "--verify-ledger",
        action="store_true",
        help="Auto-discover ledger path(s) from .agents/rule0.json (spec.ledger_paths or ledger.default_ledger_relpath)",
    )
    parser.add_argument("--check-graph-imports", action="store_true", help="Enforce system_graph.json forbidden_deps against Python AST imports using node module_globs")
    parser.add_argument("--strict-undeclared-deps", action="store_true", help="With --check-graph-imports, also fail closed on cross-node imports not declared in depends_on")
    parser.add_argument("--check-api-drift", action="store_true", help="Fail closed when owned modules add public functions/classes, mutate defaults/enums, or change UPPER_SNAKE_CASE constants without spec sync")
    parser.add_argument("--check-spec-first", action="store_true", help="In spec.workflow_mode='spec_first', fail closed if new strict_src_dirs modules or public symbols lack a pre-existing spec at --base-ref")
    parser.add_argument("--check-accepted-amendments", action="store_true", help="Audit provisional->accepted/open->mitigated verification_tests promotions and surface amended already-accepted specs against --base-ref")
    parser.add_argument("--fail-on-unacked-accepted-amendment", action="store_true", help="With --check-accepted-amendments, fail closed if an already-accepted spec changed without evidence-backed rationale")
    parser.add_argument("--base-ref", type=str, default=None, help="Base git ref for --check (transition gate), --check-api-drift, --check-spec-first, --check-accepted-amendments, --check-pending-fragments, or --defrag (resolved via git merge-base <ref> HEAD)")
    parser.add_argument("--no-spec-change-manifest", type=str, default=None, help="Optional diff-SHA-256-bound JSON manifest acknowledging no_spec_change (default: <spec_dir>/.sdid_ack.json)")
    parser.add_argument("--check-polyglot-roots", action="store_true", help="Fail closed when top-level polyglot source roots contain unmapped non-Python source files")
    parser.add_argument("--pending-dir", type=str, default=None, help="Pending fragments directory relative to --repo-root (default: spec.pending_dir or <spec_dir>/pending)")
    parser.add_argument("--check-pending-fragments", action="store_true", help="Validate per-PR pending spec fragments under <pending_dir> fail-closed")
    parser.add_argument("--fail-on-pending-fragments", action="store_true", help="Fail closed with [SpecPendingFragments] if any unmerged fragment remains in <pending_dir>")
    parser.add_argument("--defrag", action="store_true", help="Fold pending fragments in Git merge/commit order into spec/ and recompile indexes")
    parser.add_argument("--scaffold-missing-caps", action="store_true", help="Generate status: provisional CAP-*.md stubs for system_graph.json nodes with empty capabilities (DEC-018)")
    parser.add_argument("--nodes", nargs="+", default=None, metavar="NODE_ID", help="With --scaffold-missing-caps, restrict scaffolding to explicit unspec'd node ID(s)")
    parser.add_argument("--dry-run", action="store_true", help="With --defrag or --scaffold-missing-caps, preview operations without modifying files")
    parser.add_argument(
        "--check-module-coverage",
        action="store_true",
        help="Fail closed if any source module under rule0.strict_src_dirs matches 0 nodes in system_graph.json",
    )
    parser.add_argument(
        "--disallow-ambiguous-ownership",
        action="store_true",
        help="With --check-module-coverage, also fail closed if any module matches > 1 node in system_graph.json",
    )
    parser.add_argument("--coverage-report", action="store_true", help="Report reconstructed source_issues/source_prs")
    parser.add_argument(
        "--pending-decisions",
        action="store_true",
        help="List unresolved pending_decision ADRs and open_questions with active defaults and blocking_for",
    )
    parser.add_argument(
        "--fail-on-blocking-decisions",
        choices=("preprod", "release"),
        default=None,
        help="Fail closed (exit 1) if any pending_decision or open_question has blocking_for equal to the given milestone",
    )
    parser.add_argument(
        "--elicit-decision",
        type=str,
        default=None,
        metavar="DEC_ID",
        help="Render a structured 3-question human-alignment elicitation card for a pending_decision ADR or DEC-* with open_questions",
    )
    parser.add_argument(
        "--context-for",
        action="append",
        default=[],
        metavar="PATH_OR_ID",
        help="Return minimal SDID subgraph (nodes, capabilities, decisions, anti_specs, open_questions, forbidden_deps) relevant to a file path, node ID, CAP ID, or DEC ID (repeatable)",
    )
    parser.add_argument(
        "--include-bodies",
        action="store_true",
        help="With --context-for, also inline Markdown bodies of matched CAP-* and DEC-* files",
    )
    add_snapshot_args(parser)
    parser.add_argument("--no-cache", action="store_true", help="Bypass rule0_spec_parity_cache.json for cold AST test-node verification")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON output")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.disallow_ambiguous_ownership and not args.check_module_coverage:
        parser.error("--disallow-ambiguous-ownership requires --check-module-coverage")
    if args.strict_undeclared_deps and not args.check_graph_imports:
        parser.error("--strict-undeclared-deps requires --check-graph-imports")
    if args.check_api_drift and not args.base_ref:
        parser.error("--check-api-drift requires --base-ref")
    if args.check_spec_first and not args.base_ref:
        parser.error("--check-spec-first requires --base-ref")
    if args.check_accepted_amendments and not args.base_ref:
        parser.error("--check-accepted-amendments requires --base-ref")
    if args.fail_on_unacked_accepted_amendment and not args.check_accepted_amendments:
        parser.error("--fail-on-unacked-accepted-amendment requires --check-accepted-amendments")
    if args.base_ref and not (
        args.check
        or args.check_api_drift
        or args.check_spec_first
        or args.check_accepted_amendments
        or args.check_pending_fragments
        or args.defrag
    ):
        parser.error(
            "--base-ref requires --check, --check-api-drift, --check-spec-first, "
            "--check-accepted-amendments, --check-pending-fragments, or --defrag"
        )
    if args.no_spec_change_manifest and not args.check_api_drift:
        parser.error("--no-spec-change-manifest requires --check-api-drift")
    if args.nodes is not None and not args.scaffold_missing_caps:
        parser.error("--nodes requires --scaffold-missing-caps")
    if args.dry_run and not (args.defrag or args.scaffold_missing_caps):
        parser.error("--dry-run requires --defrag or --scaffold-missing-caps")
    if args.include_bodies and not args.context_for:
        parser.error("--include-bodies requires --context-for")
    validate_snapshot_args(parser, args)

    if not any(
        [
            args.check,
            args.hazards,
            args.compile_index,
            args.check_index_fresh,
            args.scaffold_missing_caps,
            args.coverage_report,
            args.check_graph_imports,
            args.check_module_coverage,
            args.check_api_drift,
            args.check_spec_first,
            args.check_accepted_amendments,
            args.check_polyglot_roots,
            args.check_pending_fragments,
            args.fail_on_pending_fragments,
            args.defrag,
            args.pending_decisions,
            args.fail_on_blocking_decisions is not None,
            args.elicit_decision is not None,
            args.verify_spec_version,
            args.export_snapshot,
            args.verify_snapshot_ledger is not None,
            bool(args.context_for),
        ]
    ):
        parser.error(
            "Specify at least one action: --check, --hazards, --compile-index, --check-index-fresh, "
            "--scaffold-missing-caps, --coverage-report, --check-graph-imports, --check-module-coverage, "
            "--check-api-drift, --check-spec-first, --check-accepted-amendments, --check-polyglot-roots, "
            "--check-pending-fragments, --fail-on-pending-fragments, --defrag, "
            "--pending-decisions, --fail-on-blocking-decisions, --elicit-decision, or --context-for"
        )

    root = Path(args.repo_root).resolve()
    cfg = load_config(root, config_path=Path(args.config) if args.config else None)
    eff_spec_dir = args.spec_dir if args.spec_dir is not None else cfg.spec.spec_dir
    exit_code = 0
    json_payload: Dict[str, Any] = {"ok": True}
    spec_friction_msgs: List[str] = []

    if args.check or args.hazards or args.coverage_report or args.pending_decisions or args.fail_on_blocking_decisions is not None:
        res = validate_spec(
            root,
            spec_dir=eff_spec_dir,
            hazards_dir=args.hazards_dir,
            ledger_paths=args.ledger_path,
            verify_ledger=args.verify_ledger,
            config=cfg,
            use_cache=not args.no_cache,
        )
        if args.check and args.base_ref and res["ok"]:
            trans = audit_accepted_spec_amendments(
                root,
                base_ref=args.base_ref,
                spec_dir=eff_spec_dir,
                hazards_dir=args.hazards_dir,
                config=cfg,
                fail_on_unacked=False,
            )
            if not trans["ok"]:
                res = dict(res, ok=False, errors=[*res["errors"], *trans["errors"]])
        if not res["ok"]:
            exit_code = 1
            spec_friction_msgs.extend(res["errors"])
        if args.check:
            if args.json:
                json_payload["check"] = {
                    "ok": res["ok"],
                    "errors": res["errors"],
                    "counts": {
                        "nodes": len(res.get("nodes", {})),
                        "schemas": len(res.get("schemas", {})),
                        "capabilities": len(res.get("capabilities", {})),
                        "decisions": len(res.get("decisions", {})),
                        "contracts": len(res.get("contracts", [])),
                        "hazards": len(res.get("hazards", {})),
                        "pending_decisions": len(res.get("pending_decisions", [])),
                    },
                }
            else:
                if res["ok"]:
                    haz_n = len(res.get("hazards", {}))
                    haz_suffix = f", {haz_n} hazards" if haz_n > 0 else ""
                    print(
                        f"OK: {len(res['nodes'])} nodes, {len(res['schemas'])} schemas, "
                        f"{len(res['capabilities'])} capabilities, {len(res['decisions'])} decisions{haz_suffix} validated in {res['spec_dir']}"
                    )
                else:
                    for err in res["errors"]:
                        print(f"SPEC VIOLATION: {err}")

        if args.hazards:
            haz_map = res.get("hazards") or {}
            by_node = _group_hazards_by_node(haz_map)
            haz_items = sorted(
                haz_map.values(),
                key=lambda h: (_HAZARD_SEVERITY_ORDER.get(h["severity"], 99), h["id"]),
            )
            if args.json:
                json_payload["hazards"] = {
                    "ok": res["ok"],
                    "errors": res["errors"],
                    "count": len(haz_items),
                    "by_node": by_node,
                    "items": haz_items,
                }
            else:
                if not res["ok"] and not args.check:
                    for err in res["errors"]:
                        print(f"SPEC VIOLATION: {err}")
                print(render_hazards_markdown(res))

        if args.coverage_report:
            cov = res.get("coverage", {"source_issues": [], "source_prs": [], "issue_count": 0, "pr_count": 0})
            if args.json:
                json_payload["coverage_report"] = {"ok": res["ok"], "errors": res["errors"], **cov}
            else:
                if not res["ok"] and not args.check:
                    for err in res["errors"]:
                        print(f"SPEC VIOLATION: {err}")
                print(
                    f"Coverage: {cov['issue_count']} source_issues {cov['source_issues']}, "
                    f"{cov['pr_count']} source_prs {cov['source_prs']}"
                )

        if args.pending_decisions:
            pending = list(res.get("pending_decisions") or ())
            if args.json:
                json_payload["pending_decisions"] = {
                    "ok": res["ok"],
                    "errors": res["errors"],
                    "count": len(pending),
                    "items": pending,
                }
            else:
                if not res["ok"] and not args.check:
                    for err in res["errors"]:
                        print(f"SPEC VIOLATION: {err}")
                if not pending:
                    print("OK: 0 pending decisions or open questions.")
                else:
                    print(f"Pending decisions & open questions ({len(pending)}):")
                    for item in pending:
                        ti = f" [tracking_issue: {item['tracking_issue']}]" if item.get("tracking_issue") else ""
                        print(
                            f"- {item['decision_id']} ({item['kind']}:{item['item_id']}) "
                            f"[blocking_for={item['blocking_for']}] {item['summary']} "
                            f"| default_in_code: {item['default_in_code']} "
                            f"| options: {'; '.join(item['options'])}{ti}"
                        )

        if args.fail_on_blocking_decisions is not None:
            target = args.fail_on_blocking_decisions
            pending = list(res.get("pending_decisions") or ())
            blockers = [item for item in pending if item.get("blocking_for") == target]
            if blockers:
                exit_code = 1
            if args.json:
                json_payload["blocking_decisions"] = {
                    "ok": res["ok"] and not blockers,
                    "errors": res["errors"],
                    "blocking_for": target,
                    "count": len(blockers),
                    "items": blockers,
                }
            else:
                if not res["ok"] and not args.check and not args.pending_decisions:
                    for err in res["errors"]:
                        print(f"SPEC VIOLATION: {err}")
                if not blockers:
                    print(f"OK: 0 decisions blocking '{target}'.")
                else:
                    for item in blockers:
                        ti = f" [tracking_issue: {item['tracking_issue']}]" if item.get("tracking_issue") else ""
                        print(
                            f"BLOCKING DECISION ({target}): {item['decision_id']} "
                            f"({item['kind']}:{item['item_id']}) {item['summary']} "
                            f"| default_in_code: {item['default_in_code']}{ti}"
                        )

    if args.compile_index:
        comp = compile_index(
            root,
            spec_dir=eff_spec_dir,
            hazards_dir=args.hazards_dir,
            ledger_paths=args.ledger_path,
            verify_ledger=args.verify_ledger,
            config=cfg,
        )
        if not comp["ok"]:
            exit_code = 1
        if args.json:
            json_payload["compile_index"] = comp
        else:
            if comp["ok"]:
                print(f"Compiled index files: {', '.join(comp['written'])}")
            else:
                for err in comp["errors"]:
                    print(f"SPEC VIOLATION: {err}")

    if args.check_index_fresh:
        fresh = check_index_fresh(
            root,
            spec_dir=eff_spec_dir,
            hazards_dir=args.hazards_dir,
            ledger_paths=args.ledger_path,
            verify_ledger=args.verify_ledger,
            config=cfg,
            use_cache=not args.no_cache,
        )
        if not fresh["ok"]:
            exit_code = 1
            spec_friction_msgs.extend(fresh["errors"])
        if args.json:
            json_payload["check_index_fresh"] = fresh
        else:
            if fresh["ok"]:
                print("OK: spec_graph.json and SPEC_INDEX.md are fresh.")
            else:
                for err in fresh["errors"]:
                    print(f"INDEX STALE: {err}")

    def _record_audit(key: str, violations: List[str], ok_msg: str) -> None:
        nonlocal exit_code
        if violations:
            exit_code = 1
            spec_friction_msgs.extend(violations)
        if args.json:
            json_payload[key] = {"ok": not violations, "violations": violations}
        elif not violations:
            print(ok_msg)
        else:
            for v in violations:
                print(f"SPEC VIOLATION: {v}")

    if args.check_graph_imports:
        _record_audit(
            "check_graph_imports",
            audit_spec_graph_imports(root, spec_dir=eff_spec_dir, config=cfg, strict_undeclared_deps=True if args.strict_undeclared_deps else None),
            f"OK: 0 spec forbidden_deps import violations in {root}",
        )
    if args.check_api_drift:
        _record_audit(
            "check_api_drift",
            audit_spec_api_drift(root, base_ref=args.base_ref, spec_dir=eff_spec_dir, no_spec_change_manifest=args.no_spec_change_manifest, config=cfg),
            f"OK: 0 spec API/constant drift violations against {args.base_ref}",
        )
    if args.check_spec_first:
        _record_audit(
            "check_spec_first",
            audit_spec_first_diff(root, base_ref=args.base_ref, spec_dir=eff_spec_dir, config=cfg, use_cache=not args.no_cache),
            f"OK: 0 spec_first violations against {args.base_ref}",
        )
    if args.check_accepted_amendments:
        am_res = audit_accepted_spec_amendments(
            root,
            base_ref=args.base_ref,
            spec_dir=eff_spec_dir,
            hazards_dir=args.hazards_dir,
            config=cfg,
            fail_on_unacked=args.fail_on_unacked_accepted_amendment,
        )
        if not am_res["ok"]:
            exit_code = 1
            spec_friction_msgs.extend(am_res["errors"])
        if args.json:
            json_payload["check_accepted_amendments"] = am_res
        else:
            for err in am_res["errors"]:
                print(f"SPEC VIOLATION: {err}")
            for item in am_res["amended_accepted_specs"]:
                rat_state = "evidenced" if item["has_evidence_rationale"] else "unacked"
                print(f"AMENDED ACCEPTED SPEC ({rat_state}): {item['id']} ({item['path']})")
            if am_res["ok"]:
                print(
                    f"OK: {len(am_res['conformance_promotions'])} conformance promotion(s), "
                    f"{len(am_res['amended_accepted_specs'])} amended accepted spec(s) against {args.base_ref}"
                )
    if args.check_polyglot_roots or (cfg.spec.enforce_polyglot_roots and (args.check or args.check_module_coverage)):
        _record_audit(
            "check_polyglot_roots",
            audit_unmapped_source_roots(root, spec_dir=eff_spec_dir, config=cfg),
            f"OK: 0 unmapped polyglot source root violations in {root}",
        )
    if args.check_module_coverage:
        _record_audit(
            "check_module_coverage",
            audit_spec_module_coverage(root, spec_dir=eff_spec_dir, config=cfg, check_ambiguous=True if args.disallow_ambiguous_ownership else None),
            f"OK: 0 spec module coverage violations in {root}",
        )
    if args.check_pending_fragments:
        p_res = validate_pending_fragments(root, spec_dir=eff_spec_dir, pending_dir=args.pending_dir, base_ref=args.base_ref, config=cfg)
        if not p_res["ok"]:
            exit_code = 1
            spec_friction_msgs.extend(p_res["errors"])
        if args.json:
            json_payload["check_pending_fragments"] = p_res
        elif p_res["ok"]:
            print(f"OK: {len(p_res['fragments'])} pending fragment(s) validated in {p_res['pending_dir']}")
        else:
            for err in p_res["errors"]:
                print(f"SPEC VIOLATION: {err}")
    if args.fail_on_pending_fragments:
        _record_audit(
            "fail_on_pending_fragments",
            check_no_pending_fragments(root, spec_dir=eff_spec_dir, pending_dir=args.pending_dir, config=cfg),
            f"OK: 0 pending fragments remain in {args.pending_dir or cfg.spec.pending_dir}",
        )
    if args.defrag:
        d_res = defrag_pending_fragments(root, spec_dir=eff_spec_dir, pending_dir=args.pending_dir, base_ref=args.base_ref, dry_run=args.dry_run, config=cfg)
        if not d_res["ok"]:
            exit_code = 1
        if args.json:
            json_payload["defrag"] = d_res
        else:
            for err in d_res["errors"]:
                print(f"SPEC VIOLATION: {err}")
            for item in d_res["manual_review_required"]:
                print(f"MANUAL REVIEW REQUIRED: {item['path']} (targets={item['targets']}): {item['reason']}")
            if d_res["ok"]:
                mode = "DRY RUN" if args.dry_run else "DEFRAG OK"
                print(f"{mode}: folded={len(d_res['folded_fragments'])}, cleared_no_spec_change={len(d_res['cleared_no_spec_change'])}, manual_review={len(d_res['manual_review_required'])}")

    if args.elicit_decision is not None:
        el_res = elicit_decision(
            root,
            args.elicit_decision,
            spec_dir=eff_spec_dir,
            hazards_dir=args.hazards_dir,
            ledger_paths=args.ledger_path,
            verify_ledger=args.verify_ledger,
            config=cfg,
        )
        if not el_res["ok"]:
            exit_code = 1
        if args.json:
            json_payload["elicit_decision"] = el_res
        elif el_res["ok"]:
            print(render_elicit_decision_markdown(el_res))
        else:
            for err in el_res["errors"]:
                print(f"SPEC VIOLATION: {err}")

    if args.context_for:
        ctx = query_spec_context(
            root,
            args.context_for,
            spec_dir=eff_spec_dir,
            hazards_dir=args.hazards_dir,
            ledger_paths=args.ledger_path,
            verify_ledger=args.verify_ledger,
            include_bodies=args.include_bodies,
            config=cfg,
        )
        if not ctx["ok"]:
            exit_code = 1
        if args.json:
            json_payload["context_for"] = ctx
        else:
            if ctx["ok"]:
                print(render_context_markdown(ctx))
            else:
                for err in ctx["errors"]:
                    print(f"SPEC VIOLATION: {err}")

    if args.verify_spec_version or args.export_snapshot or args.verify_snapshot_ledger is not None:
        snap_rc = handle_snapshot_cli(
            args, root, eff_spec_dir, cfg, json_payload,
            validate_spec_fn=validate_spec, check_index_fresh_fn=check_index_fresh,
            audit_graph_imports_fn=audit_spec_graph_imports, audit_module_coverage_fn=audit_spec_module_coverage,
            check_no_pending_fragments_fn=check_no_pending_fragments,
        )
        if snap_rc != 0:
            exit_code = 1

    if args.scaffold_missing_caps:
        if handle_scaffold_missing_caps_cli(args, root, eff_spec_dir, cfg, json_payload, scaffold_fn=scaffold_missing_caps) != 0:
            exit_code = 1

    if args.json:
        json_payload["ok"] = exit_code == 0
        print(json.dumps(json_payload, indent=2, ensure_ascii=False, allow_nan=False))

    if any((args.check, args.check_index_fresh, args.check_graph_imports, args.check_api_drift, args.check_spec_first, args.check_accepted_amendments, args.check_polyglot_roots, args.check_module_coverage, args.check_pending_fragments, args.fail_on_pending_fragments, args.verify_snapshot_ledger is not None)):
        record_friction_event(root, source=infer_friction_source(), tool="spec", outcome="fail" if exit_code else "pass", messages=spec_friction_msgs, default_code="SpecViolation", config=cfg)

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
