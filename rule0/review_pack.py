"""Commit-bound 3-Pillar PR Review Receipt & deterministic Risk-Tiered Review Router (`rule0-review-pack`, `DEC-012`).

Synthesizes mechanical evidence across `<merge_base_sha>..<git_head_sha>` from:
  - Pillar 1 — Proof of Design (SDID): `spec_first` lineage, architectural import boundaries,
    module ownership coverage, polyglot roots, public API & schema drift, accepted-spec /
    `anti_specs` / `reopen_triggers` / `HAZ-*` tamper alerts, and index/fragment hygiene.
  - Pillar 2 — Proof of Testing: AST-verified positive and negative test nodes (`DEC-009`),
    diff-wide `# rule0-ok:` exemptions, deleted/skipped/weakened tests (`DEC-013`), mock targets,
    and optional diff conditional-guard micro-mutation (`DEC-014`).
  - Pillar 3 — Proof of Evaluation: `sdid ledger --compare --strict-env-match` 4-layer
    provenance parity (`DEC-011`), `split_audit` cleanliness, and dirty-tree rejection.

Deterministically classifies diffs into Tier 0 (Fast-Track / Internal), Tier 1 (Contract / Spec Delta),
or Tier 2 (Deep Human Audit Required) and seals outputs with canonical `receipt_sha256` verified fail-closed
by `--verify-receipt <path>`.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

sys.dont_write_bytecode = True

if __package__ in (None, ""):
    _THIS_DIR = str(Path(__file__).resolve().parent)
    _THIS_ROOT = str(Path(__file__).resolve().parent.parent)
    # Remove script directory so modules like `rule0/queue.py` cannot shadow stdlib `queue`.
    sys.path[:] = [p for p in sys.path if p and str(Path(p).resolve()) != _THIS_DIR]
    if _THIS_ROOT not in sys.path:
        sys.path.insert(0, _THIS_ROOT)

from rule0._guard_test_mutation import DEFAULT_MAX_MUTANTS
from rule0._review_cold_audit import (
    build_cold_audit_attestation,
    build_cold_audit_brief,
    evaluate_cold_audit_gate,
    evaluate_cold_audit_oscillation,
    load_cold_audit_attestation_file,
    normalize_base_ref_branch,
    parse_round_counts_arg,
    render_cold_audit_brief_markdown,
    validate_cold_audit_attestation,
)
from rule0._review_pillars import (
    SHA40_RE,
    collect_diff_name_status,
    compute_commit_range_diff_sha256,
    compute_pillar_testing,
    dedup_and_sort_hotspots,
    first_changed_line_in_diff,
    inspect_working_tree_dirty_entries,
    is_under_any_dir_prefix,
    matches_module_glob,
    resolve_effective_base_ref,
    resolve_head_sha,
    resolve_merge_base_sha,
    resolve_repo_confined_relpath,
    run_git_review,
)
from rule0._review_render import (
    compute_receipt_sha256,
    extract_receipt_payload_from_text,
    render_review_receipt_markdown,
    validate_review_receipt_schema,
)
from rule0.config import (
    ConfigError,
    ProjectConfig,
    infer_friction_source,
    load_config,
    record_friction_event,
)
from rule0.plugins import PluginLoadError, run_plugin_review_pack

__all__ = [
    "build_cold_audit_attestation",
    "build_cold_audit_brief",
    "build_parser",
    "build_review_receipt",
    "compute_commit_range_diff_sha256",
    "compute_pillar_evaluation",
    "compute_receipt_sha256",
    "compute_risk_tier",
    "evaluate_cold_audit_gate",
    "evaluate_cold_audit_oscillation",
    "extract_receipt_payload_from_text",
    "main",
    "render_cold_audit_brief_markdown",
    "render_review_receipt_markdown",
    "validate_cold_audit_attestation",
    "validate_review_receipt_schema",
    "verify_review_receipt",
]


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_path, path)
    except BaseException:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


_SECURITY_HOOK_EXACT_PATHS: frozenset[str] = frozenset(
    {
        ".agents/rule0.json",
        ".rule0.json",
        ".claude/settings.json",
        ".pre-commit-config.yaml",
        ".pre-commit-hooks.yaml",
    }
)
_SECURITY_HOOK_PREFIXES: Tuple[str, ...] = (
    "enforcement/git-hooks/",
    ".githooks/",
    ".husky/",
)
_CI_RELEASE_EXACT_PATHS: frozenset[str] = frozenset(
    {
        "action.yml",
        "action.yaml",
        ".gitlab-ci.yml",
        "Jenkinsfile",
        "azure-pipelines.yml",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "Cargo.toml",
        "go.mod",
        "Dockerfile",
        "CHANGELOG.md",
        "adapters/antigravity/plugin.json",
        "scripts/rule0_self_checks.py",
    }
)
_CI_RELEASE_PREFIXES: Tuple[str, ...] = (
    ".github/workflows/",
    ".github/actions/",
    "enforcement/github-actions/",
    ".circleci/",
    ".buildkite/",
)


def classify_boundary_hotspots(
    root: Path,
    *,
    merge_base_sha: str,
    git_head_sha: str,
    diff_entries: Sequence[Tuple[str, Optional[str], str]],
    nodes_by_id: Mapping[str, Mapping[str, Any]],
    test_dirs: Sequence[str],
) -> List[Dict[str, Any]]:
    """Detect `core`-tier, hook/security boundary, and CI/build/release workflow file touches."""
    core_node_globs: Dict[str, Tuple[str, ...]] = {
        nid: tuple(node.get("module_globs") or ())
        for nid, node in sorted(nodes_by_id.items())
        if node.get("tier") == "core" and node.get("module_globs")
    }

    hotspots: List[Dict[str, Any]] = []
    for status, old_p, new_p in diff_entries:
        candidate_paths: List[Tuple[str, bool]] = [(new_p, status == "D")]
        if old_p is not None and old_p != new_p:
            candidate_paths.append((old_p, True))
        for cand_p, is_deleted_or_moved in candidate_paths:
            if is_under_any_dir_prefix(cand_p, test_dirs):
                continue

            base_name = Path(cand_p).name
            parts_lower = [p.lower() for p in Path(cand_p).parts]
            ln = 1 if is_deleted_or_moved else first_changed_line_in_diff(root, merge_base_sha, git_head_sha, cand_p)

            matched_core = sorted(
                nid for nid, globs in core_node_globs.items() if any(matches_module_glob(cand_p, g) for g in globs)
            )
            is_sec_or_hook = (
                bool(matched_core)
                or cand_p in _SECURITY_HOOK_EXACT_PATHS
                or any(cand_p.startswith(pfx) for pfx in _SECURITY_HOOK_PREFIXES)
                or base_name in ("hooks.json", "hook_python.py", "pre-commit", "pre-push")
                or fnmatch.fnmatch(base_name, "*_hooks.py")
                or fnmatch.fnmatch(base_name, "hook_*.py")
                or "security" in parts_lower[:-1]
                or (cand_p.startswith("spec/contracts/") and ("security" in base_name.lower() or "hook" in base_name.lower()))
            )
            if is_sec_or_hook:
                sym = matched_core[0] if matched_core else None
                reason_lbl = (
                    f"Modified `core`-tier node `{matched_core[0]}` module ({status})"
                    if matched_core
                    else f"Modified hook/security boundary artifact ({status})"
                )
                hotspots.append(
                    {
                        "kind": "security_or_hook_boundary",
                        "path": cand_p,
                        "line": ln,
                        "symbol": sym,
                        "detail": reason_lbl,
                    }
                )
                continue

            is_ci_or_release = (
                cand_p in _CI_RELEASE_EXACT_PATHS
                or any(cand_p.startswith(pfx) for pfx in _CI_RELEASE_PREFIXES)
                or fnmatch.fnmatch(base_name, "Dockerfile.*")
                or fnmatch.fnmatch(base_name, "docker-compose*.yml")
                or fnmatch.fnmatch(base_name, "docker-compose*.yaml")
                or (cand_p.startswith("scripts/") and "release" in base_name.lower())
            )
            if is_ci_or_release:
                hotspots.append(
                    {
                        "kind": "ci_or_release_workflow",
                        "path": cand_p,
                        "line": ln,
                        "symbol": None,
                        "detail": f"Modified CI/build/release workflow or manifest ({status})",
                    }
                )

    return hotspots


def _default_pillar_design(cfg: ProjectConfig) -> Dict[str, Any]:
    return {
        "ok": True,
        "workflow_mode": cfg.spec.workflow_mode,
        "lineage": [],
        "boundaries": {
            "ok": True,
            "graph_import_violations": [],
            "module_coverage_violations": [],
            "polyglot_root_violations": [],
        },
        "api_drift": {
            "ok": True,
            "changed_symbols": [],
            "changed_schemas": [],
            "no_spec_change_ack": False,
            "violations": [],
        },
        "tamper_alerts": {
            "amended_accepted_specs": [],
            "anti_spec_or_trigger_edits": [],
            "touched_hazards": [],
        },
        "index_hygiene": {
            "ok": True,
            "index_fresh": True,
            "pending_fragments": [],
            "violations": [],
        },
        "violations": [],
    }


def _default_pillar_evaluation() -> Dict[str, Any]:
    return {
        "applicable": False,
        "ok": True,
        "status": "NOT_APPLICABLE",
        "baseline_run_id": None,
        "candidate_run_id": None,
        "split_audit_status": "NOT_APPLICABLE",
        "env_world_sha256_match": None,
        "git_dirty": None,
        "layer_diffs": None,
        "violations": [],
    }


def _collect_plugin_design_and_eval(
    root: Path,
    cfg: ProjectConfig,
    *,
    eff_base_ref: str,
    merge_base_sha: str,
    git_head_sha: str,
    diff_entries: Sequence[Tuple[str, Optional[str], str]],
    spec_dir: Optional[str],
    hazards_dir: Optional[str],
    no_spec_change_manifest: Optional[Path | str],
    baseline_run_id: Optional[str] = None,
    candidate_run_id: Optional[str] = None,
    ledger_path: Optional[str] = None,
    require_eval: bool = False,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]], Dict[str, Any], List[str], List[str], List[str], bool, Optional[Dict[str, Any]]]:
    pillar_design: Dict[str, Any] = _default_pillar_design(cfg)
    design_hotspots: List[Dict[str, Any]] = []
    nodes_by_id: Dict[str, Any] = {}
    linked_pos_tests: List[str] = []
    linked_neg_tests: List[str] = []
    spec_test_errs: List[str] = []
    touched_any_spec = False
    pillar_evaluation: Optional[Dict[str, Any]] = None

    try:
        plugin_pack_results = run_plugin_review_pack(
            root,
            cfg,
            {
                "mode": "full",
                "eff_base_ref": eff_base_ref,
                "merge_base_sha": merge_base_sha,
                "git_head_sha": git_head_sha,
                "diff_entries": diff_entries,
                "spec_dir": spec_dir,
                "hazards_dir": hazards_dir,
                "no_spec_change_manifest": no_spec_change_manifest,
                "baseline_run_id": baseline_run_id,
                "candidate_run_id": candidate_run_id,
                "ledger_path": ledger_path,
                "require_eval": require_eval,
            },
        )
    except PluginLoadError as exc:
        raise ValueError(f"[Rule0PluginFailClosed] {exc}") from exc

    for pres in plugin_pack_results:
        if isinstance(pres.get("pillar_design"), dict):
            pillar_design = dict(pres["pillar_design"])
        if isinstance(pres.get("design_hotspots"), list):
            design_hotspots.extend(pres["design_hotspots"])
        if isinstance(pres.get("nodes_by_id"), dict):
            nodes_by_id.update(pres["nodes_by_id"])
        if isinstance(pres.get("linked_pos_tests"), list):
            linked_pos_tests.extend(pres["linked_pos_tests"])
        if isinstance(pres.get("linked_neg_tests"), list):
            linked_neg_tests.extend(pres["linked_neg_tests"])
        if isinstance(pres.get("spec_test_errs"), list):
            spec_test_errs.extend(pres["spec_test_errs"])
        if pres.get("touched_any_spec"):
            touched_any_spec = True
        if isinstance(pres.get("pillar_evaluation"), dict):
            pillar_evaluation = dict(pres["pillar_evaluation"])

    return (
        pillar_design,
        design_hotspots,
        nodes_by_id,
        linked_pos_tests,
        linked_neg_tests,
        spec_test_errs,
        touched_any_spec,
        pillar_evaluation,
    )


def compute_pillar_evaluation(
    root: Path,
    cfg: ProjectConfig,
    *,
    baseline_run_id: Optional[str],
    candidate_run_id: Optional[str],
    ledger_path_override: Optional[str],
    require_eval: bool,
) -> Dict[str, Any]:
    """Compute Pillar 3 (`pillar_evaluation`) via registered `Rule0Plugin.on_review_pack` providers."""
    has_runs = baseline_run_id is not None or candidate_run_id is not None
    if not has_runs and not require_eval:
        return _default_pillar_evaluation()
    plugin_results = run_plugin_review_pack(
        root,
        cfg,
        {
            "mode": "evaluation_only",
            "baseline_run_id": baseline_run_id,
            "candidate_run_id": candidate_run_id,
            "ledger_path": ledger_path_override,
            "require_eval": require_eval,
        },
    )
    for item in plugin_results:
        if isinstance(item.get("pillar_evaluation"), dict):
            return dict(item["pillar_evaluation"])
    raise ValueError(
        "[EvalPluginMissing] Evaluation comparison requested (--compare-runs or --require-eval) "
        "but no registered Rule0Plugin supplies Pillar 3 (pillar_evaluation)"
    )


def compute_risk_tier(
    *,
    pillar_design: Mapping[str, Any],
    pillar_testing: Mapping[str, Any],
    pillar_evaluation: Mapping[str, Any],
    attention_hotspots: Sequence[Mapping[str, Any]],
    touched_any_spec: bool = False,
) -> Tuple[int, List[str]]:
    """Deterministically classify review routing tier (`0`, `1`, or `2`) from mechanical 3-pillar signals."""
    tier2_reasons: List[str] = []

    added_ok = int(pillar_testing.get("added_rule0_ok_count") or 0)
    if added_ok > 0:
        tier2_reasons.append(f"Tier 2: Added {added_ok} '# rule0-ok:' exemption(s) in diff")

    tamper = pillar_design.get("tamper_alerts") or {}
    amended_specs = list(tamper.get("amended_accepted_specs") or ())
    if amended_specs:
        tier2_reasons.append(f"Tier 2: Amended already-accepted spec(s) ({len(amended_specs)}): {amended_specs[0]}")

    anti_edits = list(tamper.get("anti_spec_or_trigger_edits") or ())
    if anti_edits:
        tier2_reasons.append(
            f"Tier 2: Modified existing anti_specs or reopen_triggers ({len(anti_edits)}): {anti_edits[0]}"
        )

    haz_touches = list(tamper.get("touched_hazards") or ())
    if haz_touches:
        tier2_reasons.append(f"Tier 2: Touched HAZ-* hazard specification(s) ({len(haz_touches)}): {haz_touches[0]}")

    del_skip = list(pillar_testing.get("deleted_or_skipped_tests") or ())
    weak_hs = [
        h for h in attention_hotspots if h.get("kind") in ("test_deleted", "test_skipped", "test_assertion_weakened")
    ]
    if del_skip or weak_hs:
        tier2_reasons.append(
            f"Tier 2: Deleted, skipped, or weakened test assertions ({max(len(del_skip), len(weak_hs))} hotspot(s))"
        )

    sec_hook_hs = [h for h in attention_hotspots if h.get("kind") == "security_or_hook_boundary"]
    if sec_hook_hs:
        paths = ", ".join(sorted({str(h["path"]) for h in sec_hook_hs})[:4])
        tier2_reasons.append(f"Tier 2: Modified core/hook/security boundary file(s): {paths}")

    ci_rel_hs = [h for h in attention_hotspots if h.get("kind") == "ci_or_release_workflow"]
    if ci_rel_hs:
        paths = ", ".join(sorted({str(h["path"]) for h in ci_rel_hs})[:4])
        tier2_reasons.append(f"Tier 2: Modified CI/build/release workflow or manifest file(s): {paths}")

    if not pillar_design.get("ok", False):
        tier2_reasons.append(
            f"Tier 2: Pillar 1 (Proof of Design) failed with {len(pillar_design.get('violations') or ())} violation(s)"
        )
    if not pillar_testing.get("ok", False):
        tier2_reasons.append(
            f"Tier 2: Pillar 2 (Proof of Testing) failed with {len(pillar_testing.get('violations') or ())} violation(s)"
        )
    if pillar_evaluation.get("applicable") and not pillar_evaluation.get("ok", False):
        tier2_reasons.append(
            f"Tier 2: Pillar 3 (Proof of Evaluation) failed with status={pillar_evaluation.get('status')}"
        )

    if tier2_reasons:
        return 2, tier2_reasons

    tier1_reasons: List[str] = []
    api_drift = pillar_design.get("api_drift") or {}
    changed_schemas = list(api_drift.get("changed_schemas") or ())
    changed_symbols = list(api_drift.get("changed_symbols") or ())
    pending_frags = list((pillar_design.get("index_hygiene") or {}).get("pending_fragments") or ())

    if touched_any_spec or pending_frags:
        tier1_reasons.append("Tier 1: Diff adds or updates SDID specification artifacts under spec/")
    if changed_schemas:
        tier1_reasons.append(f"Tier 1: Modified JSON Schema contract(s): {', '.join(changed_schemas[:4])}")
    if changed_symbols:
        tier1_reasons.append(
            f"Tier 1: Modified public API surface or constants ({len(changed_symbols)} symbol(s))"
        )
    untested_hs = [h for h in attention_hotspots if h.get("kind") == "untested_code_diff"]
    if untested_hs:
        paths = ", ".join(sorted({str(h["path"]) for h in untested_hs})[:4])
        tier1_reasons.append(f"Tier 1: Code file(s) changed without accompanying test updates: {paths}")

    if tier1_reasons:
        return 1, tier1_reasons

    return (
        0,
        [
            "Tier 0 (Fast-Track / Internal): 0 added '# rule0-ok:' exemptions, 0 accepted-spec/hazard/boundary edits, "
            "0 public API/schema drift, and all applicable pillars passing"
        ],
    )


def build_review_receipt(
    repo_root: Path,
    *,
    base_ref: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
    output_path: Optional[Path] = None,
    allow_dirty: bool = False,
    spec_dir: Optional[str] = None,
    hazards_dir: Optional[str] = None,
    no_spec_change_manifest: Optional[Path | str] = None,
    with_static_test_audit: bool = True,
    include_mutation: bool = False,
    max_mutants: int = DEFAULT_MAX_MUTANTS,
    mutant_timeout_s: Optional[float] = None,
    min_mutation_score: Optional[float] = None,
    mutation_test_cmd: Optional[str] = None,
    baseline_run_id: Optional[str] = None,
    candidate_run_id: Optional[str] = None,
    ledger_path: Optional[str] = None,
    require_eval: bool = False,
    cold_audit_attestation_path: Optional[Path | str] = None,
) -> Dict[str, Any]:
    """Assemble and schema-validate a commit-bound 3-Pillar PR Review Receipt (`DEC-012`)."""
    root = Path(repo_root).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Target repository root does not exist: {root}")
    cfg = config if config is not None else load_config(root)

    rel_output = resolve_repo_confined_relpath(root, output_path)
    att_path_obj = (
        (Path(cold_audit_attestation_path).resolve() if Path(cold_audit_attestation_path).is_absolute() else (root / cold_audit_attestation_path).resolve())
        if cold_audit_attestation_path is not None
        else None
    )
    rel_att = resolve_repo_confined_relpath(root, att_path_obj)
    ignored_untracked = tuple(p for p in (rel_output, rel_att) if p is not None)
    dirty_entries = inspect_working_tree_dirty_entries(
        root,
        ignore_untracked_relpaths=ignored_untracked,
        ignore_untracked_skip_dirs=cfg.rule0.skip_dirs,
    )
    if dirty_entries and not allow_dirty:
        preview = ", ".join(dirty_entries[:5])
        raise ValueError(
            f"[ReceiptDirtyTree] Refusing to generate commit-bound review receipt on dirty working tree "
            f"({preview}); commit or stash changes first, or pass --allow-dirty for local preview"
        )

    git_head_sha = resolve_head_sha(root)
    eff_base_ref = resolve_effective_base_ref(root, cfg, base_ref)
    merge_base_sha, mb_err = resolve_merge_base_sha(root, eff_base_ref)
    if mb_err is not None or merge_base_sha is None or not SHA40_RE.match(merge_base_sha.lower()):
        raise ValueError(f"[ReceiptBaseRef] {mb_err or f'Unable to resolve merge-base for {eff_base_ref!r}'}")
    merge_base_sha = merge_base_sha.lower()

    exclude_rels = (rel_output,) if rel_output is not None else ()
    diff_sha256 = compute_commit_range_diff_sha256(
        root,
        merge_base_sha,
        git_head_sha,
        exclude_relpaths=exclude_rels,
    )
    diff_entries = collect_diff_name_status(
        root,
        merge_base_sha,
        git_head_sha,
        exclude_relpaths=exclude_rels,
    )

    (
        pillar_design,
        design_hotspots,
        nodes_by_id,
        linked_pos_tests,
        linked_neg_tests,
        spec_test_errs,
        touched_any_spec,
        pillar_evaluation,
    ) = _collect_plugin_design_and_eval(
        root,
        cfg,
        eff_base_ref=eff_base_ref,
        merge_base_sha=merge_base_sha,
        git_head_sha=git_head_sha,
        diff_entries=diff_entries,
        spec_dir=spec_dir,
        hazards_dir=hazards_dir,
        no_spec_change_manifest=no_spec_change_manifest,
        baseline_run_id=baseline_run_id,
        candidate_run_id=candidate_run_id,
        ledger_path=ledger_path,
        require_eval=require_eval,
    )

    if pillar_evaluation is None:
        if baseline_run_id is not None or candidate_run_id is not None or require_eval:
            raise ValueError(
                "[EvalPluginMissing] Evaluation comparison requested (--compare-runs or --require-eval) "
                "but no registered Rule0Plugin supplies Pillar 3 (pillar_evaluation)"
            )
        pillar_evaluation = _default_pillar_evaluation()

    pillar_testing, testing_hotspots = compute_pillar_testing(
        root,
        cfg,
        eff_base_ref=eff_base_ref,
        merge_base_sha=merge_base_sha,
        git_head_sha=git_head_sha,
        diff_entries=diff_entries,
        linked_pos_tests=linked_pos_tests,
        linked_neg_tests=linked_neg_tests,
        spec_test_errs=spec_test_errs,
        with_static_test_audit=with_static_test_audit,
        include_mutation=include_mutation,
        max_mutants=max_mutants,
        mutant_timeout_s=mutant_timeout_s,
        min_mutation_score=min_mutation_score,
        mutation_test_cmd=mutation_test_cmd,
    )

    boundary_hotspots = classify_boundary_hotspots(
        root,
        merge_base_sha=merge_base_sha,
        git_head_sha=git_head_sha,
        diff_entries=diff_entries,
        nodes_by_id=nodes_by_id,
        test_dirs=cfg.test_audit.test_dirs,
    )

    all_hotspots = dedup_and_sort_hotspots(
        [
            *testing_hotspots,
            *design_hotspots,
            *boundary_hotspots,
        ]
    )
    pillar_testing["added_rule0_ok_count"] = sum(
        1 for h in all_hotspots if h["kind"] == "rule0_ok_exemption"
    )

    risk_tier, risk_reasons = compute_risk_tier(
        pillar_design=pillar_design,
        pillar_testing=pillar_testing,
        pillar_evaluation=pillar_evaluation,
        attention_hotspots=all_hotspots,
        touched_any_spec=touched_any_spec,
    )

    loaded_attestation: Optional[Dict[str, Any]] = None
    attestation_err: Optional[str] = None
    if cold_audit_attestation_path is not None:
        att_p = Path(cold_audit_attestation_path)
        att_resolved = att_p.resolve() if att_p.is_absolute() else (root / att_p).resolve()
        try:
            loaded_attestation = load_cold_audit_attestation_file(att_resolved)
        except (FileNotFoundError, OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            attestation_err = str(exc)

    cold_audit_block: Optional[Dict[str, Any]] = None
    if cfg.rule0.cold_audit_policy != "off" or cold_audit_attestation_path is not None:
        cold_audit_block = evaluate_cold_audit_gate(
            root,
            cfg,
            merge_base_sha=merge_base_sha,
            git_head_sha=git_head_sha,
            diff_sha256=diff_sha256,
            diff_entries=diff_entries,
            attention_hotspots=all_hotspots,
            added_rule0_ok_count=int(pillar_testing["added_rule0_ok_count"]),
            attestation=loaded_attestation,
            attestation_error=attestation_err,
            exclude_relpaths=exclude_rels,
            expected_base_ref=eff_base_ref,
        )

    receipt: Dict[str, Any] = {
        "schema_version": "1.0",
        "git_head_sha": git_head_sha,
        "base_ref": eff_base_ref,
        "merge_base_sha": merge_base_sha,
        "diff_sha256": diff_sha256,
        "risk_tier": risk_tier,
        "risk_reasons": risk_reasons,
        "attention_hotspots": all_hotspots,
        "pillar_design": pillar_design,
        "pillar_testing": pillar_testing,
        "pillar_evaluation": pillar_evaluation,
    }
    if cold_audit_block is not None:
        receipt["cold_audit"] = cold_audit_block
    receipt["receipt_sha256"] = compute_receipt_sha256(receipt)

    schema_errs = validate_review_receipt_schema(receipt)
    if schema_errs:
        raise ValueError(f"Generated receipt failed review_receipt.schema.json validation: {'; '.join(schema_errs)}")

    return receipt


_VERIFY_RECEIPT_OPTION_KEYS: frozenset[str] = frozenset(
    {
        "config",
        "config_path",
        "spec_dir",
        "hazards_dir",
        "no_spec_change_manifest",
        "with_static_test_audit",
        "ledger_path",
        "baseline_run_id",
        "candidate_run_id",
        "require_eval",
    }
)


def verify_review_receipt(
    repo_root: Path,
    receipt_path: Path,
    *,
    expected_base_ref: Optional[str] = None,
    **options: Any,
) -> Dict[str, Any]:
    """Fail-closed verification of a JSON or Markdown PR review receipt against live committed Git & SDID state."""
    unknown_opts = set(options) - _VERIFY_RECEIPT_OPTION_KEYS
    if unknown_opts:
        raise TypeError(
            f"verify_review_receipt() got unexpected keyword argument(s): {', '.join(sorted(unknown_opts))}"
        )
    config: Optional[ProjectConfig] = options.get("config")
    config_path: Optional[Path] = options.get("config_path")
    spec_dir: Optional[str] = options.get("spec_dir")
    hazards_dir: Optional[str] = options.get("hazards_dir")
    no_spec_change_manifest: Optional[Path | str] = options.get("no_spec_change_manifest")
    with_static_test_audit: bool = bool(options.get("with_static_test_audit", True))
    ledger_path: Optional[str] = options.get("ledger_path")
    baseline_run_id: Optional[str] = options.get("baseline_run_id")
    candidate_run_id: Optional[str] = options.get("candidate_run_id")
    require_eval: bool = bool(options.get("require_eval", False))
    root = Path(repo_root).resolve()
    rpath = Path(receipt_path).resolve() if Path(receipt_path).is_absolute() else (root / receipt_path).resolve()
    errors: List[str] = []

    if not rpath.is_file():
        return {
            "ok": False,
            "receipt_path": str(rpath),
            "errors": [f"[ReceiptMissing] Receipt file does not exist: {rpath}"],
        }

    try:
        raw_text = rpath.read_text(encoding="utf-8")
        receipt = extract_receipt_payload_from_text(raw_text, source=str(rpath))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return {
            "ok": False,
            "receipt_path": str(rpath),
            "errors": [str(exc)],
        }

    schema_errs = validate_review_receipt_schema(receipt)
    if schema_errs:
        return {
            "ok": False,
            "receipt_path": str(rpath),
            "errors": schema_errs,
        }

    expected_receipt_sha = compute_receipt_sha256(receipt)
    if receipt["receipt_sha256"] != expected_receipt_sha:
        errors.append(
            f"[ReceiptTampered] Canonical receipt_sha256 mismatch: "
            f"recorded={receipt['receipt_sha256']} vs computed={expected_receipt_sha}"
        )

    cfg: Optional[ProjectConfig] = config
    if cfg is None:
        try:
            cfg = load_config(root, config_path=config_path)
        except ConfigError as exc:
            errors.append(f"[ConfigError] {exc}")

    rel_receipt = resolve_repo_confined_relpath(root, rpath)
    skip_dirs_for_dirty = cfg.rule0.skip_dirs if cfg is not None else ()
    try:
        dirty_entries = inspect_working_tree_dirty_entries(
            root,
            ignore_untracked_relpath=rel_receipt,
            ignore_untracked_skip_dirs=skip_dirs_for_dirty,
        )
    except ValueError as exc:
        errors.append(str(exc))
        dirty_entries = []

    if dirty_entries:
        errors.append(
            f"[ReceiptDirtyTree] Working tree is dirty ({', '.join(dirty_entries[:5])}); "
            "--verify-receipt requires a clean committed working tree"
        )

    try:
        live_head = resolve_head_sha(root)
    except ValueError as exc:
        errors.append(str(exc))
        live_head = ""

    if live_head and live_head != receipt["git_head_sha"]:
        errors.append(
            f"[ReceiptStaleHead] Live Git HEAD ({live_head}) does not match receipt git_head_sha ({receipt['git_head_sha']})"
        )

    recorded_base_ref = str(receipt["base_ref"])
    if expected_base_ref is not None and normalize_base_ref_branch(expected_base_ref) != normalize_base_ref_branch(
        recorded_base_ref
    ):
        errors.append(
            f"[ReceiptBaseRefMismatch] Receipt base_ref ({recorded_base_ref!r}) does not match "
            f"requested --base-ref ({str(expected_base_ref).strip()!r})"
        )

    eff_live_base_ref = recorded_base_ref
    live_mb, mb_err = resolve_merge_base_sha(root, recorded_base_ref)
    if (
        (mb_err is not None or live_mb is None)
        and expected_base_ref is not None
        and normalize_base_ref_branch(expected_base_ref) == normalize_base_ref_branch(recorded_base_ref)
    ):
        cand_base = str(expected_base_ref).strip()
        live_mb, mb_err = resolve_merge_base_sha(root, cand_base)
        if mb_err is None and live_mb is not None:
            eff_live_base_ref = cand_base
    if mb_err is not None or live_mb is None:
        errors.append(f"[ReceiptStaleMergeBase] {mb_err or f'Cannot resolve base_ref {recorded_base_ref!r}'}")
    elif live_mb.lower() != receipt["merge_base_sha"]:
        errors.append(
            f"[ReceiptStaleMergeBase] Live merge-base ({live_mb.lower()}) against {recorded_base_ref!r} "
            f"does not match receipt merge_base_sha ({receipt['merge_base_sha']})"
        )

    live_diff_matched = False
    exclude_rels = (rel_receipt,) if rel_receipt is not None else ()
    if live_head and live_mb:
        try:
            live_diff_sha = compute_commit_range_diff_sha256(
                root,
                live_mb.lower(),
                live_head,
                exclude_relpaths=exclude_rels,
            )
            if live_diff_sha != receipt["diff_sha256"]:
                errors.append(
                    f"[ReceiptDiffMismatch] Live diff_sha256 ({live_diff_sha}) does not match "
                    f"receipt diff_sha256 ({receipt['diff_sha256']})"
                )
            else:
                live_diff_matched = True
        except ValueError as exc:
            errors.append(str(exc))

    min_expected_tier, _min_reasons = compute_risk_tier(
        pillar_design=receipt["pillar_design"],
        pillar_testing=receipt["pillar_testing"],
        pillar_evaluation=receipt["pillar_evaluation"],
        attention_hotspots=receipt["attention_hotspots"],
        touched_any_spec=False,
    )
    if int(receipt["risk_tier"]) < min_expected_tier:
        errors.append(
            f"[ReceiptTierTampered] Recorded risk_tier ({receipt['risk_tier']}) is lower than "
            f"required minimum tier ({min_expected_tier}) for recorded hotspots/pillars"
        )

    # Recompute live Pillar 1, Pillar 2 (static + diff), hotspots, touched_any_spec, Pillar 3, and risk_tier
    if cfg is not None and live_head and live_mb and live_head == receipt["git_head_sha"] and live_diff_matched:
        mb_lower = live_mb.lower()
        try:
            live_diff_entries = collect_diff_name_status(
                root,
                mb_lower,
                live_head,
                exclude_relpaths=exclude_rels,
            )
            (
                live_design,
                design_hotspots,
                nodes_by_id,
                linked_pos_tests,
                linked_neg_tests,
                spec_test_errs,
                live_touched_any_spec,
                _live_eval_unused,
            ) = _collect_plugin_design_and_eval(
                root,
                cfg,
                eff_base_ref=eff_live_base_ref,
                merge_base_sha=mb_lower,
                git_head_sha=live_head,
                diff_entries=live_diff_entries,
                spec_dir=spec_dir,
                hazards_dir=hazards_dir,
                no_spec_change_manifest=no_spec_change_manifest,
            )
            live_testing, testing_hotspots = compute_pillar_testing(
                root,
                cfg,
                eff_base_ref=eff_live_base_ref,
                merge_base_sha=mb_lower,
                git_head_sha=live_head,
                diff_entries=live_diff_entries,
                linked_pos_tests=linked_pos_tests,
                linked_neg_tests=linked_neg_tests,
                spec_test_errs=spec_test_errs,
                with_static_test_audit=with_static_test_audit,
                include_mutation=False,
                max_mutants=DEFAULT_MAX_MUTANTS,
                mutant_timeout_s=None,
                min_mutation_score=None,
                mutation_test_cmd=None,
            )
            boundary_hotspots = classify_boundary_hotspots(
                root,
                merge_base_sha=mb_lower,
                git_head_sha=live_head,
                diff_entries=live_diff_entries,
                nodes_by_id=nodes_by_id,
                test_dirs=cfg.test_audit.test_dirs,
            )
            live_hotspots = dedup_and_sort_hotspots([*testing_hotspots, *design_hotspots, *boundary_hotspots])
            live_added_ok = sum(1 for h in live_hotspots if h["kind"] == "rule0_ok_exemption")
            live_testing["added_rule0_ok_count"] = live_added_ok

            rec_eval = receipt["pillar_evaluation"]
            eff_base_run = baseline_run_id if baseline_run_id is not None else rec_eval.get("baseline_run_id")
            eff_cand_run = candidate_run_id if candidate_run_id is not None else rec_eval.get("candidate_run_id")
            if baseline_run_id is not None and rec_eval.get("baseline_run_id") != baseline_run_id:
                errors.append(
                    f"[ReceiptTampered] Recorded baseline_run_id ({rec_eval.get('baseline_run_id')!r}) "
                    f"does not match requested --baseline-run ({baseline_run_id!r})"
                )
            if candidate_run_id is not None and rec_eval.get("candidate_run_id") != candidate_run_id:
                errors.append(
                    f"[ReceiptTampered] Recorded candidate_run_id ({rec_eval.get('candidate_run_id')!r}) "
                    f"does not match requested --candidate-run ({candidate_run_id!r})"
                )
            eff_req_eval = bool(require_eval or rec_eval.get("applicable"))
            live_eval: Dict[str, Any] = dict(rec_eval)
            if eff_req_eval or eff_base_run is not None or eff_cand_run is not None:
                try:
                    live_eval = compute_pillar_evaluation(
                        root,
                        cfg,
                        baseline_run_id=eff_base_run,
                        candidate_run_id=eff_cand_run,
                        ledger_path_override=ledger_path,
                        require_eval=eff_req_eval,
                    )
                    if bool(rec_eval.get("ok")) and not bool(live_eval.get("ok")):
                        errors.append(
                            f"[ReceiptTampered] Receipt claims pillar_evaluation.ok=true, "
                            f"but live Pillar 3 failed (status={live_eval.get('status')})"
                        )
                    elif not bool(rec_eval.get("applicable")) and bool(live_eval.get("applicable")):
                        errors.append(
                            "[ReceiptTampered] Receipt omitted applicable Pillar 3 evaluation comparison"
                        )
                except (FileNotFoundError, ValueError, KeyError) as exc:
                    errors.append(f"[ReceiptTampered] Live Pillar 3 verification failed: {exc}")

            rec_mut = receipt["pillar_testing"].get("mutation_audit")
            rec_mut_ok = True if not isinstance(rec_mut, dict) else bool(rec_mut.get("ok", False))
            eff_testing_for_tier = dict(live_testing, ok=bool(live_testing["ok"] and rec_mut_ok))
            live_risk_tier, _live_reasons = compute_risk_tier(
                pillar_design=live_design,
                pillar_testing=eff_testing_for_tier,
                pillar_evaluation=live_eval,
                attention_hotspots=live_hotspots,
                touched_any_spec=live_touched_any_spec,
            )

            if int(receipt["risk_tier"]) < live_risk_tier and not any(
                e.startswith("[ReceiptTierTampered]") for e in errors
            ):
                errors.append(
                    f"[ReceiptTierTampered] Recorded risk_tier ({receipt['risk_tier']}) is lower than "
                    f"live required risk_tier ({live_risk_tier}) for committed diff {mb_lower[:12]}..{live_head[:12]}"
                )

            if int(receipt["pillar_testing"]["added_rule0_ok_count"]) != live_added_ok:
                errors.append(
                    f"[ReceiptTampered] Recorded pillar_testing.added_rule0_ok_count "
                    f"({receipt['pillar_testing']['added_rule0_ok_count']}) does not match live diff ({live_added_ok})"
                )
            if list(receipt["pillar_testing"]["deleted_or_skipped_tests"]) != list(
                live_testing["deleted_or_skipped_tests"]
            ):
                errors.append(
                    "[ReceiptTampered] Recorded pillar_testing.deleted_or_skipped_tests does not match live diff"
                )
            if receipt["pillar_design"]["tamper_alerts"] != live_design["tamper_alerts"]:
                errors.append("[ReceiptTampered] Recorded pillar_design.tamper_alerts does not match live diff")
            if receipt["pillar_design"]["api_drift"] != live_design["api_drift"]:
                errors.append("[ReceiptTampered] Recorded pillar_design.api_drift does not match live diff")
            if receipt["pillar_design"]["boundaries"] != live_design["boundaries"]:
                errors.append("[ReceiptTampered] Recorded pillar_design.boundaries does not match live diff")
            if receipt["pillar_design"].get("external_contracts") != live_design.get("external_contracts"):
                errors.append("[ReceiptTampered] Recorded pillar_design.external_contracts does not match live diff")
            if receipt["pillar_design"].get("co_amendment_prompts") != live_design.get("co_amendment_prompts"):
                errors.append("[ReceiptTampered] Recorded pillar_design.co_amendment_prompts does not match live diff")
            if receipt["attention_hotspots"] != live_hotspots:
                errors.append(
                    f"[ReceiptTampered] Recorded attention_hotspots ({len(receipt['attention_hotspots'])}) "
                    f"does not match live diff hotspots ({len(live_hotspots)})"
                )
            if bool(receipt["pillar_design"]["ok"]) and not bool(live_design["ok"]):
                errors.append(
                    f"[ReceiptTampered] Receipt claims pillar_design.ok=true, but live Pillar 1 failed "
                    f"({len(live_design['violations'])} violation(s): {live_design['violations'][0]})"
                )
            if bool(receipt["pillar_testing"]["ok"]) and not bool(live_testing["ok"]):
                errors.append(
                    f"[ReceiptTampered] Receipt claims pillar_testing.ok=true, but live Pillar 2 failed "
                    f"({len(live_testing['violations'])} violation(s): {live_testing['violations'][0]})"
                )
            rec_cold = receipt.get("cold_audit")
            if cfg.rule0.cold_audit_policy != "off" or isinstance(rec_cold, Mapping):
                if cfg.rule0.cold_audit_policy != "off" and not isinstance(rec_cold, Mapping):
                    errors.append(
                        f"[ReceiptTampered] Receipt is missing cold_audit block while "
                        f"rule0.cold_audit_policy={cfg.rule0.cold_audit_policy!r}"
                    )
                rec_att = rec_cold.get("attestation") if isinstance(rec_cold, Mapping) else None
                live_cold = evaluate_cold_audit_gate(
                    root,
                    cfg,
                    merge_base_sha=mb_lower,
                    git_head_sha=live_head,
                    diff_sha256=receipt["diff_sha256"],
                    diff_entries=live_diff_entries,
                    attention_hotspots=live_hotspots,
                    added_rule0_ok_count=live_added_ok,
                    attestation=rec_att if isinstance(rec_att, Mapping) else None,
                    exclude_relpaths=exclude_rels,
                    expected_base_ref=str(receipt.get("base_ref") or ""),
                )
                if isinstance(rec_cold, Mapping):
                    for fld in (
                        "policy",
                        "triggered",
                        "triggers",
                        "added_prod_loc",
                        "new_prod_modules",
                        "status",
                        "ok",
                    ):
                        if rec_cold.get(fld) != live_cold.get(fld):
                            errors.append(
                                f"[ReceiptTampered] Recorded cold_audit.{fld} ({rec_cold.get(fld)!r}) "
                                f"does not match live evaluation ({live_cold.get(fld)!r})"
                            )
                if not live_cold["ok"]:
                    errors.extend(live_cold["violations"] or ["[ColdAuditRequired] Live pre-merge cold-audit gate failed"])
                elif isinstance(rec_cold, Mapping) and not bool(rec_cold.get("ok")):
                    errors.append("[ReceiptPillarFailed] Pre-merge Cold Audit recorded ok=false")
        except ValueError as exc:
            errors.append(str(exc))

    if not receipt["pillar_design"]["ok"]:
        errors.append("[ReceiptPillarFailed] Pillar 1 (Proof of Design) recorded ok=false")
    if not receipt["pillar_testing"]["ok"]:
        errors.append("[ReceiptPillarFailed] Pillar 2 (Proof of Testing) recorded ok=false")
    if receipt["pillar_evaluation"]["applicable"] and not receipt["pillar_evaluation"]["ok"]:
        errors.append(
            f"[ReceiptPillarFailed] Pillar 3 (Proof of Evaluation) recorded ok=false "
            f"(status={receipt['pillar_evaluation']['status']})"
        )
    rec_cold_top = receipt.get("cold_audit")
    if isinstance(rec_cold_top, Mapping) and not bool(rec_cold_top.get("ok")) and not any(
        "ColdAudit" in e or "Cold Audit" in e for e in errors
    ):
        errors.append("[ReceiptPillarFailed] Pre-merge Cold Audit recorded ok=false")

    return {
        "ok": len(errors) == 0,
        "receipt_path": str(rpath),
        "git_head_sha": receipt["git_head_sha"],
        "merge_base_sha": receipt["merge_base_sha"],
        "diff_sha256": receipt["diff_sha256"],
        "receipt_sha256": receipt["receipt_sha256"],
        "risk_tier": receipt["risk_tier"],
        "errors": errors,
    }


def _all_pillars_ok(receipt: Mapping[str, Any]) -> bool:
    p1_ok = bool(receipt["pillar_design"]["ok"])
    p2_ok = bool(receipt["pillar_testing"]["ok"])
    p3 = receipt["pillar_evaluation"]
    p3_ok = True if not p3["applicable"] else bool(p3["ok"])
    cold = receipt.get("cold_audit")
    cold_ok = True if not isinstance(cold, Mapping) else bool(cold.get("ok"))
    return p1_ok and p2_ok and p3_ok and cold_ok


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Assemble or verify a commit-bound 3-Pillar PR Review Receipt with Tier 0/1/2 risk routing (DEC-012)."
    )
    parser.add_argument("--repo-root", type=str, default=".", help="Target repository root (default: .)")
    parser.add_argument("--config", type=str, default=None, help="Explicit path to rule0.json")
    parser.add_argument(
        "--base-ref",
        type=str,
        default=None,
        help="Base Git ref for <merge-base>..HEAD diff evaluation (default: integration/default branch)",
    )
    parser.add_argument("--output", type=str, default=None, help="Atomically write rendered receipt to PATH")
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format when --json is not set (default: markdown)",
    )
    parser.add_argument("--json", action="store_true", help="Emit structured JSON conforming to review_receipt.schema.json")
    parser.add_argument(
        "--verify-receipt",
        type=str,
        default=None,
        metavar="PATH",
        help="Verify a JSON or Markdown review receipt fail-closed against live committed Git HEAD and diff",
    )
    parser.add_argument(
        "--allow-dirty",
        action="store_true",
        help="Allow generating a local preview receipt when the working tree has uncommitted changes",
    )
    parser.add_argument("--spec-dir", type=str, default=None, help="Override spec directory relative to --repo-root")
    parser.add_argument("--hazards-dir", type=str, default=None, help="Override optional Layer 6 hazards directory")
    parser.add_argument(
        "--no-spec-change-manifest",
        type=str,
        default=None,
        help="Optional diff-SHA-256-bound JSON manifest acknowledging no_spec_change",
    )
    parser.add_argument(
        "--with-static-test-audit",
        dest="with_static_test_audit",
        action="store_true",
        default=True,
        help="Include DEC-013 static anti-tautology & zero-assertion audit in Pillar 2 (default: enabled)",
    )
    parser.add_argument(
        "--no-static-test-audit",
        dest="with_static_test_audit",
        action="store_false",
        help="Skip full-suite static test audit while keeping diff test-weakening & hotspot checks active",
    )
    parser.add_argument(
        "--include-mutation",
        "--with-mutation",
        dest="include_mutation",
        action="store_true",
        help="Run DEC-014 diff conditional-guard micro-mutation and embed K/N score in Pillar 2",
    )
    parser.add_argument(
        "--max-mutants",
        type=int,
        default=DEFAULT_MAX_MUTANTS,
        help=f"Maximum candidate diff mutants when --include-mutation is enabled (default: {DEFAULT_MAX_MUTANTS})",
    )
    parser.add_argument(
        "--mutant-timeout-s",
        type=float,
        default=None,
        help="Explicit per-mutant timeout in seconds when --include-mutation is enabled",
    )
    parser.add_argument(
        "--min-mutation-score",
        type=float,
        default=None,
        help="Optional minimum mutation score ratio (0.0..1.0) required when --include-mutation is enabled",
    )
    parser.add_argument(
        "--mutation-test-cmd",
        type=str,
        default=None,
        help="Optional explicit test command (shell=False argv tokens) for --include-mutation",
    )
    parser.add_argument(
        "--compare-runs",
        nargs=2,
        default=None,
        metavar=("BASELINE_RUN_ID", "CANDIDATE_RUN_ID"),
        help="Compare baseline and candidate ledger runs under --strict-env-match for Pillar 3 (DEC-011)",
    )
    parser.add_argument("--baseline-run", type=str, default=None, help="Baseline ledger run_id for Pillar 3 comparison")
    parser.add_argument("--candidate-run", type=str, default=None, help="Candidate ledger run_id for Pillar 3 comparison")
    parser.add_argument("--ledger-path", type=str, default=None, help="Explicit JSONL experiment ledger path for Pillar 3")
    parser.add_argument(
        "--require-eval",
        action="store_true",
        help="Fail closed unless Pillar 3 evaluation comparison is supplied and passes cleanly",
    )
    parser.add_argument(
        "--cold-audit-attestation",
        type=str,
        default=None,
        metavar="PATH",
        help="Path to a commit-bound Diff-Scoped Cold-Audit attestation JSON to embed and verify (#289)",
    )
    parser.add_argument(
        "--record-cold-audit",
        type=str,
        default=None,
        metavar="PATH",
        help="Write a commit- and diff-SHA-256-bound Diff-Scoped Cold-Audit attestation JSON to PATH and exit (#289)",
    )
    parser.add_argument(
        "--p0-findings",
        type=int,
        default=0,
        help="With --record-cold-audit, count of unresolved P0 findings (must be 0 to pass enforce gate)",
    )
    parser.add_argument(
        "--p1-findings",
        type=int,
        default=0,
        help="With --record-cold-audit, count of unresolved P1 findings (must be 0 to pass enforce gate)",
    )
    parser.add_argument(
        "--auditor-notes",
        type=str,
        default="",
        help="With --record-cold-audit, short summary note from the zero-context auditor",
    )
    parser.add_argument(
        "--check-cold-audit-oscillation",
        type=str,
        default=None,
        metavar="COUNTS",
        help="Evaluate comma-separated Mode B cold-audit blocking P1 counts (e.g. '5,6,6') and exit 1 if the oscillation circuit-breaker triggers (#401)",
    )
    parser.add_argument(
        "--max-stalled-rounds",
        type=int,
        default=2,
        help="With --check-cold-audit-oscillation, consecutive non-decreasing transitions before triggering circuit-breaker (default: 2)",
    )
    parser.add_argument(
        "--cold-audit-brief",
        action="store_true",
        help="Emit a deterministic, diff-tailored Presumption-of-Guilt Cold-Audit Brief (Markdown or --json) and exit",
    )
    return parser


def _resolve_compare_run_pair(args: argparse.Namespace) -> Tuple[Optional[str], Optional[str]]:
    pair_from_flag: Optional[Tuple[str, str]] = None
    if args.compare_runs is not None:
        b0 = str(args.compare_runs[0]).strip()
        c0 = str(args.compare_runs[1]).strip()
        if not b0 or not c0:
            raise ValueError("--compare-runs requires two non-empty run IDs")
        pair_from_flag = (b0, c0)

    b_single = str(args.baseline_run).strip() if args.baseline_run is not None else None
    c_single = str(args.candidate_run).strip() if args.candidate_run is not None else None
    if (b_single is None) != (c_single is None):
        raise ValueError("--baseline-run and --candidate-run must be provided together")
    if b_single is not None and (not b_single or not c_single):
        raise ValueError("--baseline-run and --candidate-run must be non-empty")

    if pair_from_flag is not None and b_single is not None and pair_from_flag != (b_single, c_single):
        raise ValueError("--compare-runs conflicts with --baseline-run / --candidate-run")

    if pair_from_flag is not None:
        return pair_from_flag
    return b_single, c_single


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    emit_json = bool(args.json or args.format == "json")
    root = Path(args.repo_root).resolve()

    if args.check_cold_audit_oscillation is not None:
        try:
            round_counts = parse_round_counts_arg(args.check_cold_audit_oscillation)
            osc = evaluate_cold_audit_oscillation(
                round_counts,
                max_stalled_transitions=args.max_stalled_rounds,
            )
        except ValueError as exc:
            if emit_json:
                print(json.dumps({"ok": False, "error": str(exc)}, indent=2, allow_nan=False))
            else:
                print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        if emit_json:
            print(json.dumps({"ok": not osc["triggered"], **osc}, indent=2, sort_keys=True, allow_nan=False))
        else:
            tag = "CIRCUIT-BREAKER TRIGGERED" if osc["triggered"] else osc["status"]
            seq = " -> ".join(str(x) for x in osc["rounds"])
            reasons_txt = f" ({', '.join(osc['reasons'])})" if osc["reasons"] else ""
            print(f"[ColdAuditOscillation] {tag}: rounds=[{seq}]{reasons_txt}")
            print(f"  Recommendation: {osc['recommendation']}")
        return 1 if osc["triggered"] else 0

    if args.cold_audit_brief:
        try:
            cfg = load_config(root, config_path=Path(args.config) if args.config else None)
            out_path = (
                (Path(args.output).resolve() if Path(args.output).is_absolute() else (root / args.output).resolve())
                if args.output
                else None
            )
            brief = build_cold_audit_brief(
                root,
                base_ref=args.base_ref,
                config=cfg,
                allow_dirty=bool(args.allow_dirty),
                output_path=out_path,
            )
            rendered_brief = (
                json.dumps({"ok": True, **brief}, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"
                if emit_json
                else str(brief["prompt_markdown"])
            )
            if out_path is not None:
                _atomic_write_text(out_path, rendered_brief)
        except (ConfigError, FileNotFoundError, ValueError, OSError) as exc:
            if emit_json:
                print(json.dumps({"ok": False, "repo_root": str(root), "error": str(exc)}, indent=2, allow_nan=False))
            else:
                print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        print(rendered_brief, end="" if rendered_brief.endswith("\n") else "\n")
        return 0

    if args.record_cold_audit is not None:
        try:
            cfg = load_config(root, config_path=Path(args.config) if args.config else None)
            att_out = (
                Path(args.record_cold_audit).resolve()
                if Path(args.record_cold_audit).is_absolute()
                else (root / args.record_cold_audit).resolve()
            )
            rel_att = resolve_repo_confined_relpath(root, att_out)
            if rel_att is not None:
                tracked_probe = run_git_review(root, ["ls-files", "--error-unmatch", "--", rel_att], timeout=10.0)
                if tracked_probe.returncode == 0:
                    raise ValueError(
                        f"[ColdAuditTrackedPath] Refusing to write cold-audit attestation to git-tracked path "
                        f"{rel_att!r}; write outside the tracked working tree (e.g. .git/cold_audit_attestation.json)"
                    )
            dirty_entries = inspect_working_tree_dirty_entries(
                root,
                ignore_untracked_relpath=rel_att,
                ignore_untracked_skip_dirs=cfg.rule0.skip_dirs,
            )
            if dirty_entries and not args.allow_dirty:
                raise ValueError(
                    f"[ColdAuditDirtyTree] Refusing to seal cold-audit attestation on dirty working tree "
                    f"({', '.join(dirty_entries[:5])}); commit changes first"
                )
            git_head_sha = resolve_head_sha(root)
            eff_base_ref = resolve_effective_base_ref(root, cfg, args.base_ref)
            merge_base_sha, mb_err = resolve_merge_base_sha(root, eff_base_ref)
            if mb_err is not None or merge_base_sha is None:
                raise ValueError(f"[ColdAuditBaseRef] {mb_err or f'Unable to resolve merge-base for {eff_base_ref!r}'}")
            diff_sha256 = compute_commit_range_diff_sha256(
                root,
                merge_base_sha.lower(),
                git_head_sha,
            )
            att_payload = build_cold_audit_attestation(
                git_head_sha=git_head_sha,
                base_ref=eff_base_ref,
                merge_base_sha=merge_base_sha.lower(),
                diff_sha256=diff_sha256,
                findings_p0=args.p0_findings,
                findings_p1=args.p1_findings,
                notes=args.auditor_notes,
            )
            _atomic_write_text(
                att_out,
                json.dumps(att_payload, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n",
            )
            cold_messages = (
                ["[ColdAuditP0]"] * int(att_payload["findings_p0"])
                + ["[ColdAuditP1]"] * int(att_payload["findings_p1"])
            )
            record_friction_event(
                root,
                source="cold_audit",
                tool="cold_audit",
                outcome="fail" if cold_messages else "pass",
                messages=cold_messages,
                config=cfg,
            )
        except (ConfigError, FileNotFoundError, ValueError, OSError) as exc:
            if emit_json:
                print(json.dumps({"ok": False, "error": str(exc)}, indent=2, allow_nan=False))
            else:
                print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        if emit_json:
            print(json.dumps({"ok": True, "attestation_path": str(att_out), "attestation": att_payload}, indent=2, sort_keys=True, allow_nan=False))
        else:
            print(
                f"OK: Sealed cold-audit attestation {att_out} "
                f"(HEAD={att_payload['git_head_sha'][:12]}, p0={att_payload['findings_p0']}, p1={att_payload['findings_p1']})"
            )
        return 0 if (att_payload["findings_p0"] == 0 and att_payload["findings_p1"] == 0) else 1

    if args.verify_receipt is not None:
        try:
            ver_base_run, ver_cand_run = _resolve_compare_run_pair(args)
        except ValueError as exc:
            res = {
                "ok": False,
                "receipt_path": str(
                    Path(args.verify_receipt).resolve()
                    if Path(args.verify_receipt).is_absolute()
                    else (root / args.verify_receipt).resolve()
                ),
                "errors": [str(exc)],
            }
        else:
            res = verify_review_receipt(
                root,
                Path(args.verify_receipt),
                expected_base_ref=args.base_ref,
                config_path=Path(args.config) if args.config else None,
                spec_dir=args.spec_dir,
                hazards_dir=args.hazards_dir,
                no_spec_change_manifest=args.no_spec_change_manifest,
                with_static_test_audit=bool(args.with_static_test_audit),
                ledger_path=args.ledger_path,
                baseline_run_id=ver_base_run,
                candidate_run_id=ver_cand_run,
                require_eval=bool(args.require_eval),
            )
        if emit_json:
            print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
        elif res["ok"]:
            print(
                f"OK: Verified review receipt {res['receipt_path']} "
                f"(HEAD={res['git_head_sha'][:12]}, tier={res['risk_tier']}, sha256={res['receipt_sha256'][:16]}...)"
            )
        else:
            for err in res["errors"]:
                print(f"RECEIPT VERIFICATION FAILED: {err}", file=sys.stderr)
        return 0 if res["ok"] else 1

    try:
        cfg = load_config(root, config_path=Path(args.config) if args.config else None)
        base_run, cand_run = _resolve_compare_run_pair(args)
        out_path = (
            (Path(args.output).resolve() if Path(args.output).is_absolute() else (root / args.output).resolve())
            if args.output
            else None
        )
        receipt = build_review_receipt(
            root,
            base_ref=args.base_ref,
            config=cfg,
            output_path=out_path,
            allow_dirty=bool(args.allow_dirty),
            spec_dir=args.spec_dir,
            hazards_dir=args.hazards_dir,
            no_spec_change_manifest=args.no_spec_change_manifest,
            with_static_test_audit=bool(args.with_static_test_audit),
            include_mutation=bool(args.include_mutation),
            max_mutants=args.max_mutants,
            mutant_timeout_s=args.mutant_timeout_s,
            min_mutation_score=args.min_mutation_score,
            mutation_test_cmd=args.mutation_test_cmd,
            baseline_run_id=base_run,
            candidate_run_id=cand_run,
            ledger_path=args.ledger_path,
            require_eval=bool(args.require_eval),
            cold_audit_attestation_path=args.cold_audit_attestation,
        )
    except (ConfigError, FileNotFoundError, ValueError, OSError) as exc:
        if emit_json:
            print(json.dumps({"ok": False, "repo_root": str(root), "error": str(exc)}, indent=2, allow_nan=False))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    rendered = (
        json.dumps(receipt, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"
        if emit_json
        else render_review_receipt_markdown(receipt)
    )
    if out_path is not None:
        _atomic_write_text(out_path, rendered)
    print(rendered, end="" if rendered.endswith("\n") else "\n")

    pillars_ok = _all_pillars_ok(receipt)
    cold_viols = (
        receipt["cold_audit"].get("violations", ())
        if isinstance(receipt.get("cold_audit"), Mapping)
        else ()
    )
    all_viols = [
        *receipt["pillar_design"]["violations"],
        *receipt["pillar_testing"]["violations"],
        *receipt["pillar_evaluation"]["violations"],
        *cold_viols,
    ]
    record_friction_event(
        root,
        source=infer_friction_source(),
        tool="review_pack",
        outcome="pass" if pillars_ok else "fail",
        messages=all_viols,
        default_code="ReviewPackFailure",
        config=cfg,
    )
    return 0 if pillars_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
