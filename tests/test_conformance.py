"""Conformance test suite executing 100% of `spec/conformance/*.json` fixtures and validating `spec/schemas/*.schema.json`."""

from __future__ import annotations

import copy
import json
import math
from pathlib import Path
import re
import tempfile
from typing import Any, Dict, List
import unittest

from rule0._guard_hooks import check_cross_repo_gh_leak_guard, check_pr_integration_command_guard
from rule0._guard_pr_author import check_public_pr_author_guard
from rule0.config import ConfigError, load_config
from rule0.guard import _check_dockerignore_airgap, handle_hook_payload
from tests._sdid_test_helper import ensure_sdid_plugin_registered

if not ensure_sdid_plugin_registered():
    raise unittest.SkipTest("Optional companion `sdid` package (https://github.com/rwalsh849/rule0-sdid) not installed")

from sdid._spec_yaml import SpecGuardError, parse_yaml_subset_frontmatter
from sdid.ledger import (
    VALID_RUN_STATUSES,
    compute_canonical_json_sha256,
    compute_env_provenance_sha256,
    validate_ledger_row_status,
    verify_env_provenance_block,
)
from sdid.spec import compile_index, defrag_pending_fragments, validate_spec

REPO_ROOT = Path(__file__).resolve().parent.parent
SPEC_DIR = REPO_ROOT / "spec"
SCHEMAS_DIR = SPEC_DIR / "schemas"
CONFORMANCE_DIR = SPEC_DIR / "conformance"

REQUIRED_NEW_SCHEMAS = (
    "ledger_row.schema.json",
    "split_audit.schema.json",
    "locked_checkpoints.schema.json",
    "env_provenance.schema.json",
    "spec_graph.schema.json",
    "sdid_ack.schema.json",
)

SEMANTIC_ONLY_INVALID_CONFIG_IDS = frozenset(
    {
        "cfg-invalid-overlapping-split-audit-phases",
    }
)


def _matches_json_type(val: Any, expected: str) -> bool:
    if expected == "null":
        return val is None
    if expected == "boolean":
        return isinstance(val, bool)
    if expected == "integer":
        return isinstance(val, int) and not isinstance(val, bool)
    if expected == "number":
        return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))
    if expected == "string":
        return isinstance(val, str)
    if expected == "array":
        return isinstance(val, list)
    if expected == "object":
        return isinstance(val, dict)
    return False


def _enum_contains(enum_vals: List[Any], value: Any) -> bool:
    for cand in enum_vals:
        if isinstance(value, bool) or isinstance(cand, bool):
            if type(value) is type(cand) and value == cand:
                return True
        elif isinstance(value, (int, float)) and isinstance(cand, (int, float)):
            if value == cand:
                return True
        elif type(value) is type(cand) and value == cand:
            return True
    return False


def _validate_json_schema(value: Any, schema: Dict[str, Any], *, path: str = "$") -> List[str]:
    """Pure-stdlib recursive JSON Schema validator covering all keywords used in spec/schemas/."""
    errors: List[str] = []
    expected_type = schema.get("type")
    if expected_type is not None:
        allowed_types = expected_type if isinstance(expected_type, list) else [expected_type]
        if not any(_matches_json_type(value, t) for t in allowed_types):
            return [f"{path}: expected type {allowed_types}, got {type(value).__name__} ({value!r})"]

    enum_vals = schema.get("enum")
    if isinstance(enum_vals, list) and not _enum_contains(enum_vals, value):
        errors.append(f"{path}: value {value!r} not in enum {enum_vals}")

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        minimum = schema.get("minimum")
        if isinstance(minimum, (int, float)) and value < minimum:
            errors.append(f"{path}: value {value!r} < minimum {minimum}")
        excl_min = schema.get("exclusiveMinimum")
        if isinstance(excl_min, (int, float)) and value <= excl_min:
            errors.append(f"{path}: value {value!r} <= exclusiveMinimum {excl_min}")

    if isinstance(value, str):
        min_len = schema.get("minLength")
        if isinstance(min_len, int) and len(value) < min_len:
            errors.append(f"{path}: length {len(value)} < minLength {min_len}")
        pat = schema.get("pattern")
        if isinstance(pat, str) and not re.search(pat, value):
            errors.append(f"{path}: string {value!r} does not match pattern {pat!r}")

    if isinstance(value, list):
        min_items = schema.get("minItems")
        if isinstance(min_items, int) and len(value) < min_items:
            errors.append(f"{path}: array length {len(value)} < minItems {min_items}")
        max_items = schema.get("maxItems")
        if isinstance(max_items, int) and len(value) > max_items:
            errors.append(f"{path}: array length {len(value)} > maxItems {max_items}")
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(value):
                errors.extend(_validate_json_schema(item, item_schema, path=f"{path}[{idx}]"))

    if isinstance(value, dict):
        props = schema.get("properties")
        props_dict = props if isinstance(props, dict) else {}
        required = schema.get("required")
        if isinstance(required, list):
            for req_key in required:
                if req_key not in value:
                    errors.append(f"{path}: missing required key {req_key!r}")
        prop_names = schema.get("propertyNames")
        if isinstance(prop_names, dict):
            for k in value:
                errors.extend(_validate_json_schema(k, prop_names, path=f"{path}.<key:{k!r}>"))
        addl = schema.get("additionalProperties", True)
        if addl is False:
            unknown = sorted(set(value.keys()) - set(props_dict.keys()))
            if unknown:
                errors.append(f"{path}: unexpected additional properties {unknown}")
        for k, v in value.items():
            child_path = f"{path}.{k}"
            if k in props_dict and isinstance(props_dict[k], dict):
                errors.extend(_validate_json_schema(v, props_dict[k], path=child_path))
            elif isinstance(addl, dict):
                errors.extend(_validate_json_schema(v, addl, path=child_path))

    return errors


def _reject_non_finite(const_str: str) -> Any:
    raise ValueError(f"Non-finite JSON constant forbidden: {const_str!r}")


def _load_json_strict(path: Path) -> Dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"), parse_constant=_reject_non_finite)
    if not isinstance(data, dict):
        raise AssertionError(f"Expected JSON object in {path}, got {type(data).__name__}")
    return data


def _format_frontmatter_md(fm: Dict[str, Any], body: str = "") -> str:
    lines = ["---"]
    for key, val in fm.items():
        if isinstance(val, list):
            if not val:
                lines.append(f"{key}: []")
            else:
                lines.append(f"{key}:")
                for item in val:
                    lines.append(f"  - {json.dumps(item) if isinstance(item, str) else item}")
        elif isinstance(val, bool):
            lines.append(f"{key}: {'true' if val else 'false'}")
        elif isinstance(val, str):
            lines.append(f"{key}: {json.dumps(val)}")
        else:
            lines.append(f"{key}: {val}")
    lines.append("---")
    if body:
        lines.extend(["", body])
    return "\n".join(lines) + "\n"


def _write_minimal_spec_repo(root: Path, *, system_graph: Dict[str, Any] | None = None, dec_triggers: list[str] | None = None) -> None:
    (root / "spec" / "architecture").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "schemas").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "capabilities").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "decisions").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "pending").mkdir(parents=True, exist_ok=True)

    graph = system_graph if system_graph is not None else {
        "schema_version": "1.0",
        "nodes": [
            {
                "id": "alpha",
                "name": "Alpha",
                "tier": "core",
                "purpose": "Test node",
                "depends_on": [],
                "forbidden_deps": [],
                "capabilities": ["CAP-001"],
            }
        ],
    }
    (root / "spec" / "architecture" / "system_graph.json").write_text(json.dumps(graph, indent=2), encoding="utf-8")
    (root / "spec" / "capabilities" / "CAP-001.md").write_text(
        "---\n"
        "id: CAP-001\n"
        "title: Sample Capability\n"
        "status: active\n"
        "owner_node: alpha\n"
        "tier: core\n"
        "schemas: []\n"
        "decisions: [DEC-001]\n"
        "contracts: []\n"
        "source_issues: []\n"
        "source_prs: []\n"
        "---\n\n"
        "## Purpose & Behavior\nSample capability.\n\n"
        "## Fail-Closed Invariants\nFail closed.\n\n"
        "## Abstract Operator Affordances\nCLI.\n",
        encoding="utf-8",
    )
    triggers = dec_triggers if dec_triggers is not None else ["Initial trigger"]
    dec_fm = {
        "id": "DEC-001",
        "title": "Sample Decision",
        "status": "provisional",
        "evidence_refs": ["issue:1"],
        "reopen_triggers": triggers,
        "anti_specs": ["Never regress"],
        "capabilities": ["CAP-001"],
        "source_issues": [1],
        "source_prs": [],
    }
    (root / "spec" / "decisions" / "DEC-001.md").write_text(
        _format_frontmatter_md(
            dec_fm,
            "## Context & Evidence\nSample context.\n\n"
            "## Decision\nSample decision.\n\n"
            "## Anti-Specs (Do Not Rebuild)\n- Never regress.",
        ),
        encoding="utf-8",
    )


class TestSpecSchemas(unittest.TestCase):
    def test_required_new_schemas_are_valid_finite_objects(self) -> None:
        for name in REQUIRED_NEW_SCHEMAS:
            with self.subTest(schema=name):
                path = SCHEMAS_DIR / name
                self.assertTrue(path.is_file(), f"Missing schema file: {path}")
                obj = _load_json_strict(path)
                self.assertIsInstance(obj.get("title"), str)
                self.assertTrue(obj["title"].strip())
                self.assertEqual(obj.get("type"), "object")
                self.assertIsInstance(obj.get("properties"), dict)
                self.assertTrue(obj["properties"])
                self.assertIsInstance(obj.get("required"), list)
                self.assertTrue(obj["required"])
                self.assertIsInstance(obj.get("additionalProperties"), bool)
                for req_key in obj["required"]:
                    self.assertIn(req_key, obj["properties"], f"{name}: required key {req_key!r} missing from properties")

    def test_ledger_row_schema_matches_valid_run_statuses(self) -> None:
        obj = _load_json_strict(SCHEMAS_DIR / "ledger_row.schema.json")
        self.assertEqual(set(obj["properties"]["status"]["enum"]), set(VALID_RUN_STATUSES))

    def test_spec_graph_schema_matches_compiled_repo_index(self) -> None:
        schema = _load_json_strict(SCHEMAS_DIR / "spec_graph.schema.json")
        compiled = _load_json_strict(SPEC_DIR / "spec_graph.json")
        self.assertEqual(_validate_json_schema(compiled, schema), [])
        dec_ids_with_neg = {
            d["id"] for d in compiled["decisions"] if d.get("negative_verification_tests")
        }
        self.assertTrue({"DEC-010", "DEC-012", "DEC-013", "DEC-021"} <= dec_ids_with_neg)

        bad_decision = copy.deepcopy(compiled)
        bad_decision["decisions"][0]["unexpected_key"] = True
        self.assertTrue(_validate_json_schema(bad_decision, schema))

        bad_node = copy.deepcopy(compiled)
        bad_node["nodes"][0]["unexpected_node_key"] = 123
        self.assertTrue(_validate_json_schema(bad_node, schema))

    def test_system_graph_schema_validates_live_and_rejects_unknown_fields(self) -> None:
        schema = _load_json_strict(SCHEMAS_DIR / "system_graph.schema.json")
        live_graph = _load_json_strict(SPEC_DIR / "architecture" / "system_graph.json")
        self.assertEqual(_validate_json_schema(live_graph, schema), [])

        with_semver = copy.deepcopy(live_graph)
        with_semver["spec_version"] = "1.2.0"
        self.assertEqual(_validate_json_schema(with_semver, schema), [])

        for mutator in (
            lambda g: g.update({"unknown_top": 1}),
            lambda g: g.update({"schema_version": "2.0"}),
            lambda g: g["nodes"][0].update({"unknown_node_field": "x"}),
        ):
            mutated = copy.deepcopy(live_graph)
            mutator(mutated)
            self.assertTrue(_validate_json_schema(mutated, schema))

    def test_spec_graph_schema_validates_hazards_pending_decisions_and_no_module_globs(self) -> None:
        schema = _load_json_strict(SCHEMAS_DIR / "spec_graph.schema.json")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_spec_repo(root)
            (root / "tests").mkdir(parents=True, exist_ok=True)
            (root / "tests" / "test_neg.py").write_text(
                "import unittest\n\n"
                "class T(unittest.TestCase):\n"
                "    def test_rejects_bad(self) -> None:\n"
                "        with self.assertRaises(ValueError):\n"
                "            raise ValueError('bad')\n",
                encoding="utf-8",
            )
            (root / "spec" / "contracts").mkdir(parents=True, exist_ok=True)
            (root / "spec" / "contracts" / "CONTRACT-001.md").write_text("# Contract\nBody.\n", encoding="utf-8")
            (root / "spec" / "decisions" / "DEC-001.md").write_text(
                "---\n"
                "id: DEC-001\n"
                "title: Sample Decision With Open Question\n"
                "status: provisional\n"
                "evidence_refs: [issue:1]\n"
                "reopen_triggers: [Initial trigger]\n"
                "anti_specs: [Never regress]\n"
                "capabilities: [CAP-001]\n"
                "source_issues: [1]\n"
                "source_prs: []\n"
                "verification_tests:\n"
                "  - tests/test_neg.py::T::test_rejects_bad\n"
                "negative_verification_tests:\n"
                "  - tests/test_neg.py::T::test_rejects_bad\n"
                "open_questions:\n"
                "  - question: Which timeout default?\n"
                "    default_in_code: 15s\n"
                "    blocking_for: preprod\n"
                "    options: [15s, 30s]\n"
                "---\n\n"
                "## Context & Evidence\nCtx.\n\n"
                "## Decision\nDec.\n\n"
                "## Anti-Specs (Do Not Rebuild)\n- Never regress.\n",
                encoding="utf-8",
            )
            (root / "spec" / "decisions" / "DEC-002.md").write_text(
                "---\n"
                "id: DEC-002\n"
                "title: Pending Decision Sample\n"
                "status: pending_decision\n"
                "default_in_code: strict\n"
                "blocking_for: release\n"
                "options: [strict, relaxed]\n"
                "tracking_issue: 42\n"
                "evidence_refs: [issue:2]\n"
                "reopen_triggers: [Benchmark lands]\n"
                "anti_specs: []\n"
                "capabilities: [CAP-001]\n"
                "source_issues: [2]\n"
                "source_prs: []\n"
                "---\n\n"
                "## Context & Evidence\nCtx.\n\n"
                "## Decision\nPending.\n\n"
                "## Anti-Specs (Do Not Rebuild)\n- None.\n",
                encoding="utf-8",
            )
            cap_path = root / "spec" / "capabilities" / "CAP-001.md"
            cap_path.write_text(
                cap_path.read_text(encoding="utf-8").replace(
                    "decisions: [DEC-001]",
                    "decisions: [DEC-001, DEC-002]\n"
                    "verification_tests: [tests/test_neg.py::T::test_rejects_bad]\n"
                    "negative_verification_tests: [tests/test_neg.py::T::test_rejects_bad]",
                ),
                encoding="utf-8",
            )
            (root / "spec" / "hazards").mkdir(parents=True, exist_ok=True)
            (root / "spec" / "hazards" / "HAZ-001.md").write_text(
                "---\n"
                "id: HAZ-001\n"
                "title: Sample Mitigated Hazard\n"
                "severity: high\n"
                "status: mitigated\n"
                "affected_nodes: [alpha]\n"
                "capabilities: [CAP-001]\n"
                "mitigated_by_decisions: [DEC-001]\n"
                "mitigating_contracts: [spec/contracts/CONTRACT-001.md]\n"
                "verification_tests: [tests/test_neg.py::T::test_rejects_bad]\n"
                "negative_verification_tests: [tests/test_neg.py::T::test_rejects_bad]\n"
                "reopen_triggers: [New bypass surface]\n"
                "tracking_issues: [42]\n"
                "---\n\n"
                "Mitigated sample hazard.\n",
                encoding="utf-8",
            )
            comp = compile_index(root)
            self.assertTrue(comp["ok"], comp["errors"])
            emitted = _load_json_strict(root / "spec" / "spec_graph.json")
            self.assertNotIn("module_globs", emitted["nodes"][0])
            self.assertEqual(len(emitted["pending_decisions"]), 2)
            self.assertEqual(len(emitted["hazards"]), 1)
            self.assertEqual(_validate_json_schema(emitted, schema), [])

            for label, mutator in (
                ("hazard bad severity", lambda g: g["hazards"][0].update({"severity": "extreme"})),
                ("hazard bad status", lambda g: g["hazards"][0].update({"status": "unknown"})),
                ("hazard extra key", lambda g: g["hazards"][0].update({"extra": 1})),
                ("hazard missing reopen_triggers", lambda g: g["hazards"][0].pop("reopen_triggers")),
                ("hazard missing capabilities", lambda g: g["hazards"][0].pop("capabilities")),
                ("hazard missing mitigating_contracts", lambda g: g["hazards"][0].pop("mitigating_contracts")),
                ("pending missing path", lambda g: g["pending_decisions"][0].pop("path")),
                ("pending bad kind", lambda g: g["pending_decisions"][0].update({"kind": "todo"})),
                ("pending extra key", lambda g: g["pending_decisions"][0].update({"extra": 1})),
            ):
                with self.subTest(mutation=label):
                    bad = copy.deepcopy(emitted)
                    mutator(bad)
                    self.assertTrue(_validate_json_schema(bad, schema), f"Expected failure for {label}")

    def test_env_provenance_schema_validates_valid_and_rejects_invalid(self) -> None:
        env_schema = _load_json_strict(SCHEMAS_DIR / "env_provenance.schema.json")
        row_schema = _load_json_strict(SCHEMAS_DIR / "ledger_row.schema.json")
        cap_snap = {"feature_x": True, "threshold": 0.5}
        valid_block: Dict[str, Any] = {
            "schema_version": "1.0",
            "env_world_sha256": "1" * 64,
            "capabilities_sha256": compute_canonical_json_sha256(cap_snap),
            "capabilities_snapshot": cap_snap,
            "artifacts_sha256": {"weights.bin": "2" * 64},
            "runtime_code_sha256": "3" * 64,
            "git_head_sha": "a" * 40,
            "git_dirty": False,
        }
        valid_block["provenance_sha256"] = compute_env_provenance_sha256(valid_block)
        self.assertEqual(verify_env_provenance_block(valid_block), [])
        self.assertEqual(_validate_json_schema(valid_block, env_schema), [])

        minimal_block = {k: v for k, v in valid_block.items() if k not in ("schema_version", "capabilities_snapshot")}
        minimal_block["provenance_sha256"] = compute_env_provenance_sha256(minimal_block)
        self.assertEqual(verify_env_provenance_block(minimal_block), [])
        self.assertEqual(_validate_json_schema(minimal_block, env_schema), [])

        ledger_row = {"run_id": "run-001", "status": "promoted", "env_provenance": valid_block}
        self.assertEqual(_validate_json_schema(ledger_row, row_schema), [])

        for label, overrides in (
            ("extra key", {"unexpected": True}),
            ("bad schema_version", {"schema_version": "2.0"}),
            ("short env_world_sha256", {"env_world_sha256": "deadbeef"}),
            ("uppercase runtime_code_sha256", {"runtime_code_sha256": "A" * 64}),
            ("short git_head_sha", {"git_head_sha": "a" * 12}),
            ("non-bool git_dirty", {"git_dirty": 0}),
            ("bad artifact digest", {"artifacts_sha256": {"weights.bin": "not-hex"}}),
            ("whitespace artifact key", {"artifacts_sha256": {" weights.bin": "2" * 64}}),
        ):
            with self.subTest(case=label):
                bad = copy.deepcopy(valid_block)
                bad.update(overrides)
                self.assertTrue(_validate_json_schema(bad, env_schema), f"Expected schema error for {label}")

    def test_new_contracts_exist_and_are_nonempty(self) -> None:
        for name in (
            "CONTRACT-003-ast-invariants.md",
            "CONTRACT-004-hook-protocols.md",
            "CONTRACT-005-sdid-frontmatter-and-defrag.md",
        ):
            path = SPEC_DIR / "contracts" / name
            self.assertTrue(path.is_file(), f"Missing contract: {path}")
            self.assertGreater(len(path.read_text(encoding="utf-8").strip()), 500)


class TestConformanceFixtures(unittest.TestCase):
    def test_config_validation_fixtures(self) -> None:
        suite = _load_json_strict(CONFORMANCE_DIR / "config_validation.json")
        cfg_schema = _load_json_strict(SCHEMAS_DIR / "rule0_config.schema.json")
        self.assertGreater(len(suite["cases"]), 0)
        for case in suite["cases"]:
            with self.subTest(case_id=case["id"]):
                schema_errors = _validate_json_schema(case["input"], cfg_schema)
                with tempfile.TemporaryDirectory() as td:
                    root = Path(td)
                    cfg_path = root / ".agents" / "rule0.json"
                    cfg_path.parent.mkdir(parents=True, exist_ok=True)
                    cfg_path.write_text(json.dumps(case["input"]), encoding="utf-8")
                    exp = case["expected"]
                    if exp["ok"]:
                        self.assertEqual(schema_errors, [], f"Schema rejected valid config {case['id']}: {schema_errors}")
                        cfg = load_config(root, config_path=cfg_path)
                        if "agents_md_max_bytes" in exp:
                            self.assertEqual(cfg.rule0.agents_md_max_bytes, exp["agents_md_max_bytes"])
                        if "tracker_backend" in exp:
                            self.assertEqual(cfg.queue.tracker_backend, exp["tracker_backend"])
                        if "workflow_mode" in exp:
                            self.assertEqual(cfg.spec.workflow_mode, exp["workflow_mode"])
                        if "max_module_lines" in exp:
                            self.assertEqual(cfg.rule0.max_module_lines, exp["max_module_lines"])
                    else:
                        if case["id"] not in SEMANTIC_ONLY_INVALID_CONFIG_IDS:
                            self.assertTrue(
                                schema_errors,
                                f"Expected rule0_config.schema.json to reject invalid config {case['id']}",
                            )
                        with self.assertRaises(ConfigError) as ctx:
                            load_config(root, config_path=cfg_path)
                        self.assertIn(exp["error_contains"], str(ctx.exception))

    def test_rule0_config_schema_validates_repo_examples_and_tightened_fields(self) -> None:
        cfg_schema = _load_json_strict(SCHEMAS_DIR / "rule0_config.schema.json")
        for cfg_file in (REPO_ROOT / ".agents" / "rule0.json", *sorted((REPO_ROOT / "examples").glob("*/rule0.json"))):
            with self.subTest(config=cfg_file.relative_to(REPO_ROOT).as_posix()):
                self.assertEqual(_validate_json_schema(_load_json_strict(cfg_file), cfg_schema), [])

        for label, bad_cfg in (
            ("min_python_version 1-tuple", {"rule0": {"min_python_version": [3]}}),
            ("min_python_version 3-tuple", {"rule0": {"min_python_version": [3, 12, 1]}}),
            ("extra_check_commands empty argv", {"rule0": {"extra_check_commands": [[]]}}),
            ("extra_check_commands blank token", {"rule0": {"extra_check_commands": [[""]]}}),
            ("tracker_backend invalid enum", {"queue": {"tracker_backend": "jira"}}),
            ("enforce_issue_claim_on_push non-bool", {"queue": {"enforce_issue_claim_on_push": "yes"}}),
            ("worker_verify_mode invalid enum", {"train": {"worker_verify_mode": "invalid"}}),
            ("protected_branches non-array", {"worktree": {"protected_branches": "main"}}),
        ):
            with self.subTest(invalid=label):
                self.assertTrue(_validate_json_schema(bad_cfg, cfg_schema), f"Expected schema failure for {label}")

    def test_dockerignore_airgap_fixtures(self) -> None:
        suite = _load_json_strict(CONFORMANCE_DIR / "dockerignore_airgap.json")
        self.assertGreater(len(suite["cases"]), 0)
        for case in suite["cases"]:
            with self.subTest(case_id=case["id"]):
                with tempfile.TemporaryDirectory() as td:
                    root = Path(td)
                    for rel_path, content in case["input"]["files"].items():
                        fp = root / rel_path
                        fp.parent.mkdir(parents=True, exist_ok=True)
                        fp.write_text(content, encoding="utf-8")
                    violations = _check_dockerignore_airgap(root, case["input"]["forbidden_prefixes"])
                    exp = case["expected"]
                    self.assertEqual(len(violations), exp["violation_count"], msg=f"Violations: {violations}")
                    joined = "\n".join(violations)
                    for needle in exp["error_contains"]:
                        self.assertIn(needle, joined)

    def test_pre_tool_use_fixtures(self) -> None:
        suite = _load_json_strict(CONFORMANCE_DIR / "pre_tool_use.json")
        self.assertGreater(len(suite["cases"]), 0)
        for case in suite["cases"]:
            with self.subTest(case_id=case["id"]):
                inp = case["input"]
                exp = case["expected"]
                with tempfile.TemporaryDirectory() as td:
                    root = Path(td)
                    if inp.get("kind") == "integration_guard":
                        reason = check_pr_integration_command_guard(
                            inp["command"],
                            root,
                            enforce_pr_integration=inp.get("enforce_pr_integration", True),
                            enforce_dependabot_gate=inp.get("enforce_dependabot_gate", True),
                            default_branch=inp.get("default_branch"),
                            integration_branch=inp.get("integration_branch"),
                        )
                        if exp["blocked"]:
                            self.assertIsNotNone(reason)
                            self.assertIn(exp["reason_contains"], reason or "")
                        else:
                            self.assertIsNone(reason)
                    elif inp.get("kind") == "leak_guard":
                        cfg_path = root / ".agents" / "rule0.json"
                        cfg_path.parent.mkdir(parents=True, exist_ok=True)
                        cfg_path.write_text(json.dumps(inp["config"]), encoding="utf-8")
                        cfg = load_config(root, config_path=cfg_path)
                        vis_map = {k.lower(): v for k, v in inp["visibility"].items()}
                        reason = check_cross_repo_gh_leak_guard(
                            inp["command"],
                            root,
                            config=cfg,
                            visibility_resolver=lambda slug, m=vis_map: m.get(slug.lower()),
                        )
                        if exp["blocked"]:
                            self.assertIsNotNone(reason)
                            self.assertIn(exp["reason_contains"], reason or "")
                        else:
                            self.assertIsNone(reason)
                    elif inp.get("kind") == "public_pr_guard":
                        cfg_path = root / ".agents" / "rule0.json"
                        cfg_path.parent.mkdir(parents=True, exist_ok=True)
                        cfg_path.write_text(json.dumps(inp["config"]), encoding="utf-8")
                        cfg = load_config(root, config_path=cfg_path)
                        vis_map = {k.lower(): v for k, v in inp.get("visibility", {}).items()}
                        pr_meta_map = inp.get("pr_metadata", {})

                        def _fetch_pr(selector: str, _slug: str, m=pr_meta_map):
                            if selector in m:
                                return m[selector], None
                            return None, f"PR {selector!r} not found"

                        reason = check_public_pr_author_guard(
                            inp["command"],
                            root,
                            config=cfg,
                            visibility_resolver=lambda slug, m=vis_map: m.get(slug.lower()),
                            pr_fetcher=_fetch_pr,
                        )
                        if exp["blocked"]:
                            self.assertIsNotNone(reason)
                            self.assertIn(exp["reason_contains"], reason or "")
                        else:
                            self.assertIsNone(reason)
                    else:
                        cfg_path = root / ".agents" / "rule0.json"
                        cfg_path.parent.mkdir(parents=True, exist_ok=True)
                        cfg_path.write_text(json.dumps(inp["config"]), encoding="utf-8")
                        cfg = load_config(root, config_path=cfg_path)
                        resp = handle_hook_payload(inp["payload"], repo_root=root, config=cfg)
                        if "response" in exp:
                            self.assertEqual(resp, exp["response"])
                        elif "hookSpecificOutput" in exp:
                            expected_out = exp["hookSpecificOutput"]
                            actual_out = resp["hookSpecificOutput"]
                            self.assertEqual(actual_out["hookEventName"], expected_out["hookEventName"])
                            self.assertEqual(actual_out["permissionDecision"], expected_out["permissionDecision"])
                            self.assertIn(expected_out["reason_contains"], actual_out["permissionDecisionReason"])

    def test_ledger_schema_drift_fixtures(self) -> None:
        suite = _load_json_strict(CONFORMANCE_DIR / "ledger_schema_drift.json")
        self.assertGreater(len(suite["cases"]), 0)
        for case in suite["cases"]:
            with self.subTest(case_id=case["id"]):
                status, issues = validate_ledger_row_status(case["input"])
                exp = case["expected"]
                self.assertEqual(status, exp["canonical_status"])
                self.assertEqual(len(issues), exp["issue_count"], msg=f"Issues: {issues}")
                if "error_contains" in exp:
                    self.assertIn(exp["error_contains"], "\n".join(issues))

    def test_spec_validation_fixtures(self) -> None:
        suite = _load_json_strict(CONFORMANCE_DIR / "spec_validation.json")
        self.assertGreater(len(suite["cases"]), 0)
        for case in suite["cases"]:
            with self.subTest(case_id=case["id"]):
                kind = case["kind"]
                inp = case["input"]
                exp = case["expected"]
                if kind == "frontmatter":
                    if exp["ok"]:
                        parsed = parse_yaml_subset_frontmatter(inp["markdown"], source=case["id"])
                        self.assertEqual(parsed.frontmatter, exp["frontmatter"])
                        self.assertEqual(list(parsed.headings), exp["headings"])
                    else:
                        with self.assertRaises(SpecGuardError) as ctx:
                            parse_yaml_subset_frontmatter(inp["markdown"], source=case["id"])
                        self.assertIn(exp["error_contains"], str(ctx.exception))
                elif kind == "system_graph":
                    with tempfile.TemporaryDirectory() as td:
                        root = Path(td)
                        _write_minimal_spec_repo(root, system_graph={"schema_version": "1.0", "nodes": inp["nodes"]})
                        res = validate_spec(root)
                        self.assertEqual(res["ok"], exp["ok"])
                        if not exp["ok"]:
                            self.assertIn(exp["error_contains"].lower(), "\n".join(res["errors"]).lower())
                elif kind == "defrag":
                    with tempfile.TemporaryDirectory() as td:
                        root = Path(td)
                        _write_minimal_spec_repo(root, dec_triggers=inp["initial_decision_reopen_triggers"])
                        frag_path = root / "spec" / "pending" / inp["fragment_name"]
                        frag_path.write_text(_format_frontmatter_md(inp["fragment_frontmatter"]), encoding="utf-8")
                        res = defrag_pending_fragments(root)
                        self.assertEqual(res["ok"], exp["ok"], msg=f"Errors: {res['errors']}")
                        if exp["ok"]:
                            self.assertEqual(res["folded_fragments"], exp["folded_fragments"])
                            dec_parsed = parse_yaml_subset_frontmatter(
                                (root / "spec" / "decisions" / "DEC-001.md").read_text(encoding="utf-8")
                            )
                            self.assertEqual(dec_parsed.frontmatter["reopen_triggers"], exp["final_reopen_triggers"])
                            self.assertEqual(
                                [str(x) for x in dec_parsed.frontmatter["source_prs"]],
                                exp["final_source_prs"],
                            )
                            self.assertEqual(not frag_path.exists(), exp["fragment_deleted"])
                        else:
                            self.assertIn(exp["error_contains"], "\n".join(res["errors"]))
                else:
                    self.fail(f"Unknown spec_validation case kind: {kind!r}")


if __name__ == "__main__":
    unittest.main()
