"""Conformance test suite executing 100% of `spec/conformance/*.json` fixtures and validating `spec/schemas/*.schema.json`."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
from typing import Any, Dict
import unittest

from rule0._guard_hooks import check_cross_repo_gh_leak_guard, check_pr_integration_command_guard
from rule0._spec_yaml import SpecGuardError, parse_yaml_subset_frontmatter
from rule0.config import ConfigError, load_config
from rule0.guard import _check_dockerignore_airgap, handle_hook_payload
from rule0.ledger import VALID_RUN_STATUSES, validate_ledger_row_status
from rule0.spec import defrag_pending_fragments, validate_spec

REPO_ROOT = Path(__file__).resolve().parent.parent
SPEC_DIR = REPO_ROOT / "spec"
SCHEMAS_DIR = SPEC_DIR / "schemas"
CONFORMANCE_DIR = SPEC_DIR / "conformance"

REQUIRED_NEW_SCHEMAS = (
    "ledger_row.schema.json",
    "split_audit.schema.json",
    "locked_checkpoints.schema.json",
    "spec_graph.schema.json",
    "sdid_ack.schema.json",
)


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
        for req_key in schema["required"]:
            self.assertIn(req_key, compiled)
        self.assertEqual(set(compiled.keys()) - set(schema["properties"].keys()), set())
        cov_props = set(schema["properties"]["coverage"]["properties"].keys())
        self.assertEqual(set(compiled["coverage"].keys()), cov_props)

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
        self.assertGreater(len(suite["cases"]), 0)
        for case in suite["cases"]:
            with self.subTest(case_id=case["id"]):
                with tempfile.TemporaryDirectory() as td:
                    root = Path(td)
                    cfg_path = root / ".agents" / "rule0.json"
                    cfg_path.parent.mkdir(parents=True, exist_ok=True)
                    cfg_path.write_text(json.dumps(case["input"]), encoding="utf-8")
                    exp = case["expected"]
                    if exp["ok"]:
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
                        with self.assertRaises(ConfigError) as ctx:
                            load_config(root, config_path=cfg_path)
                        self.assertIn(exp["error_contains"], str(ctx.exception))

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
