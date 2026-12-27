"""Dual-profile unit tests for `rule0/review_pack.py` (`DEC-012`, `CAP-009`).

Covers:
  - 100% JSON Schema conformance against `spec/schemas/review_receipt.schema.json`.
  - Deterministic Risk-Tiered Review Routing (`Tier 0` vs `Tier 1` vs `Tier 2`), including
    fail-closed Tier 2 escalation on `# rule0-ok:` exemptions (in `src/` and `tests/`),
    already-`accepted` ADR amendments, `anti_specs`/`reopen_triggers` edits, `HAZ-*` touches,
    deleted/skipped/weakened tests, and `core`/hook/security/CI boundary touches.
  - Pillar 1 (`spec_first` lineage, architectural boundaries, API/schema drift),
    Pillar 2 (`DEC-009` AST positive/negative test nodes, `DEC-013` static/diff audit,
    optional `DEC-014` diff micro-mutation), and Pillar 3 (`DEC-011` `MATCH` vs `ENV_DRIFT`
    and `split_audit` / `git_dirty` fail-closed checks).
  - Commit-bound `--verify-receipt` pass on JSON and Markdown receipts vs fail-closed
    rejection on tampered `receipt_sha256`, forged `risk_tier` downgrade, dirty working trees,
    stale `git_head_sha`, and non-finite JSON.
  - Unified CLI `rule0 review-pack` & `rule0 pr-receipt` dispatch across Profile A (`src/`+`scripts/`)
    and Profile B (`backend/`+`frontend/` monorepo) repositories.
"""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from rule0 import cli, review_pack
from tests._sdid_test_helper import ensure_sdid_plugin_registered

if not ensure_sdid_plugin_registered():
    raise unittest.SkipTest("Optional companion `sdid` package (https://github.com/rwalsh849/rule0-sdid) not installed")

from sdid import spec
from sdid.ledger import (
    compute_canonical_json_sha256,
    compute_env_provenance_sha256,
    upsert_experiment_run,
)
from sdid.split_audit import compute_split_audit_sha256

REPO_ROOT = Path(__file__).resolve().parent.parent
CANONICAL_SCHEMA_PATH = REPO_ROOT / "spec" / "schemas" / "review_receipt.schema.json"
CANONICAL_SCHEMA = json.loads(CANONICAL_SCHEMA_PATH.read_text(encoding="utf-8"))


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15.0,
    )
    return proc.stdout.strip()


def _commit_all(cwd: Path, message: str) -> str:
    _git(cwd, "add", "-A")
    _git(cwd, "commit", "-m", message)
    return _git(cwd, "rev-parse", "HEAD")


def _run_review_cli(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = review_pack.main(argv)
    return rc, out.getvalue(), err.getvalue()


def _run_unified_cli(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue()


def _make_clean_split_audit() -> dict[str, object]:
    block: dict[str, object] = {
        "schema_version": "1.0",
        "zero_leakage_verified": True,
        "hash_algorithm": "sha256",
        "train_count": 10,
        "eval_count": 5,
        "train_groups": ["g1", "g2"],
        "eval_groups": ["g3"],
        "train_split_manifest_sha256": "a" * 64,
        "eval_split_manifest_sha256": "b" * 64,
        "content_hash_overlaps": 0,
        "group_overlaps": 0,
        "perceptual_overlaps": 0,
        "overlap_samples": {"content": [], "groups": [], "perceptual": []},
        "issues": [],
    }
    block["audit_sha256"] = compute_split_audit_sha256(block)
    return block


def _make_env_prov(*, world_sha: str, head_sha: str, git_dirty: bool = False) -> dict[str, object]:
    caps = {"batch_size": 16, "threshold": 0.5}
    block: dict[str, object] = {
        "schema_version": "1.0",
        "env_world_sha256": world_sha,
        "capabilities_sha256": compute_canonical_json_sha256(caps),
        "capabilities_snapshot": caps,
        "artifacts_sha256": {"weights.bin": "c" * 64},
        "runtime_code_sha256": "d" * 64,
        "git_head_sha": head_sha,
        "git_dirty": git_dirty,
    }
    block["provenance_sha256"] = compute_env_provenance_sha256(block)
    return block


def _setup_profile_a_repo(root: Path, *, include_hazard: bool = False) -> None:
    """Initialize a Profile A (`src/` + `scripts/` + `tests/` + `spec/`) Git repository on `main`."""
    _git(root, "init", "-b", "main")
    _git(root, "config", "user.email", "review-pack@example.com")
    _git(root, "config", "user.name", "Review Pack Tester")

    (root / ".agents").mkdir(parents=True, exist_ok=True)
    (root / ".agents" / "rule0.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "repo_name": "profile-a-demo",
                "rule0": {
                    "scan_dirs": ["src", "scripts"],
                    "strict_src_dirs": ["src"],
                },
                "spec": {
                    "spec_dir": "spec",
                    "workflow_mode": "spec_first",
                    "enforce_graph_imports": True,
                    "enforce_module_coverage": True,
                    "enforce_unique_module_ownership": True,
                },
                "test_audit": {
                    "test_dirs": ["tests"],
                },
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "scripts").mkdir(parents=True, exist_ok=True)
    (root / "tests").mkdir(parents=True, exist_ok=True)

    (root / "src" / "__init__.py").write_text("", encoding="utf-8")
    (root / "src" / "core_cfg.py").write_text(
        "def load_limit(val: int) -> int:\n"
        "    if val <= 0:\n"
        "        raise ValueError('limit must be positive')\n"
        "    return val\n",
        encoding="utf-8",
    )
    (root / "src" / "service.py").write_text(
        "from src.core_cfg import load_limit\n\n"
        "def _clamp_internal(val: int) -> int:\n"
        "    return val if val <= 100 else 100\n\n"
        "def compute_quota(raw: int) -> int:\n"
        "    checked = load_limit(raw)\n"
        "    return _clamp_internal(checked)\n",
        encoding="utf-8",
    )
    (root / "scripts" / "helper.py").write_text(
        "def format_banner(name: str) -> str:\n    return f'[{name}]'\n",
        encoding="utf-8",
    )
    (root / "tests" / "test_service.py").write_text(
        "import unittest\n"
        "from src.service import compute_quota\n\n"
        "class TestServiceQuota(unittest.TestCase):\n"
        "    def test_compute_quota_clamps_positive(self) -> None:\n"
        "        self.assertEqual(compute_quota(25), 25)\n"
        "        self.assertEqual(compute_quota(250), 100)\n\n"
        "    def test_compute_quota_rejects_non_positive(self) -> None:\n"
        "        with self.assertRaises(ValueError):\n"
        "            compute_quota(0)\n",
        encoding="utf-8",
    )

    for sub in ("architecture", "schemas", "capabilities", "decisions", "contracts"):
        (root / "spec" / sub).mkdir(parents=True, exist_ok=True)
    if include_hazard:
        (root / "spec" / "hazards").mkdir(parents=True, exist_ok=True)

    (root / "spec" / "architecture" / "system_graph.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "nodes": [
                    {
                        "id": "core_config",
                        "name": "Core Config",
                        "tier": "core",
                        "purpose": "Validate positive quota limits.",
                        "depends_on": [],
                        "forbidden_deps": ["quota_service"],
                        "capabilities": ["CAP-002"],
                        "module_globs": ["src/core_cfg.py"],
                    },
                    {
                        "id": "quota_service",
                        "name": "Quota Service",
                        "tier": "service",
                        "purpose": "Compute bounded quota allocations.",
                        "depends_on": ["core_config"],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-001"],
                        "module_globs": ["src/__init__.py", "src/service.py"],
                    },
                ],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "spec" / "schemas" / "quota.schema.json").write_text(
        json.dumps(
            {
                "title": "Quota Payload",
                "type": "object",
                "properties": {"raw": {"type": "integer"}},
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "spec" / "contracts" / "CONTRACT-001-quota.md").write_text(
        "# Quota Contract\n\nInputs must be positive integers.\n",
        encoding="utf-8",
    )
    (root / "spec" / "capabilities" / "CAP-001.md").write_text(
        "---\n"
        "id: CAP-001\n"
        "title: Bounded Quota Service\n"
        "status: active\n"
        "owner_node: quota_service\n"
        "tier: service\n"
        "schemas:\n"
        "  - spec/schemas/quota.schema.json\n"
        "decisions:\n"
        "  - DEC-001\n"
        "contracts:\n"
        "  - spec/contracts/CONTRACT-001-quota.md\n"
        "verification_tests:\n"
        "  - tests/test_service.py::TestServiceQuota::test_compute_quota_clamps_positive\n"
        "negative_verification_tests:\n"
        "  - tests/test_service.py::TestServiceQuota::test_compute_quota_rejects_non_positive\n"
        "source_issues: [10]\n"
        "source_prs: []\n"
        "---\n\n"
        "## Purpose & Behavior\n\nComputes bounded positive quotas.\n\n"
        "## Fail-Closed Invariants\n\n- Rejects non-positive limits.\n\n"
        "## Abstract Operator Affordances\n\n- Returns clamped integer quota.\n",
        encoding="utf-8",
    )
    (root / "spec" / "capabilities" / "CAP-002.md").write_text(
        "---\n"
        "id: CAP-002\n"
        "title: Core Limit Validator\n"
        "status: active\n"
        "owner_node: core_config\n"
        "tier: core\n"
        "schemas:\n"
        "  - spec/schemas/quota.schema.json\n"
        "decisions:\n"
        "  - DEC-001\n"
        "contracts:\n"
        "  - spec/contracts/CONTRACT-001-quota.md\n"
        "source_issues: [10]\n"
        "source_prs: []\n"
        "---\n\n"
        "## Purpose & Behavior\n\nValidates positive limits.\n\n"
        "## Fail-Closed Invariants\n\n- Raises ValueError on <= 0.\n\n"
        "## Abstract Operator Affordances\n\n- Core validation.\n",
        encoding="utf-8",
    )
    (root / "spec" / "decisions" / "DEC-001.md").write_text(
        "---\n"
        "id: DEC-001\n"
        "title: Fail-Closed Positive Quota Clamping\n"
        "status: accepted\n"
        "evidence_refs:\n"
        "  - issue:10\n"
        "  - test:tests/test_service.py\n"
        "verification_tests:\n"
        "  - tests/test_service.py::TestServiceQuota::test_compute_quota_clamps_positive\n"
        "negative_verification_tests:\n"
        "  - tests/test_service.py::TestServiceQuota::test_compute_quota_rejects_non_positive\n"
        "reopen_triggers:\n"
        "  - 'Multi-tenant quotas exceed 100 ceiling'\n"
        "anti_specs:\n"
        "  - 'Never clamp negative quota inputs to zero silently'\n"
        "capabilities: [CAP-001, CAP-002]\n"
        "source_issues: [10]\n"
        "source_prs: []\n"
        "---\n\n"
        "## Context & Evidence\n\nQuotas must reject invalid inputs (`issue:10`).\n\n"
        "## Decision\n\nReject `<= 0` and clamp `> 100` to `100`.\n\n"
        "## Anti-Specs (Do Not Rebuild)\n\n- Never clamp negative quota inputs to zero silently.\n",
        encoding="utf-8",
    )
    if include_hazard:
        (root / "spec" / "hazards" / "HAZ-001.md").write_text(
            "---\n"
            "id: HAZ-001\n"
            "title: Silent Negative Quota Underflow\n"
            "severity: high\n"
            "status: mitigated\n"
            "affected_nodes: [quota_service]\n"
            "capabilities: [CAP-001]\n"
            "mitigated_by_decisions: [DEC-001]\n"
            "mitigating_contracts:\n"
            "  - spec/contracts/CONTRACT-001-quota.md\n"
            "verification_tests:\n"
            "  - tests/test_service.py::TestServiceQuota::test_compute_quota_clamps_positive\n"
            "negative_verification_tests:\n"
            "  - tests/test_service.py::TestServiceQuota::test_compute_quota_rejects_non_positive\n"
            "reopen_triggers:\n"
            "  - 'Unsigned integer transport deserialization wraps negatives'\n"
            "tracking_issues: [10]\n"
            "---\n\n"
            "## Failure Mode\n\nNegative values bypass quota enforcement.\n",
            encoding="utf-8",
        )

    compiled = spec.compile_index(root)
    if not compiled["ok"]:
        raise AssertionError(f"Profile A spec compile failed: {compiled['errors']}")
    _commit_all(root, "chore: initial Profile A baseline")


def _setup_profile_b_monorepo(root: Path) -> None:
    """Initialize a Profile B (`backend/` + `frontend/` monorepo) Git repository on `main`."""
    _git(root, "init", "-b", "main")
    _git(root, "config", "user.email", "monorepo@example.com")
    _git(root, "config", "user.name", "Monorepo Tester")

    (root / ".agents").mkdir(parents=True, exist_ok=True)
    (root / ".agents" / "rule0.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "repo_name": "profile-b-monorepo",
                "rule0": {
                    "scan_dirs": ["backend", "frontend"],
                    "strict_src_dirs": ["backend", "frontend"],
                },
                "spec": {
                    "spec_dir": "spec",
                    "workflow_mode": "spec_first",
                    "source_extensions": [".py", ".ts"],
                    "enforce_graph_imports": True,
                    "enforce_module_coverage": True,
                    "enforce_unique_module_ownership": True,
                },
                "test_audit": {
                    "test_dirs": ["tests"],
                },
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    (root / "backend").mkdir(parents=True, exist_ok=True)
    (root / "frontend").mkdir(parents=True, exist_ok=True)
    (root / "tests").mkdir(parents=True, exist_ok=True)

    (root / "backend" / "__init__.py").write_text("", encoding="utf-8")
    (root / "backend" / "billing.py").write_text(
        "def approve_charge(cents: int) -> bool:\n"
        "    if cents < 0:\n"
        "        raise ValueError('negative cents')\n"
        "    return cents >= 50\n",
        encoding="utf-8",
    )
    (root / "frontend" / "widget.ts").write_text(
        "export function formatCents(c: number): string { return `$${(c / 100).toFixed(2)}`; }\n",
        encoding="utf-8",
    )
    (root / "tests" / "test_billing.py").write_text(
        "import unittest\n"
        "from backend.billing import approve_charge\n\n"
        "class TestBilling(unittest.TestCase):\n"
        "    def test_approve_charge_threshold(self) -> None:\n"
        "        self.assertTrue(approve_charge(50))\n"
        "        self.assertFalse(approve_charge(49))\n\n"
        "    def test_approve_charge_rejects_negative(self) -> None:\n"
        "        with self.assertRaises(ValueError):\n"
        "            approve_charge(-1)\n",
        encoding="utf-8",
    )

    for sub in ("architecture", "schemas", "capabilities", "decisions", "contracts"):
        (root / "spec" / sub).mkdir(parents=True, exist_ok=True)

    (root / "spec" / "architecture" / "system_graph.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "nodes": [
                    {
                        "id": "billing_backend",
                        "name": "Billing Backend",
                        "tier": "service",
                        "purpose": "Approve positive charge amounts.",
                        "depends_on": [],
                        "forbidden_deps": ["web_frontend"],
                        "capabilities": ["CAP-001"],
                        "module_globs": ["backend/*.py"],
                    },
                    {
                        "id": "web_frontend",
                        "name": "Web Frontend",
                        "tier": "interface",
                        "purpose": "Render formatted charge widgets.",
                        "depends_on": ["billing_backend"],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-002"],
                        "module_globs": ["frontend/*.ts"],
                    },
                ],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "spec" / "schemas" / "charge.schema.json").write_text(
        json.dumps(
            {
                "title": "Charge Request",
                "type": "object",
                "properties": {"cents": {"type": "integer"}},
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "spec" / "capabilities" / "CAP-001.md").write_text(
        "---\n"
        "id: CAP-001\n"
        "title: Billing Charge Approval\n"
        "status: active\n"
        "owner_node: billing_backend\n"
        "tier: service\n"
        "schemas:\n"
        "  - spec/schemas/charge.schema.json\n"
        "decisions: [DEC-001]\n"
        "contracts: []\n"
        "verification_tests:\n"
        "  - tests/test_billing.py::TestBilling::test_approve_charge_threshold\n"
        "negative_verification_tests:\n"
        "  - tests/test_billing.py::TestBilling::test_approve_charge_rejects_negative\n"
        "source_issues: [42]\n"
        "source_prs: []\n"
        "---\n\n"
        "## Purpose & Behavior\n\nApproves charges above minimum threshold.\n\n"
        "## Fail-Closed Invariants\n\n- Rejects negative charge cents.\n\n"
        "## Abstract Operator Affordances\n\n- Boolean approval.\n",
        encoding="utf-8",
    )
    (root / "spec" / "capabilities" / "CAP-002.md").write_text(
        "---\n"
        "id: CAP-002\n"
        "title: Frontend Charge Formatter\n"
        "status: active\n"
        "owner_node: web_frontend\n"
        "tier: interface\n"
        "schemas:\n"
        "  - spec/schemas/charge.schema.json\n"
        "decisions: [DEC-001]\n"
        "contracts: []\n"
        "source_issues: [42]\n"
        "source_prs: []\n"
        "---\n\n"
        "## Purpose & Behavior\n\nFormats currency labels.\n\n"
        "## Fail-Closed Invariants\n\n- Uses integer cents.\n\n"
        "## Abstract Operator Affordances\n\n- Display string.\n",
        encoding="utf-8",
    )
    (root / "spec" / "decisions" / "DEC-001.md").write_text(
        "---\n"
        "id: DEC-001\n"
        "title: Minimum Charge Floor in Cents\n"
        "status: accepted\n"
        "evidence_refs:\n"
        "  - issue:42\n"
        "  - test:tests/test_billing.py\n"
        "verification_tests:\n"
        "  - tests/test_billing.py::TestBilling::test_approve_charge_threshold\n"
        "negative_verification_tests:\n"
        "  - tests/test_billing.py::TestBilling::test_approve_charge_rejects_negative\n"
        "reopen_triggers:\n"
        "  - 'Microtransaction fee schedules drop below 50 cents'\n"
        "anti_specs:\n"
        "  - 'Never represent currency amounts as binary floating-point dollars'\n"
        "capabilities: [CAP-001, CAP-002]\n"
        "source_issues: [42]\n"
        "source_prs: []\n"
        "---\n\n"
        "## Context & Evidence\n\nInteger cents prevent rounding bugs (`issue:42`).\n\n"
        "## Decision\n\nUse integer cents with a 50-cent minimum.\n\n"
        "## Anti-Specs (Do Not Rebuild)\n\n- Never represent currency amounts as binary floating-point dollars.\n",
        encoding="utf-8",
    )

    compiled = spec.compile_index(root)
    if not compiled["ok"]:
        raise AssertionError(f"Profile B spec compile failed: {compiled['errors']}")
    _commit_all(root, "chore: initial Profile B monorepo baseline")


class TestReviewPackRoutingAndSchema(unittest.TestCase):
    def test_profile_a_tier0_fast_track_and_exact_schema_conformance(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _setup_profile_a_repo(root)
            main_sha = _git(root, "rev-parse", "main")
            _git(root, "checkout", "-b", "fix/internal-clamp")

            # Internal helper optimization + string literal containing '# rule0-ok:' (must NOT count as exemption!)
            (root / "src" / "service.py").write_text(
                "from src.core_cfg import load_limit\n\n"
                "_DOC_EXAMPLE = '# rule0-ok: string literal is not a comment'\n\n"
                "def _clamp_internal(val: int) -> int:\n"
                "    return min(val, 100)\n\n"
                "def compute_quota(raw: int) -> int:\n"
                "    checked = load_limit(raw)\n"
                "    return _clamp_internal(checked)\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_service.py").write_text(
                (root / "tests" / "test_service.py").read_text(encoding="utf-8")
                + "\n    def test_boundary_hundred(self) -> None:\n"
                "        self.assertEqual(compute_quota(100), 100)\n",
                encoding="utf-8",
            )
            head_sha = _commit_all(root, "fix: simplify internal clamp helper")

            receipt = review_pack.build_review_receipt(root, base_ref="main")
            self.assertEqual(review_pack.validate_review_receipt_schema(receipt, schema=CANONICAL_SCHEMA), [])
            self.assertEqual(receipt["schema_version"], "1.0")
            self.assertEqual(receipt["git_head_sha"], head_sha)
            self.assertEqual(receipt["merge_base_sha"], main_sha)
            self.assertEqual(receipt["base_ref"], "main")
            self.assertEqual(receipt["risk_tier"], 0, receipt["risk_reasons"])
            self.assertEqual(receipt["attention_hotspots"], [])
            self.assertTrue(receipt["pillar_design"]["ok"], receipt["pillar_design"]["violations"])
            self.assertEqual(receipt["pillar_design"]["api_drift"]["changed_symbols"], [])
            self.assertTrue(receipt["pillar_testing"]["ok"], receipt["pillar_testing"]["violations"])
            self.assertEqual(receipt["pillar_testing"]["added_rule0_ok_count"], 0)
            self.assertIn(
                "tests/test_service.py::TestServiceQuota::test_compute_quota_rejects_non_positive",
                receipt["pillar_testing"]["negative_test_nodes"],
            )
            self.assertFalse(receipt["pillar_evaluation"]["applicable"])
            self.assertEqual(receipt["pillar_evaluation"]["status"], "NOT_APPLICABLE")
            self.assertEqual(receipt["receipt_sha256"], review_pack.compute_receipt_sha256(receipt))

    def test_profile_a_tier1_spec_delta_and_public_api_lineage(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _setup_profile_a_repo(root)
            _git(root, "checkout", "-b", "feat/burst-quota")

            (root / "src" / "service.py").write_text(
                (root / "src" / "service.py").read_text(encoding="utf-8")
                + "\ndef compute_burst_quota(raw: int) -> int:\n"
                "    return min(load_limit(raw) * 2, 200)\n",
                encoding="utf-8",
            )
            cap_path = root / "spec" / "capabilities" / "CAP-001.md"
            cap_path.write_text(
                cap_path.read_text(encoding="utf-8")
                + "- Supports `compute_burst_quota` 2x burst allocation up to 200.\n",
                encoding="utf-8",
            )
            self.assertTrue(spec.compile_index(root)["ok"])
            _commit_all(root, "feat: add compute_burst_quota with CAP-001 update")

            receipt = review_pack.build_review_receipt(root, base_ref="main")
            self.assertEqual(review_pack.validate_review_receipt_schema(receipt, schema=CANONICAL_SCHEMA), [])
            self.assertEqual(receipt["risk_tier"], 1, receipt["risk_reasons"])
            self.assertTrue(receipt["pillar_design"]["ok"], receipt["pillar_design"]["violations"])
            self.assertIn(
                "src/service.py:func:compute_burst_quota",
                receipt["pillar_design"]["api_drift"]["changed_symbols"],
            )
            lineage = receipt["pillar_design"]["lineage"]
            self.assertEqual(len(lineage), 1)
            self.assertEqual(lineage[0]["node_id"], "quota_service")
            self.assertEqual(lineage[0]["source_issues"], ["10"])
            self.assertEqual(lineage[0]["decisions"], ["DEC-001"])
            self.assertEqual(lineage[0]["capabilities"], ["CAP-001"])
            self.assertIn("src/service.py", lineage[0]["changed_modules"])

    def test_tier2_escalation_on_rule0_ok_exemption_in_src(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _setup_profile_a_repo(root)
            _git(root, "checkout", "-b", "chore/add-exemption")

            (root / "src" / "service.py").write_text(
                "from src.core_cfg import load_limit\n\n"
                "def _clamp_internal(val: int) -> int:\n"
                "    return val if val <= 100 else 100  # rule0-ok: intentional ceiling constant\n\n"
                "def compute_quota(raw: int) -> int:\n"
                "    checked = load_limit(raw)\n"
                "    return _clamp_internal(checked)\n",
                encoding="utf-8",
            )
            _commit_all(root, "chore: annotate clamp line")

            receipt = review_pack.build_review_receipt(root, base_ref="main")
            self.assertEqual(review_pack.validate_review_receipt_schema(receipt, schema=CANONICAL_SCHEMA), [])
            self.assertNotEqual(receipt["risk_tier"], 0)
            self.assertEqual(receipt["risk_tier"], 2)
            self.assertEqual(receipt["pillar_testing"]["added_rule0_ok_count"], 1)
            self.assertEqual(receipt["attention_hotspots"][0]["kind"], "rule0_ok_exemption")
            self.assertEqual(receipt["attention_hotspots"][0]["path"], "src/service.py")
            self.assertEqual(receipt["attention_hotspots"][0]["line"], 4)
            self.assertEqual(receipt["attention_hotspots"][0]["symbol"], "_clamp_internal")

    def test_tier2_escalation_on_accepted_spec_amendment_antispec_and_hazard_touch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _setup_profile_a_repo(root, include_hazard=True)
            _git(root, "checkout", "-b", "spec/amend-locked-adr")

            dec_path = root / "spec" / "decisions" / "DEC-001.md"
            dec_text = dec_path.read_text(encoding="utf-8").replace(
                "Never clamp negative quota inputs to zero silently",
                "Never clamp negative or zero quota inputs silently",
            )
            dec_path.write_text(dec_text, encoding="utf-8")

            haz_path = root / "spec" / "hazards" / "HAZ-001.md"
            haz_path.write_text(
                haz_path.read_text(encoding="utf-8") + "\nAdditional FMEA note (`test:tests/test_service.py`).\n",
                encoding="utf-8",
            )
            self.assertTrue(spec.compile_index(root)["ok"])
            _commit_all(root, "docs(spec): amend accepted DEC-001 anti-spec and HAZ-001")

            receipt = review_pack.build_review_receipt(root, base_ref="main")
            self.assertEqual(review_pack.validate_review_receipt_schema(receipt, schema=CANONICAL_SCHEMA), [])
            self.assertNotEqual(receipt["risk_tier"], 0)
            self.assertNotEqual(receipt["risk_tier"], 1)
            self.assertEqual(receipt["risk_tier"], 2)
            tamper = receipt["pillar_design"]["tamper_alerts"]
            self.assertEqual(len(tamper["amended_accepted_specs"]), 1)
            self.assertTrue(any("DEC-001" in s for s in tamper["anti_spec_or_trigger_edits"]))
            self.assertTrue(any("HAZ-001" in s for s in tamper["touched_hazards"]))
            kinds = {h["kind"] for h in receipt["attention_hotspots"]}
            self.assertIn("accepted_spec_amendment", kinds)
            self.assertIn("anti_spec_or_reopen_trigger_edit", kinds)
            self.assertIn("hazard_touch", kinds)

    def test_tier2_escalation_on_test_weakening_and_core_or_ci_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _setup_profile_a_repo(root)

            # Branch 1: test assertion weakening fails Pillar 2 and escalates to Tier 2 (CLI exits 1)
            _git(root, "checkout", "-b", "bad/weaken-tests")
            (root / "tests" / "test_service.py").write_text(
                "import unittest\n"
                "from src.service import compute_quota\n\n"
                "class TestServiceQuota(unittest.TestCase):\n"
                "    def test_compute_quota_clamps_positive(self) -> None:\n"
                "        self.assertIsNotNone(compute_quota(25))\n\n"
                "    def test_compute_quota_rejects_non_positive(self) -> None:\n"
                "        with self.assertRaises(ValueError):\n"
                "            compute_quota(0)\n",
                encoding="utf-8",
            )
            _commit_all(root, "test: weaken exact assertion to assertIsNotNone")

            rc_weak, out_weak, _err_weak = _run_review_cli(
                ["--repo-root", str(root), "--base-ref", "main", "--json"]
            )
            self.assertEqual(rc_weak, 1)
            weak_receipt = json.loads(out_weak)
            self.assertFalse(weak_receipt["pillar_testing"]["ok"])
            self.assertEqual(weak_receipt["risk_tier"], 2)
            self.assertIn(
                "test_assertion_weakened",
                {h["kind"] for h in weak_receipt["attention_hotspots"]},
            )

            # Branch 2: clean edit to `core`-tier module + CI workflow passes pillars (exit 0) but routes to Tier 2
            _git(root, "checkout", "main")
            _git(root, "checkout", "-b", "infra/core-and-ci")
            (root / "src" / "core_cfg.py").write_text(
                "def load_limit(val: int) -> int:\n"
                "    if val < 1:\n"
                "        raise ValueError('limit must be >= 1')\n"
                "    return val\n",
                encoding="utf-8",
            )
            wf_file = root / ".github" / "workflows" / "ci.yml"
            wf_file.parent.mkdir(parents=True, exist_ok=True)
            wf_file.write_text("name: CI\non: [push]\n", encoding="utf-8")
            _commit_all(root, "ci: add workflow and refine core_cfg guard")

            rc_b, out_b, err_b = _run_review_cli(["--repo-root", str(root), "--base-ref", "main", "--json"])
            self.assertEqual(rc_b, 0, err_b)
            b_receipt = json.loads(out_b)
            self.assertTrue(b_receipt["pillar_design"]["ok"])
            self.assertTrue(b_receipt["pillar_testing"]["ok"])
            self.assertEqual(b_receipt["risk_tier"], 2)
            b_kinds = {h["kind"] for h in b_receipt["attention_hotspots"]}
            self.assertIn("security_or_hook_boundary", b_kinds)
            self.assertIn("ci_or_release_workflow", b_kinds)

    def test_multi_wave_noff_train_passes_spec_first_while_single_pr_bundle_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _setup_profile_a_repo(root)

            cap003_body = (
                "---\n"
                "id: CAP-003\n"
                "title: Quota Report Generator\n"
                "status: provisional\n"
                "owner_node: report_node\n"
                "tier: service\n"
                "schemas: [spec/schemas/quota.schema.json]\n"
                "decisions: [DEC-002]\n"
                "contracts: []\n"
                "source_issues: [11]\n"
                "source_prs: []\n"
                "---\n\n"
                "## Purpose & Behavior\n\nRenders quota summary.\n\n"
                "## Fail-Closed Invariants\n\n- Requires positive quota.\n\n"
                "## Abstract Operator Affordances\n\n- Text report.\n"
            )
            dec002_body = (
                "---\n"
                "id: DEC-002\n"
                "title: Stage-1 Quota Report Specification\n"
                "status: provisional\n"
                "evidence_refs:\n"
                "  - issue:11\n"
                "reopen_triggers:\n"
                "  - 'Report format requires structured JSON streaming'\n"
                "anti_specs:\n"
                "  - 'Never emit unvalidated negative quotas in reports'\n"
                "capabilities: [CAP-003]\n"
                "source_issues: [11]\n"
                "source_prs: []\n"
                "---\n\n"
                "## Context & Evidence\n\nOperators need a quota summary (`issue:11`).\n\n"
                "## Decision\n\nAdd `src/report.py` exposing `render_report`.\n\n"
                "## Anti-Specs (Do Not Rebuild)\n\n- Never emit unvalidated negative quotas in reports.\n"
            )

            # 1. Rogue single branch adding CAP-003 + src/report.py in 2 linear commits MUST fail closed
            _git(root, "checkout", "-b", "feat/rogue-linear")
            sg_path = root / "spec" / "architecture" / "system_graph.json"
            sg_data = json.loads(sg_path.read_text(encoding="utf-8"))
            sg_data["nodes"].append(
                {
                    "id": "report_node",
                    "name": "Report Node",
                    "tier": "service",
                    "purpose": "Generate quota reports.",
                    "depends_on": ["quota_service"],
                    "forbidden_deps": [],
                    "capabilities": ["CAP-003"],
                    "module_globs": ["src/report.py"],
                }
            )
            sg_path.write_text(json.dumps(sg_data, indent=2) + "\n", encoding="utf-8")
            (root / "spec" / "capabilities" / "CAP-003.md").write_text(cap003_body, encoding="utf-8")
            (root / "spec" / "decisions" / "DEC-002.md").write_text(dec002_body, encoding="utf-8")
            compiled_r = spec.compile_index(root)
            self.assertTrue(compiled_r["ok"], compiled_r["errors"])
            _commit_all(root, "docs(spec): stage CAP-003 locally without train merge")

            (root / "src" / "report.py").write_text(
                "from src.service import compute_quota\n\n"
                "def render_report(raw: int) -> str:\n"
                "    return f'quota={compute_quota(raw)}'\n",
                encoding="utf-8",
            )
            _commit_all(root, "feat: add src/report.py on same linear branch")

            rogue_rec = review_pack.build_review_receipt(root, base_ref="main")
            self.assertFalse(rogue_rec["pillar_design"]["ok"])
            self.assertEqual(rogue_rec["risk_tier"], 2)
            self.assertTrue(
                any("[SpecFirstMissingSpec]" in v for v in rogue_rec["pillar_design"]["violations"]),
                rogue_rec["pillar_design"]["violations"],
            )

            # 2. Proper 2-wave `--no-ff` integration train (Stage-1 spec PR merged first, Stage-2 code PR merged second)
            _git(root, "checkout", "main")
            _git(root, "checkout", "-b", "integrate/train")
            _git(root, "checkout", "-b", "wave1/provisional-cap003")
            sg_path.write_text(json.dumps(sg_data, indent=2) + "\n", encoding="utf-8")
            (root / "spec" / "capabilities" / "CAP-003.md").write_text(cap003_body, encoding="utf-8")
            (root / "spec" / "decisions" / "DEC-002.md").write_text(dec002_body, encoding="utf-8")
            self.assertTrue(spec.compile_index(root)["ok"])
            _commit_all(root, "docs(spec): wave 1 provisional CAP-003 and DEC-002")

            _git(root, "checkout", "integrate/train")
            _git(root, "merge", "--no-ff", "-m", "Merge PR #1 into integrate/train", "wave1/provisional-cap003")

            _git(root, "checkout", "-b", "wave2/impl-report")
            (root / "src" / "report.py").write_text(
                "from src.service import compute_quota\n\n"
                "def render_report(raw: int) -> str:\n"
                "    return f'quota={compute_quota(raw)}'\n",
                encoding="utf-8",
            )
            (root / "spec" / "capabilities" / "CAP-003.md").write_text(
                cap003_body.replace("status: provisional", "status: active")
                + "- Exposes `render_report` in `src/report.py`.\n",
                encoding="utf-8",
            )
            self.assertTrue(spec.compile_index(root)["ok"])
            _commit_all(root, "feat: wave 2 implement src/report.py")

            _git(root, "checkout", "integrate/train")
            _git(root, "merge", "--no-ff", "-m", "Merge PR #2 into integrate/train", "wave2/impl-report")

            train_rec = review_pack.build_review_receipt(root, base_ref="main")
            self.assertTrue(train_rec["pillar_design"]["ok"], train_rec["pillar_design"]["violations"])
            self.assertEqual(train_rec["risk_tier"], 1)


class TestReviewPackVerificationAndTamperRejection(unittest.TestCase):
    def test_verify_receipt_passes_for_json_and_markdown_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as out_td:
            root = Path(td).resolve()
            ext_dir = Path(out_td).resolve()
            _setup_profile_a_repo(root)
            _git(root, "checkout", "-b", "fix/clean-receipt")

            (root / "src" / "service.py").write_text(
                (root / "src" / "service.py").read_text(encoding="utf-8").replace(
                    "val if val <= 100 else 100",
                    "min(100, val)",
                ),
                encoding="utf-8",
            )
            _commit_all(root, "fix: use min in _clamp_internal")

            json_out = ext_dir / "receipt.json"
            md_in_repo = root / "PR_RECEIPT.md"

            rc_gen_j, _out_j, err_j = _run_review_cli(
                ["--repo-root", str(root), "--base-ref", "main", "--json", "--output", str(json_out)]
            )
            self.assertEqual(rc_gen_j, 0, err_j)
            self.assertTrue(json_out.is_file())

            rc_ver_j, ver_j_out, ver_j_err = _run_review_cli(
                ["--repo-root", str(root), "--verify-receipt", str(json_out)]
            )
            self.assertEqual(rc_ver_j, 0, ver_j_err)
            self.assertIn("OK: Verified review receipt", ver_j_out)

            rc_gen_m, md_stdout, err_m = _run_review_cli(
                ["--repo-root", str(root), "--base-ref", "main", "--output", str(md_in_repo)]
            )
            self.assertEqual(rc_gen_m, 0, err_m)
            self.assertIn("# PR Review Receipt — 🟢 Tier 0", md_stdout)
            self.assertIn("## 3-Pillar Proof Summary", md_stdout)

            rc_ver_m, ver_m_out, ver_m_err = _run_review_cli(
                ["--repo-root", str(root), "--verify-receipt", str(md_in_repo), "--json"]
            )
            self.assertEqual(rc_ver_m, 0, ver_m_err)
            ver_payload = json.loads(ver_m_out)
            self.assertTrue(ver_payload["ok"])
            self.assertEqual(ver_payload["risk_tier"], 0)

    def test_verify_receipt_rejects_tampered_payload_forged_tier_stale_head_and_dirty_tree(self) -> None:
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as out_td:
            root = Path(td).resolve()
            ext_dir = Path(out_td).resolve()
            _setup_profile_a_repo(root)
            _git(root, "checkout", "-b", "chore/tamper-checks")

            (root / "src" / "service.py").write_text(
                (root / "src" / "service.py").read_text(encoding="utf-8")
                + "\n# rule0-ok: audited legacy constant\n",
                encoding="utf-8",
            )
            _commit_all(root, "chore: add rule0-ok line")

            receipt_file = ext_dir / "receipt.json"
            rc_gen, _out_g, err_g = _run_review_cli(
                ["--repo-root", str(root), "--base-ref", "main", "--json", "--output", str(receipt_file)]
            )
            self.assertEqual(rc_gen, 0, err_g)
            authentic_text = receipt_file.read_text(encoding="utf-8")
            authentic_obj = json.loads(authentic_text)
            self.assertEqual(authentic_obj["risk_tier"], 2)

            # 1. Hand-tampering risk_tier without recomputing receipt_sha256 -> [ReceiptTampered]
            tampered_obj = dict(authentic_obj, risk_tier=0)
            tampered_file = ext_dir / "tampered.json"
            tampered_file.write_text(json.dumps(tampered_obj, indent=2), encoding="utf-8")
            res_tampered = review_pack.verify_review_receipt(root, tampered_file)
            self.assertFalse(res_tampered["ok"])
            self.assertTrue(any("[ReceiptTampered]" in e for e in res_tampered["errors"]), res_tampered["errors"])

            # 2. Forging risk_tier=0 AND recomputing receipt_sha256 -> [ReceiptTierTampered]
            forged_obj = dict(authentic_obj, risk_tier=0)
            forged_obj["receipt_sha256"] = review_pack.compute_receipt_sha256(forged_obj)
            forged_file = ext_dir / "forged.json"
            forged_file.write_text(json.dumps(forged_obj, indent=2), encoding="utf-8")
            res_forged = review_pack.verify_review_receipt(root, forged_file)
            self.assertFalse(res_forged["ok"])
            self.assertTrue(any("[ReceiptTierTampered]" in e for e in res_forged["errors"]), res_forged["errors"])

            # 3. Non-finite JSON constant (NaN) -> [ReceiptParseError]
            nan_file = ext_dir / "nan.json"
            nan_file.write_text('{"schema_version": "1.0", "bad": NaN}', encoding="utf-8")
            res_nan = review_pack.verify_review_receipt(root, nan_file)
            self.assertFalse(res_nan["ok"])
            self.assertTrue(any("Non-finite" in e or "[ReceiptParseError]" in e for e in res_nan["errors"]))

            # 4. Dirty working tree rejected during both generation (without --allow-dirty) and --verify-receipt
            (root / "scripts" / "helper.py").write_text("def dirty() -> int:\n    return 1\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, r"\[ReceiptDirtyTree\]"):
                review_pack.build_review_receipt(root, base_ref="main")

            res_dirty = review_pack.verify_review_receipt(root, receipt_file)
            self.assertFalse(res_dirty["ok"])
            self.assertTrue(any("[ReceiptDirtyTree]" in e for e in res_dirty["errors"]), res_dirty["errors"])

            # 5. Stale HEAD commit after a new commit lands -> [ReceiptStaleHead]
            _commit_all(root, "chore: advance HEAD past receipt")
            rc_stale, _out_st, err_st = _run_review_cli(
                ["--repo-root", str(root), "--verify-receipt", str(receipt_file)]
            )
            self.assertNotEqual(rc_stale, 0)
            self.assertIn("[ReceiptStaleHead]", err_st)

    def test_verify_receipt_recomputes_live_state_and_rejects_full_forgeries_across_tiers_and_pillars(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as out_td:
            root = Path(td).resolve()
            ext_dir = Path(out_td).resolve()
            _setup_profile_a_repo(root)

            # 1. Forged Tier 2 -> Tier 0 where attacker strips attention_hotspots AND added_rule0_ok_count=0
            #    and recomputes canonical receipt_sha256 (defeating pure JSON-only tier consistency checks!)
            _git(root, "checkout", "-b", "forged/tier2-wipe")
            (root / "src" / "service.py").write_text(
                (root / "src" / "service.py").read_text(encoding="utf-8")
                + "\n# rule0-ok: hidden exemption in diff\n",
                encoding="utf-8",
            )
            _commit_all(root, "chore: add rule0-ok exemption")

            auth_t2 = review_pack.build_review_receipt(root, base_ref="main")
            self.assertEqual(auth_t2["risk_tier"], 2)
            wiped_t2 = json.loads(json.dumps(auth_t2))
            wiped_t2["risk_tier"] = 0
            wiped_t2["risk_reasons"] = ["Tier 0 (Fast-Track / Internal): forged clean claim"]
            wiped_t2["attention_hotspots"] = []
            wiped_t2["pillar_testing"]["added_rule0_ok_count"] = 0
            wiped_t2["receipt_sha256"] = review_pack.compute_receipt_sha256(wiped_t2)
            self.assertEqual(review_pack.validate_review_receipt_schema(wiped_t2, schema=CANONICAL_SCHEMA), [])

            wiped_t2_path = ext_dir / "forged_t2_to_t0.json"
            wiped_t2_path.write_text(json.dumps(wiped_t2, indent=2), encoding="utf-8")
            rc_t2, _out_t2, err_t2 = _run_review_cli(
                ["--repo-root", str(root), "--verify-receipt", str(wiped_t2_path)]
            )
            self.assertEqual(rc_t2, 1)
            self.assertIn("[ReceiptTierTampered]", err_t2)
            self.assertIn("[ReceiptTampered]", err_t2)

            # 2. Forged Tier 1 -> Tier 0 on a spec-touching diff (touched_any_spec=True, 0 symbol drift)
            _git(root, "checkout", "main")
            _git(root, "checkout", "-b", "forged/tier1-spec-touch")
            cap_p = root / "spec" / "capabilities" / "CAP-001.md"
            cap_p.write_text(
                cap_p.read_text(encoding="utf-8") + "\n- Clarified quota invariant note.\n",
                encoding="utf-8",
            )
            self.assertTrue(spec.compile_index(root)["ok"])
            _commit_all(root, "docs(spec): clarify CAP-001 note")

            auth_t1 = review_pack.build_review_receipt(root, base_ref="main")
            self.assertEqual(auth_t1["risk_tier"], 1)
            forged_t1 = json.loads(json.dumps(auth_t1))
            forged_t1["risk_tier"] = 0
            forged_t1["risk_reasons"] = ["Tier 0: forged downgrade on spec diff"]
            forged_t1["receipt_sha256"] = review_pack.compute_receipt_sha256(forged_t1)
            forged_t1_path = ext_dir / "forged_t1_to_t0.json"
            forged_t1_path.write_text(json.dumps(forged_t1, indent=2), encoding="utf-8")

            res_t1 = review_pack.verify_review_receipt(root, forged_t1_path)
            self.assertFalse(res_t1["ok"])
            self.assertTrue(any("[ReceiptTierTampered]" in e for e in res_t1["errors"]), res_t1["errors"])

            # 3. Forged Pillar 2 ok=False -> ok=True (hiding a 0-assertion test failure) + Pillar 3 ledger CLI forwarding
            _git(root, "checkout", "main")
            _git(root, "checkout", "-b", "forged/pillar2-flip")
            (root / "tests" / "test_service.py").write_text(
                (root / "tests" / "test_service.py").read_text(encoding="utf-8")
                + "\n    def test_zero_assertion_smoke(self) -> None:\n"
                + "        compute_quota(10)\n",
                encoding="utf-8",
            )
            head_p2 = _commit_all(root, "test: add broken zero-assertion test")

            auth_fail_p2 = review_pack.build_review_receipt(root, base_ref="main")
            self.assertFalse(auth_fail_p2["pillar_testing"]["ok"])
            forged_p2 = json.loads(json.dumps(auth_fail_p2))
            forged_p2["risk_tier"] = 0
            forged_p2["pillar_testing"]["ok"] = True
            forged_p2["pillar_testing"]["violations"] = []
            if isinstance(forged_p2["pillar_testing"]["static_audit"], dict):
                forged_p2["pillar_testing"]["static_audit"]["ok"] = True
                forged_p2["pillar_testing"]["static_audit"]["no_assertion_count"] = 0
                forged_p2["pillar_testing"]["static_audit"]["counts_by_rule"] = {}
            forged_p2["receipt_sha256"] = review_pack.compute_receipt_sha256(forged_p2)
            forged_p2_path = ext_dir / "forged_p2_ok.json"
            forged_p2_path.write_text(json.dumps(forged_p2, indent=2), encoding="utf-8")

            res_p2 = review_pack.verify_review_receipt(root, forged_p2_path)
            self.assertFalse(res_p2["ok"])
            self.assertTrue(any("pillar_testing.ok=true" in e for e in res_p2["errors"]), res_p2["errors"])

            # 4. Forwarding --ledger-path, --baseline-run, --candidate-run on --verify-receipt catches forged Pillar 3 ok=True
            _git(root, "checkout", "main")
            _git(root, "checkout", "-b", "forged/pillar3-eval")
            (root / "scripts" / "helper.py").write_text(
                "def format_banner(name: str) -> str:\n    return f'*** {name} ***'\n",
                encoding="utf-8",
            )
            head_p3 = _commit_all(root, "chore: update helper banner")
            ledger_file = ext_dir / "eval_ledger.jsonl"
            clean_sa = _make_clean_split_audit()
            upsert_experiment_run(
                {
                    "run_id": "b1",
                    "status": "baseline",
                    "git_commit_sha": head_p3,
                    "git_tree_dirty": False,
                    "metrics": {"precision": 0.8, "recall": 0.8, "f1": 0.8},
                    "split_audit": clean_sa,
                    "env_provenance": _make_env_prov(world_sha="a" * 64, head_sha=head_p3),
                },
                ledger_path=ledger_file,
            )
            upsert_experiment_run(
                {
                    "run_id": "c-drift",
                    "status": "ablation",
                    "git_commit_sha": head_p3,
                    "git_tree_dirty": False,
                    "metrics": {"precision": 0.85, "recall": 0.85, "f1": 0.85},
                    "split_audit": clean_sa,
                    "env_provenance": _make_env_prov(world_sha="b" * 64, head_sha=head_p3),
                },
                ledger_path=ledger_file,
            )
            auth_p3 = review_pack.build_review_receipt(
                root,
                base_ref="main",
                ledger_path=str(ledger_file),
                baseline_run_id="b1",
                candidate_run_id="c-drift",
            )
            self.assertFalse(auth_p3["pillar_evaluation"]["ok"])
            forged_p3 = json.loads(json.dumps(auth_p3))
            forged_p3["risk_tier"] = 0
            forged_p3["pillar_evaluation"]["ok"] = True
            forged_p3["pillar_evaluation"]["status"] = "MATCH"
            forged_p3["pillar_evaluation"]["env_world_sha256_match"] = True
            forged_p3["pillar_evaluation"]["violations"] = []
            forged_p3["receipt_sha256"] = review_pack.compute_receipt_sha256(forged_p3)
            forged_p3_path = ext_dir / "forged_p3.json"
            forged_p3_path.write_text(json.dumps(forged_p3, indent=2), encoding="utf-8")

            rc_p3, _out_p3, err_p3 = _run_review_cli(
                [
                    "--repo-root",
                    str(root),
                    "--verify-receipt",
                    str(forged_p3_path),
                    "--ledger-path",
                    str(ledger_file),
                    "--baseline-run",
                    "b1",
                    "--candidate-run",
                    "c-drift",
                ]
            )
            self.assertEqual(rc_p3, 1)
            self.assertIn("pillar_evaluation.ok=true", err_p3)
            self.assertNotEqual(head_p2, head_p3)

    def test_verify_receipt_ignores_untracked_skip_dirs_across_profile_a_and_profile_b(self) -> None:
        """Issue #325: dual-profile test ensuring --verify-receipt ignores untracked skip_dirs only."""
        from rule0._review_pillars import inspect_working_tree_dirty_entries

        # Profile A (src/ + scripts/) with custom skip_dirs runtime folder
        with tempfile.TemporaryDirectory() as td_a, tempfile.TemporaryDirectory() as out_a:
            root_a = Path(td_a).resolve()
            ext_a = Path(out_a).resolve()
            _setup_profile_a_repo(root_a)
            cfg_path = root_a / ".agents" / "rule0.json"
            cfg_data = json.loads(cfg_path.read_text(encoding="utf-8"))
            cfg_data["rule0"]["skip_dirs"] = [".git", "__pycache__", ".venv", "build", "bench_runs"]
            cfg_path.write_text(json.dumps(cfg_data, indent=2) + "\n", encoding="utf-8")
            _commit_all(root_a, "chore: configure custom skip_dirs")

            _git(root_a, "checkout", "-b", "feat/profile-a-skip-dirs")
            (root_a / "src" / "service.py").write_text(
                (root_a / "src" / "service.py").read_text(encoding="utf-8").replace(
                    "val if val <= 100 else 100",
                    "min(100, val)",
                ),
                encoding="utf-8",
            )
            _commit_all(root_a, "fix: simplify clamp")

            rec_a = ext_a / "receipt_a.md"
            rc_gen_a, _oa, ea = _run_review_cli(
                ["--repo-root", str(root_a), "--base-ref", "main", "--output", str(rec_a)]
            )
            self.assertEqual(rc_gen_a, 0, ea)

            # Untracked skip_dirs runtime outputs pass --verify-receipt
            (root_a / "bench_runs" / "trial1").mkdir(parents=True)
            (root_a / "bench_runs" / "trial1" / "results.json").write_text('{"score": 1}\n', encoding="utf-8")
            (root_a / "build").mkdir()
            (root_a / "build" / "pkg.whl").write_text("wheel\n", encoding="utf-8")
            ver_a = review_pack.verify_review_receipt(root_a, rec_a)
            self.assertTrue(ver_a["ok"], ver_a["errors"])

            # Root-level untracked regular file outside skip_dirs fails closed
            stray_a = root_a / "src" / "untracked_mod.py"
            stray_a.write_text("X = 1\n", encoding="utf-8")
            ver_a_stray = review_pack.verify_review_receipt(root_a, rec_a)
            self.assertFalse(ver_a_stray["ok"])
            self.assertTrue(any("[ReceiptDirtyTree]" in e for e in ver_a_stray["errors"]), ver_a_stray["errors"])
            stray_a.unlink()

            # Adversarial skip_dirs=[".", "..", ""] never ignores repo-root untracked files
            root_file = root_a / "scratch.txt"
            root_file.write_text("tmp\n", encoding="utf-8")
            self.assertEqual(
                inspect_working_tree_dirty_entries(root_a, ignore_untracked_skip_dirs=[".", "..", "", "build", "bench_runs"]),
                ["?? scratch.txt"],
            )
            root_file.unlink()

            # Tracked modification fails closed even when skip_dirs are present
            (root_a / "scripts" / "helper.py").write_text("def format_banner(name: str) -> str:\n    return name\n", encoding="utf-8")
            ver_a_mod = review_pack.verify_review_receipt(root_a, rec_a)
            self.assertFalse(ver_a_mod["ok"])
            self.assertTrue(any("[ReceiptDirtyTree]" in e for e in ver_a_mod["errors"]), ver_a_mod["errors"])

        # Profile B (backend/ + frontend/ monorepo) with nested .venv/ and node_modules/
        with tempfile.TemporaryDirectory() as td_b, tempfile.TemporaryDirectory() as out_b:
            root_b = Path(td_b).resolve()
            ext_b = Path(out_b).resolve()
            _setup_profile_b_monorepo(root_b)
            _git(root_b, "checkout", "-b", "feat/profile-b-skip-dirs")
            (root_b / "backend" / "billing.py").write_text(
                "def approve_charge(cents: int) -> bool:\n"
                "    if cents < 0:\n"
                "        raise ValueError('negative cents')\n"
                "    return cents >= 50\n\n"
                "# internal note\n",
                encoding="utf-8",
            )
            _commit_all(root_b, "chore: annotate billing")

            rec_b = ext_b / "receipt_b.json"
            rc_gen_b, _ob, eb = _run_review_cli(
                ["--repo-root", str(root_b), "--base-ref", "main", "--json", "--output", str(rec_b)]
            )
            self.assertEqual(rc_gen_b, 0, eb)

            # Nested default skip_dirs (backend/.venv and frontend/node_modules) pass --verify-receipt
            (root_b / "backend" / ".venv").mkdir()
            (root_b / "backend" / ".venv" / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
            (root_b / "frontend" / "node_modules" / "pkg").mkdir(parents=True)
            (root_b / "frontend" / "node_modules" / "pkg" / "index.js").write_text("module.exports = {};\n", encoding="utf-8")
            ver_b = review_pack.verify_review_receipt(root_b, rec_b)
            self.assertTrue(ver_b["ok"], ver_b["errors"])

            # Untracked file in frontend/ outside skip_dirs fails closed
            stray_b = root_b / "frontend" / "draft.ts"
            stray_b.write_text("export const draft = 1;\n", encoding="utf-8")
            ver_b_stray = review_pack.verify_review_receipt(root_b, rec_b)
            self.assertFalse(ver_b_stray["ok"])
            self.assertTrue(any("[ReceiptDirtyTree]" in e for e in ver_b_stray["errors"]), ver_b_stray["errors"])


class TestReviewPackMonorepoMutationEvalAndCli(unittest.TestCase):
    def test_profile_b_monorepo_with_mutation_and_cli_aliases(self) -> None:
        proc_direct = subprocess.run(
            [sys.executable, str(REPO_ROOT / "rule0" / "review_pack.py"), "--help"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15.0,
        )
        self.assertEqual(proc_direct.returncode, 0, proc_direct.stderr)
        self.assertIn("--verify-receipt", proc_direct.stdout)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _setup_profile_b_monorepo(root)
            _git(root, "checkout", "-b", "feat/monorepo-guard-update")

            (root / "backend" / "billing.py").write_text(
                "def approve_charge(cents: int) -> bool:\n"
                "    if cents < 0:\n"
                "        raise ValueError('negative cents')\n"
                "    return cents >= 100\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_billing.py").write_text(
                "import unittest\n"
                "from backend.billing import approve_charge\n\n"
                "class TestBilling(unittest.TestCase):\n"
                "    def test_approve_charge_threshold(self) -> None:\n"
                "        self.assertTrue(approve_charge(100))\n"
                "        self.assertFalse(approve_charge(99))\n\n"
                "    def test_approve_charge_rejects_negative(self) -> None:\n"
                "        with self.assertRaises(ValueError):\n"
                "            approve_charge(-1)\n",
                encoding="utf-8",
            )
            _commit_all(root, "fix: raise charge threshold to 100 cents")

            rc_rp, out_rp, err_rp = _run_unified_cli(
                [
                    "review-pack",
                    "--repo-root",
                    str(root),
                    "--base-ref",
                    "main",
                    "--include-mutation",
                    "--min-mutation-score",
                    "1.0",
                    "--json",
                ]
            )
            self.assertEqual(rc_rp, 0, err_rp)
            receipt = json.loads(out_rp)
            self.assertEqual(review_pack.validate_review_receipt_schema(receipt, schema=CANONICAL_SCHEMA), [])
            self.assertEqual(receipt["risk_tier"], 0)
            mut = receipt["pillar_testing"]["mutation_audit"]
            self.assertIsNotNone(mut)
            assert isinstance(mut, dict)
            self.assertTrue(mut["ok"])
            self.assertGreaterEqual(mut["killed"], 1)
            self.assertEqual(mut["survived"], 0)
            self.assertEqual(mut["score"], 1.0)

            rc_alias, out_alias, err_alias = _run_unified_cli(
                ["pr-receipt", "--repo-root", str(root), "--base-ref", "main"]
            )
            self.assertEqual(rc_alias, 0, err_alias)
            self.assertIn("# PR Review Receipt — 🟢 Tier 0", out_alias)

    def test_pillar_evaluation_ledger_match_vs_env_drift_and_require_eval(self) -> None:
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as ledger_td:
            root = Path(td).resolve()
            ledger_dir = Path(ledger_td).resolve()
            _setup_profile_a_repo(root)
            _git(root, "checkout", "-b", "eval/ablation-check")
            (root / "scripts" / "helper.py").write_text(
                "def format_banner(name: str) -> str:\n    return f'== {name} =='\n",
                encoding="utf-8",
            )
            head_sha = _commit_all(root, "chore: tweak script banner")

            # Keep ledger outside working tree (or committed) so working tree stays clean
            ledger_file = ledger_dir / "ledger.jsonl"
            clean_sa = _make_clean_split_audit()
            upsert_experiment_run(
                {
                    "run_id": "base-v1",
                    "status": "baseline",
                    "git_commit_sha": head_sha,
                    "git_tree_dirty": False,
                    "metrics": {"precision": 0.8, "recall": 0.8, "f1": 0.8},
                    "split_audit": clean_sa,
                    "env_provenance": _make_env_prov(world_sha="1" * 64, head_sha=head_sha),
                },
                ledger_path=ledger_file,
            )
            upsert_experiment_run(
                {
                    "run_id": "cand-match",
                    "status": "promoted",
                    "git_commit_sha": head_sha,
                    "git_tree_dirty": False,
                    "metrics": {"precision": 0.85, "recall": 0.85, "f1": 0.85},
                    "split_audit": clean_sa,
                    "env_provenance": _make_env_prov(world_sha="1" * 64, head_sha=head_sha),
                },
                ledger_path=ledger_file,
            )
            upsert_experiment_run(
                {
                    "run_id": "cand-drift",
                    "status": "ablation",
                    "git_commit_sha": head_sha,
                    "git_tree_dirty": False,
                    "metrics": {"precision": 0.86, "recall": 0.86, "f1": 0.86},
                    "split_audit": clean_sa,
                    "env_provenance": _make_env_prov(world_sha="2" * 64, head_sha=head_sha),
                },
                ledger_path=ledger_file,
            )

            # 1. Clean MATCH passes Pillar 3 and keeps Tier 0 fast-track
            rc_ok, out_ok, err_ok = _run_review_cli(
                [
                    "--repo-root",
                    str(root),
                    "--base-ref",
                    "main",
                    "--ledger-path",
                    str(ledger_file),
                    "--compare-runs",
                    "base-v1",
                    "cand-match",
                    "--require-eval",
                    "--json",
                ]
            )
            self.assertEqual(rc_ok, 0, err_ok)
            rec_ok = json.loads(out_ok)
            self.assertEqual(review_pack.validate_review_receipt_schema(rec_ok, schema=CANONICAL_SCHEMA), [])
            self.assertTrue(rec_ok["pillar_evaluation"]["applicable"])
            self.assertTrue(rec_ok["pillar_evaluation"]["ok"])
            self.assertEqual(rec_ok["pillar_evaluation"]["status"], "MATCH")
            self.assertEqual(rec_ok["pillar_evaluation"]["split_audit_status"], "CLEAN")
            self.assertIs(rec_ok["pillar_evaluation"]["env_world_sha256_match"], True)
            self.assertIs(rec_ok["pillar_evaluation"]["git_dirty"], False)
            self.assertEqual(rec_ok["risk_tier"], 0)

            # 2. ENV_DRIFT fails closed (CLI exit 1) and escalates receipt to Tier 2
            rc_drift, out_drift, _err_drift = _run_review_cli(
                [
                    "--repo-root",
                    str(root),
                    "--base-ref",
                    "main",
                    "--ledger-path",
                    str(ledger_file),
                    "--baseline-run",
                    "base-v1",
                    "--candidate-run",
                    "cand-drift",
                    "--json",
                ]
            )
            self.assertEqual(rc_drift, 1)
            rec_drift = json.loads(out_drift)
            self.assertEqual(review_pack.validate_review_receipt_schema(rec_drift, schema=CANONICAL_SCHEMA), [])
            self.assertFalse(rec_drift["pillar_evaluation"]["ok"])
            self.assertEqual(rec_drift["pillar_evaluation"]["status"], "ENV_DRIFT")
            self.assertIs(rec_drift["pillar_evaluation"]["env_world_sha256_match"], False)
            self.assertEqual(rec_drift["risk_tier"], 2)

            # 3. --require-eval without runs fails closed
            rc_req, _out_req, err_req = _run_review_cli(
                ["--repo-root", str(root), "--base-ref", "main", "--require-eval"]
            )
            self.assertEqual(rc_req, 1)
            self.assertIn("[EvalRequired]", err_req)

    def test_pillar_design_external_contracts_schema_render_verify_and_spec_hint(self) -> None:
        import hashlib
        from rule0.config import ConfigError, load_config

        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as out_td:
            root = Path(td).resolve()
            ext_dir = Path(out_td).resolve()
            _setup_profile_a_repo(root)

            # Add a real spec/external_contracts.lock.json so the real companion SdidPlugin
            # emits pillar_design.external_contracts end-to-end (exact #265 cross-package path).
            upstream_src = root / "spec" / "upstream_demo.json"
            upstream_src.write_text('{"messages_or_schemas":{},"error_and_status_enums":{}}\n', encoding="utf-8")
            src_sha = hashlib.sha256(upstream_src.read_bytes()).hexdigest()
            lock_doc = {
                "schema_version": "1.0",
                "contracts": [
                    {
                        "contract_id": "EXT-DEMO",
                        "upstream_source": "spec/upstream_demo.json",
                        "pinned_version": "1.0.0",
                        "extractor": "normalized_json",
                        "source_sha256": src_sha,
                        "messages_or_schemas": {},
                        "error_and_status_enums": {},
                        "dispositions": {},
                    }
                ],
            }
            (root / "spec" / "external_contracts.lock.json").write_text(
                json.dumps(lock_doc, indent=2) + "\n", encoding="utf-8"
            )
            _commit_all(root, "docs(spec): add real external_contracts.lock.json baseline")
            _git(root, "checkout", "-b", "feat/external-contracts-receipt")
            (root / "src" / "service.py").write_text(
                (root / "src" / "service.py").read_text(encoding="utf-8").replace(
                    "val if val <= 100 else 100",
                    "min(100, val)",
                ),
                encoding="utf-8",
            )
            _commit_all(root, "fix: clamp helper under external_contracts.lock.json")

            rec = review_pack.build_review_receipt(root, base_ref="main")
            self.assertEqual(review_pack.validate_review_receipt_schema(rec), [])
            self.assertEqual(review_pack.validate_review_receipt_schema(rec, schema=CANONICAL_SCHEMA), [])
            ext_payload = rec["pillar_design"]["external_contracts"]
            self.assertTrue(ext_payload["ok"], ext_payload)
            self.assertEqual(ext_payload["verified_contracts"], 1)
            self.assertEqual(ext_payload["lock_path"], "spec/external_contracts.lock.json")

            md = review_pack.render_review_receipt_markdown(rec)
            self.assertIn("external_contracts=`OK` (1 lock(s))", md)
            self.assertIn("External Contract Locks", md)

            rec_path = ext_dir / "ext_receipt.md"
            rec_path.write_text(md, encoding="utf-8")
            ver_ok = review_pack.verify_review_receipt(root, receipt_path=rec_path)
            self.assertTrue(ver_ok["ok"], ver_ok["errors"])

            # Tampering external_contracts (even with recomputed receipt_sha256) fails closed
            tampered = json.loads(json.dumps(rec))
            tampered["pillar_design"]["external_contracts"]["verified_contracts"] = 99
            tampered["receipt_sha256"] = review_pack.compute_receipt_sha256(tampered)
            tampered_path = ext_dir / "tampered_ext.json"
            tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
            ver_bad = review_pack.verify_review_receipt(root, receipt_path=tampered_path)
            self.assertFalse(ver_bad["ok"])
            self.assertTrue(
                any("pillar_design.external_contracts" in err for err in ver_bad["errors"]),
                ver_bad["errors"],
            )

            # Negative schema checks: extra key, negative count, bool-as-int, missing required key
            for bad_ext in (
                {**ext_payload, "extra_key": 1},
                {**ext_payload, "verified_contracts": -1},
                {**ext_payload, "verified_contracts": True},
                {"ok": True, "lock_path": None, "violations": []},
            ):
                bad_rec = json.loads(json.dumps(rec))
                bad_rec["pillar_design"]["external_contracts"] = bad_ext
                self.assertTrue(review_pack.validate_review_receipt_schema(bad_rec), f"expected schema error for {bad_ext}")
                self.assertTrue(
                    review_pack.validate_review_receipt_schema(bad_rec, schema=CANONICAL_SCHEMA),
                    f"expected canonical schema error for {bad_ext}",
                )

            # Option 1 DX check: unknown top-level spec/ledger keys fail closed with actionable plugins.sdid hint
            for section, bad_key in (("spec", "external_contracts_lock"), ("ledger", "custom_sdid_flag")):
                (root / ".agents" / "rule0.json").write_text(
                    json.dumps({section: {bad_key: "x"}}),
                    encoding="utf-8",
                )
                with self.assertRaises(ConfigError) as ctx:
                    load_config(root, require_config=True)
                self.assertIn(f"plugins.sdid.{section}", str(ctx.exception))
                self.assertIn(".agents/sdid.json", str(ctx.exception))

    def test_pillar_design_co_amendment_prompts_and_hotspot_schema_live_sdid(self) -> None:
        from rule0._review_render import FALLBACK_REVIEW_RECEIPT_SCHEMA

        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as out_td:
            root = Path(td).resolve()
            ext_dir = Path(out_td).resolve()
            _setup_profile_a_repo(root)

            # Add companion reference docs on main so live rule0-sdid emits both untouched_capabilities
            # and untouched_companion_refs plus a decision_co_amendment_check hotspot (#328).
            refs_dir = root / "spec" / "references"
            refs_dir.mkdir(parents=True, exist_ok=True)
            (refs_dir / "DEC-001-REF.md").write_text("# DEC-001 Quick Reference\n", encoding="utf-8")
            (refs_dir / "CAP-001-REF.md").write_text("# CAP-001 Quick Reference\n", encoding="utf-8")
            _commit_all(root, "docs(spec): add companion reference docs on main")

            _git(root, "checkout", "-b", "feat/dec-co-amendment-prompt")
            dec_path = root / "spec" / "decisions" / "DEC-001.md"
            dec_text = dec_path.read_text(encoding="utf-8")
            dec_path.write_text(
                dec_text + "\n## Editorial Hygiene Amendments\n\n- Clarified quota clamping rationale.\n",
                encoding="utf-8",
            )
            self.assertTrue(spec.compile_index(root)["ok"])
            _commit_all(root, "docs(spec): amend DEC-001 without touching linked CAP or REF docs")

            rec = review_pack.build_review_receipt(root, base_ref="main")
            self.assertEqual(review_pack.validate_review_receipt_schema(rec), [])
            self.assertEqual(review_pack.validate_review_receipt_schema(rec, schema=CANONICAL_SCHEMA), [])
            self.assertEqual(
                review_pack.validate_review_receipt_schema(rec, schema=FALLBACK_REVIEW_RECEIPT_SCHEMA),
                [],
            )

            prompts = rec["pillar_design"].get("co_amendment_prompts")
            self.assertIsInstance(prompts, list)
            self.assertEqual(len(prompts), 1, prompts)
            prompt0 = prompts[0]
            self.assertEqual(prompt0["decision_id"], "DEC-001")
            self.assertEqual(prompt0["decision_path"], "spec/decisions/DEC-001.md")
            self.assertEqual(
                [c["id"] for c in prompt0["untouched_capabilities"]],
                ["CAP-001", "CAP-002"],
            )
            self.assertIn("spec/references/DEC-001-REF.md", prompt0["untouched_companion_refs"])
            self.assertIn("spec/references/CAP-001-REF.md", prompt0["untouched_companion_refs"])
            self.assertTrue(prompt0["message"])

            co_hotspots = [
                h for h in rec["attention_hotspots"] if h["kind"] == "decision_co_amendment_check"
            ]
            self.assertEqual(len(co_hotspots), 1, rec["attention_hotspots"])
            self.assertEqual(co_hotspots[0]["path"], "spec/decisions/DEC-001.md")
            self.assertEqual(co_hotspots[0]["symbol"], "DEC-001")

            md = review_pack.render_review_receipt_markdown(rec)
            self.assertIn("co_amendment_prompts=`1`", md)
            self.assertIn("Decision Co-Amendment Prompts (Advisory)", md)
            self.assertIn("`decision_co_amendment_check`", md)

            rec_path = ext_dir / "co_amend_receipt.md"
            rec_path.write_text(md, encoding="utf-8")
            ver_ok = review_pack.verify_review_receipt(root, receipt_path=rec_path)
            self.assertTrue(ver_ok["ok"], ver_ok["errors"])

            # Tampering co_amendment_prompts (even with recomputed receipt_sha256) fails closed
            tampered = json.loads(json.dumps(rec))
            tampered["pillar_design"]["co_amendment_prompts"] = []
            tampered["receipt_sha256"] = review_pack.compute_receipt_sha256(tampered)
            tampered_path = ext_dir / "tampered_co_amend.json"
            tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
            ver_bad = review_pack.verify_review_receipt(root, receipt_path=tampered_path)
            self.assertFalse(ver_bad["ok"])
            self.assertTrue(
                any("pillar_design.co_amendment_prompts" in err for err in ver_bad["errors"]),
                ver_bad["errors"],
            )

            # Negative schema checks against both canonical and embedded fallback schemas
            for bad_prompts in (
                [{**prompt0, "extra_key": True}],
                [{k: v for k, v in prompt0.items() if k != "message"}],
                [{**prompt0, "decision_id": ""}],
                [{**prompt0, "untouched_capabilities": [{"id": "CAP-001"}]}],
                [{**prompt0, "untouched_capabilities": [{"id": "CAP-001", "path": "spec/capabilities/CAP-001.md", "extra": 1}]}],
                [{**prompt0, "untouched_companion_refs": [""]}],
            ):
                bad_rec = json.loads(json.dumps(rec))
                bad_rec["pillar_design"]["co_amendment_prompts"] = bad_prompts
                self.assertTrue(
                    review_pack.validate_review_receipt_schema(bad_rec, schema=CANONICAL_SCHEMA),
                    f"expected canonical schema error for {bad_prompts}",
                )
                self.assertTrue(
                    review_pack.validate_review_receipt_schema(bad_rec, schema=FALLBACK_REVIEW_RECEIPT_SCHEMA),
                    f"expected fallback schema error for {bad_prompts}",
                )

            bad_hs_rec = json.loads(json.dumps(rec))
            bad_hs_rec["attention_hotspots"].append(
                {
                    "kind": "unknown_co_amendment_kind",
                    "path": "spec/decisions/DEC-001.md",
                    "line": 1,
                    "symbol": "DEC-001",
                    "detail": "invalid kind",
                }
            )
            self.assertTrue(review_pack.validate_review_receipt_schema(bad_hs_rec, schema=CANONICAL_SCHEMA))
            self.assertTrue(
                review_pack.validate_review_receipt_schema(bad_hs_rec, schema=FALLBACK_REVIEW_RECEIPT_SCHEMA)
            )


if __name__ == "__main__":
    unittest.main()
