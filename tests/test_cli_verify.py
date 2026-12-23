"""Unit tests for token-lean `rule0 verify` and surgical `rule0 upgrade-notes` / `sync --show-upgrade-notes`."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from rule0 import __version__, cli
from tests._sdid_test_helper import require_sdid

REPO_ROOT = Path(__file__).resolve().parent.parent


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(cwd), *args],
        check=True,
        capture_output=True,
        text=True,
        timeout=15.0,
    )


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue()


class TestRule0VerifySubcommand(unittest.TestCase):
    def test_level1_profile_a_concise_ok_fail_closed_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "src").mkdir()
            (root / "scripts").mkdir()
            (root / "src" / "calc.py").write_text(
                "def double(val: int) -> int:\n    return val * 2\n",
                encoding="utf-8",
            )
            (root / "scripts" / "run.py").write_text(
                "from src.calc import double\n\n\ndef main() -> int:\n    return double(2)\n",
                encoding="utf-8",
            )
            rc_init, _out_i, err_i = _run_cli(
                ["init", "--repo-root", str(root), "--level", "1", "--skip-hooks"]
            )
            self.assertEqual(rc_init, 0, err_i)

            # 1. Outside a Git worktree with no tests/ dir -> diff=skipped, spec=n/a, tests=n/a.
            rc_nogit, out_nogit, err_nogit = _run_cli(["verify", "--repo-root", str(root)])
            self.assertEqual(rc_nogit, 0, err_nogit)
            self.assertEqual(
                out_nogit.strip().splitlines(),
                ["VERIFY [OK]: guard=0, diff=skipped, spec=n/a, tests=n/a"],
            )

            # Explicit --staged outside Git fails closed instead of silently skipping.
            rc_bad_stg, out_bad_stg, _err_bad_stg = _run_cli(
                ["verify", "--repo-root", str(root), "--staged"]
            )
            self.assertEqual(rc_bad_stg, 1)
            self.assertIn("VERIFY [FAIL]:", out_bad_stg)
            self.assertIn("[DiffGitError]", out_bad_stg)

            # 2. Initialize Git repo with a single initial root commit -> diff=skipped.
            _git(root, "init", "-b", "main")
            _git(root, "config", "user.email", "test@example.com")
            _git(root, "config", "user.name", "Test")
            (root / "tests").mkdir()
            (root / "tests" / "test_calc.py").write_text(
                "import unittest\nfrom src.calc import double\n\n"
                "class CalcTests(unittest.TestCase):\n"
                "    def test_double(self) -> None:\n"
                "        self.assertEqual(double(3), 6)\n",
                encoding="utf-8",
            )
            _git(root, "add", "-A")
            _git(root, "commit", "-m", "initial root commit")

            rc_root_c, out_root_c, err_root_c = _run_cli(["verify", "--repo-root", str(root)])
            self.assertEqual(rc_root_c, 0, err_root_c)
            self.assertEqual(
                out_root_c.strip().splitlines(),
                ["VERIFY [OK]: guard=0, diff=skipped, spec=n/a, tests=static-ok"],
            )

            # 3. Second commit makes HEAD~1 resolvable -> diff=0, 1 single line output.
            (root / "src" / "calc.py").write_text(
                "def double(val: int) -> int:\n    return val * 2\n\n"
                "def triple(val: int) -> int:\n    return val * 3\n",
                encoding="utf-8",
            )
            _git(root, "add", "-A")
            _git(root, "commit", "-m", "add triple")

            rc_ok, out_ok, err_ok = _run_cli(["verify", "--repo-root", str(root), "--quiet"])
            self.assertEqual(rc_ok, 0, err_ok)
            self.assertEqual(
                out_ok.strip().splitlines(),
                ["VERIFY [OK]: guard=0, diff=0, spec=n/a, tests=static-ok"],
            )

            # 4. Introduce a broad-except violation -> fails closed with violation lines only (zero OK banners).
            (root / "src" / "calc.py").write_text(
                "def bad() -> int:\n"
                "    try:\n"
                "        return 1\n"
                "    except Exception:\n"
                "        return 0\n",
                encoding="utf-8",
            )
            rc_fail, out_fail, _err_fail = _run_cli(
                ["verify", "--repo-root", str(root), "--no-cache"]
            )
            self.assertEqual(rc_fail, 1)
            fail_lines = out_fail.strip().splitlines()
            self.assertTrue(fail_lines[0].startswith("VERIFY [FAIL]: guard=1, diff=1, spec=n/a, tests=static-ok"))
            self.assertTrue(any("BroadExcept" in ln for ln in fail_lines[1:]))
            self.assertNotIn("OK:", out_fail)

            # 5. Deterministic --json output on failure.
            rc_json, out_json, _err_json = _run_cli(
                ["verify", "--repo-root", str(root), "--no-cache", "--json"]
            )
            self.assertEqual(rc_json, 1)
            payload = json.loads(out_json)
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["guard"]["violation_count"], 1)
            self.assertEqual(payload["diff"]["violation_count"], 1)
            self.assertFalse(payload["spec"]["applicable"])
            self.assertEqual(payload["spec"]["status"], "n/a")
            self.assertTrue(payload["tests"]["applicable"])
            self.assertGreaterEqual(len(payload["violations"]), 2)

            # 6. Mutually exclusive flags and unresolvable --base-ref fail closed.
            rc_excl, _out_e, err_e = _run_cli(
                ["verify", "--repo-root", str(root), "--staged", "--base-ref", "main"]
            )
            self.assertEqual(rc_excl, 2)
            self.assertIn("mutually exclusive", err_e)

            rc_qv, _out_qv, err_qv = _run_cli(
                ["verify", "--repo-root", str(root), "--quiet", "--verbose"]
            )
            self.assertEqual(rc_qv, 2)
            self.assertIn("mutually exclusive", err_qv)

            rc_bad_ref, out_bad_ref, _err_br = _run_cli(
                ["verify", "--repo-root", str(root), "--base-ref", "refs/heads/does-not-exist"]
            )
            self.assertEqual(rc_bad_ref, 1)
            self.assertIn("[DiffBaseRefError]", out_bad_ref)

    def test_level2_profile_b_monorepo_with_tests_suppresses_slowest_table_unless_verbose_or_budget_fail(
        self,
    ) -> None:
        require_sdid(self)
        from sdid import spec

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "backend" / "app").mkdir(parents=True)
            (root / "frontend" / "src").mkdir(parents=True)
            (root / "tests").mkdir()
            (root / "backend" / "app" / "__init__.py").write_text("", encoding="utf-8")
            (root / "backend" / "app" / "service.py").write_text(
                "def health() -> str:\n    return 'healthy'\n",
                encoding="utf-8",
            )
            (root / "frontend" / "src" / "index.ts").write_text(
                "export const READY = true;\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_service.py").write_text(
                "import unittest\nfrom backend.app.service import health\n\n"
                "class ServiceTests(unittest.TestCase):\n"
                "    def test_health_ok(self) -> None:\n"
                "        print('chatty stdout from unit test')\n"
                "        self.assertEqual(health(), 'healthy')\n\n"
                "    def test_health_not_empty(self) -> None:\n"
                "        self.assertNotEqual(health(), '')\n",
                encoding="utf-8",
            )

            # Build minimal valid 5-layer clean-room spec/ tree for Profile B monorepo.
            for sub in ("architecture", "schemas", "capabilities", "decisions", "contracts"):
                (root / "spec" / sub).mkdir(parents=True)
            (root / "spec" / "architecture" / "system_graph.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "nodes": [
                            {
                                "id": "backend_service",
                                "name": "Backend Service",
                                "tier": "service",
                                "purpose": "Serve core health API.",
                                "depends_on": [],
                                "forbidden_deps": [],
                                "capabilities": ["CAP-001"],
                                "module_globs": ["backend/app/*.py"],
                            }
                        ],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            (root / "spec" / "schemas" / "health.schema.json").write_text(
                json.dumps(
                    {
                        "title": "HealthResponse",
                        "type": "object",
                        "properties": {"status": {"type": "string"}},
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            (root / "spec" / "contracts" / "CONTRACT-001-health.md").write_text(
                "# CONTRACT-001: Health Wire Contract\n\nReturns non-empty status string.\n",
                encoding="utf-8",
            )
            (root / "spec" / "decisions" / "DEC-001.md").write_text(
                "---\n"
                "id: DEC-001\n"
                "title: Pure Health Probe\n"
                "status: accepted\n"
                "capabilities:\n"
                "  - CAP-001\n"
                "evidence_refs:\n"
                "  - test:tests/test_service.py\n"
                "reopen_triggers:\n"
                "  - External dependency added to health endpoint\n"
                "anti_specs:\n"
                "  - Blocking network calls inside liveness probe\n"
                "source_issues: [1]\n"
                "source_prs: []\n"
                "---\n\n"
                "## Context & Evidence\n\nKeep health check fast.\n\n"
                "## Decision\n\nReturn static in-memory status.\n\n"
                "## Anti-Specs (Do Not Rebuild)\n\n- Blocking network calls inside liveness probe\n",
                encoding="utf-8",
            )
            (root / "spec" / "capabilities" / "CAP-001.md").write_text(
                "---\n"
                "id: CAP-001\n"
                "title: Service Liveness Endpoint\n"
                "status: active\n"
                "owner_node: backend_service\n"
                "tier: service\n"
                "schemas:\n"
                "  - spec/schemas/health.schema.json\n"
                "decisions:\n"
                "  - DEC-001\n"
                "contracts:\n"
                "  - spec/contracts/CONTRACT-001-health.md\n"
                "source_issues: [1]\n"
                "source_prs: []\n"
                "---\n\n"
                "## Purpose & Behavior\n\nReport service health.\n\n"
                "## Fail-Closed Invariants\n\n- Never swallow health errors.\n\n"
                "## Abstract Operator Affordances\n\n- Query service health status.\n",
                encoding="utf-8",
            )

            cfg_dir = root / ".agents"
            cfg_dir.mkdir()
            cfg_path = cfg_dir / "rule0.json"
            base_cfg = {
                "schema_version": "1.0",
                "repo_name": "profile-b-demo",
                "rule0": {
                    "scan_dirs": ["backend/app"],
                    "strict_src_dirs": ["backend/app"],
                    "enforce_dependabot_gate": False,
                },
                "spec": {
                    "spec_dir": "spec",
                    "enforce_graph_imports": True,
                    "enforce_module_coverage": True,
                    "enforce_unique_module_ownership": True,
                },
                "test_audit": {
                    "test_dirs": ["tests"],
                    "max_total_seconds": 15.0,
                    "max_test_seconds": 5.0,
                },
            }
            cfg_path.write_text(json.dumps(base_cfg, indent=2) + "\n", encoding="utf-8")

            comp = spec.compile_index(root)
            self.assertTrue(comp["ok"], comp["errors"])

            _git(root, "init", "-b", "main")
            _git(root, "config", "user.email", "test@example.com")
            _git(root, "config", "user.name", "Test")
            _git(root, "add", "-A")
            _git(root, "commit", "-m", "base main")
            _git(root, "checkout", "-b", "feat/check")

            # 1. Default --with-tests prints strictly 1 concise line and suppresses Top-10 & chatty test stdout.
            rc_ok, out_ok, err_ok = _run_cli(
                ["verify", "--repo-root", str(root), "--base-ref", "main", "--with-tests"]
            )
            self.assertEqual(rc_ok, 0, err_ok)
            ok_lines = out_ok.strip().splitlines()
            self.assertEqual(len(ok_lines), 1, f"Expected 1-line summary, got: {out_ok!r}")
            self.assertRegex(
                ok_lines[0],
                r"^VERIFY \[OK\]: guard=0, diff=0, spec=ok, tests=2/2 \(\d+\.\d+s\)$",
            )
            self.assertNotIn("Top ", out_ok)
            self.assertNotIn("chatty stdout", out_ok)

            # 2. --verbose includes the Top slowest breakdown.
            rc_verb, out_verb, err_verb = _run_cli(
                ["verify", "--repo-root", str(root), "--base-ref", "main", "--with-tests", "--verbose"]
            )
            self.assertEqual(rc_verb, 0, err_verb)
            self.assertIn("VERIFY [OK]:", out_verb)
            self.assertIn("Top 2 slowest", out_verb)

            # 3. Tightening max_total_seconds to 1e-9 triggers budget failure and surfaces Top slowest unless --quiet.
            tight_cfg = json.loads(json.dumps(base_cfg))
            tight_cfg["test_audit"]["max_total_seconds"] = 1e-9
            cfg_path.write_text(json.dumps(tight_cfg, indent=2) + "\n", encoding="utf-8")

            rc_bfail, out_bfail, _err_bfail = _run_cli(
                ["verify", "--repo-root", str(root), "--base-ref", "main", "--with-tests"]
            )
            self.assertEqual(rc_bfail, 1)
            self.assertIn("VERIFY [FAIL]:", out_bfail)
            self.assertIn("[TestTotalBudgetExceeded]", out_bfail)
            self.assertIn("Top 2 slowest", out_bfail)

            rc_bquiet, out_bquiet, _err_bquiet = _run_cli(
                ["verify", "--repo-root", str(root), "--base-ref", "main", "--with-tests", "--quiet"]
            )
            self.assertEqual(rc_bquiet, 1)
            self.assertIn("[TestTotalBudgetExceeded]", out_bquiet)
            self.assertNotIn("Top 2 slowest", out_bquiet)

            # 4. Stale SPEC_INDEX.md fails closed on spec layer.
            cfg_path.write_text(json.dumps(base_cfg, indent=2) + "\n", encoding="utf-8")
            (root / "spec" / "SPEC_INDEX.md").write_text("# stale\n", encoding="utf-8")
            rc_stale, out_stale, _err_stale = _run_cli(
                ["verify", "--repo-root", str(root), "--base-ref", "main"]
            )
            self.assertEqual(rc_stale, 1)
            self.assertIn("spec=fail(", out_stale)
            self.assertIn("[IndexFreshness]", out_stale)

    def test_verify_without_base_ref_prefers_active_integration_train_branch(self) -> None:
        require_sdid(self)
        from sdid import spec

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "src" / "core.py").write_text("def base_val() -> int:\n    return 1\n", encoding="utf-8")
            (root / "tests" / "test_core.py").write_text(
                "import unittest\nfrom src.core import base_val\n\n"
                "class CoreTests(unittest.TestCase):\n"
                "    def test_base_val(self) -> None:\n"
                "        self.assertEqual(base_val(), 1)\n",
                encoding="utf-8",
            )
            for sub in ("architecture", "schemas", "capabilities", "decisions", "contracts"):
                (root / "spec" / sub).mkdir(parents=True)
            sg_path = root / "spec" / "architecture" / "system_graph.json"
            sg_doc = {
                "schema_version": "1.0",
                "nodes": [
                    {
                        "id": "core_node",
                        "name": "Core Node",
                        "tier": "core",
                        "purpose": "Core logic.",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-001"],
                        "module_globs": ["src/*.py"],
                    }
                ],
            }
            sg_path.write_text(json.dumps(sg_doc, indent=2) + "\n", encoding="utf-8")
            (root / "spec" / "capabilities" / "CAP-001.md").write_text(
                "---\nid: CAP-001\ntitle: Core Capability\nstatus: active\nowner_node: core_node\ntier: core\n"
                "schemas: []\ndecisions: [DEC-001]\ncontracts: []\nsource_issues: [1]\nsource_prs: []\n---\n\n"
                "## Purpose & Behavior\nCore.\n\n## Fail-Closed Invariants\n- Fail closed.\n\n"
                "## Abstract Operator Affordances\n- CLI.\n",
                encoding="utf-8",
            )
            (root / "spec" / "decisions" / "DEC-001.md").write_text(
                "---\nid: DEC-001\ntitle: Baseline ADR\nstatus: provisional\ncapabilities: [CAP-001]\n"
                "evidence_refs: [issue:1]\nreopen_triggers: ['Scope shift']\nanti_specs: []\n"
                "source_issues: [1]\nsource_prs: []\n---\n\n"
                "## Context & Evidence\nBase.\n\n## Decision\nKeep pure.\n\n"
                "## Anti-Specs (Do Not Rebuild)\nNone.\n",
                encoding="utf-8",
            )
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "train-verify-demo",
                        "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"], "enforce_dependabot_gate": False},
                        "queue": {"integration_branch": "integrate/train"},
                        "spec": {
                            "spec_dir": "spec",
                            "workflow_mode": "spec_first",
                            "enforce_module_coverage": True,
                        },
                        "test_audit": {"test_dirs": ["tests"]},
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            self.assertTrue(spec.compile_index(root)["ok"])

            _git(root, "init", "-b", "main")
            _git(root, "config", "user.email", "test@example.com")
            _git(root, "config", "user.name", "Test")
            _git(root, "add", "-A")
            _git(root, "commit", "-m", "chore: baseline main")
            _git(root, "update-ref", "refs/remotes/origin/main", "HEAD")

            # Advance integrate/train via Wave 1 (provisional spec) + Wave 2 (code citing Wave-1 spec)
            _git(root, "checkout", "-b", "integrate/train")
            _git(root, "checkout", "-b", "wave1/spec")
            (root / "spec" / "capabilities" / "CAP-001.md").write_text(
                (root / "spec" / "capabilities" / "CAP-001.md")
                .read_text(encoding="utf-8")
                .replace("decisions: [DEC-001]", "decisions: [DEC-001, DEC-002]"),
                encoding="utf-8",
            )
            (root / "spec" / "decisions" / "DEC-002.md").write_text(
                "---\nid: DEC-002\ntitle: Train Wave-1 Spec\nstatus: provisional\ncapabilities: [CAP-001]\n"
                "evidence_refs: [issue:2]\nreopen_triggers: ['API shift']\nanti_specs: []\n"
                "source_issues: [2]\nsource_prs: []\n---\n\n"
                "## Context & Evidence\nWave 1.\n\n## Decision\nAdd helper.\n\n"
                "## Anti-Specs (Do Not Rebuild)\nNone.\n",
                encoding="utf-8",
            )
            self.assertTrue(spec.compile_index(root)["ok"])
            _git(root, "add", "-A")
            _git(root, "commit", "-m", "docs(spec): wave 1 DEC-002")
            _git(root, "checkout", "integrate/train")
            _git(root, "merge", "--no-ff", "-m", "Merge PR #1 into integrate/train", "wave1/spec")
            _git(root, "update-ref", "refs/remotes/origin/integrate/train", "HEAD")

            # Branch Stage-2 implementation from origin/integrate/train and run `rule0 verify` with NO --base-ref
            _git(root, "checkout", "-b", "feat/wave2-impl", "origin/integrate/train")
            (root / "src" / "extra.py").write_text("def extra_val() -> int:\n    return 2\n", encoding="utf-8")
            _git(root, "add", "-A")
            _git(root, "commit", "-m", "feat: implement DEC-002\n\nSpec-Ref: DEC-002\nCloses #2")

            rc_v, out_v, err_v = _run_cli(["verify", "--repo-root", str(root), "--json"])
            self.assertEqual(rc_v, 0, err_v or out_v)
            v_doc = json.loads(out_v)
            self.assertTrue(v_doc["ok"], v_doc["violations"])
            self.assertEqual(v_doc["diff"]["base_ref"], "origin/integrate/train")

            # A hotfix branch cut directly from origin/main still resolves diff.base_ref == 'origin/main'
            _git(root, "checkout", "-b", "hotfix/off-main", "origin/main")
            (root / "src" / "core.py").write_text("def base_val() -> int:\n    return 10\n", encoding="utf-8")
            _git(root, "add", "-A")
            _git(root, "commit", "-m", "fix: hotfix off main")
            rc_hf, out_hf, err_hf = _run_cli(["verify", "--repo-root", str(root), "--json"])
            self.assertEqual(rc_hf, 0, err_hf or out_hf)
            hf_doc = json.loads(out_hf)
            self.assertEqual(hf_doc["diff"]["base_ref"], "origin/main")

    def test_verify_runs_audit_test_diff_and_fails_closed_on_weakened_assertions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "src" / "math_ops.py").write_text(
                "def add(a: int, b: int) -> int:\n    return a + b\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_math_ops.py").write_text(
                "import unittest\nfrom src.math_ops import add\n\n"
                "class MathTests(unittest.TestCase):\n"
                "    def test_add_exact(self) -> None:\n"
                "        self.assertEqual(add(2, 3), 5)\n\n"
                "    def test_add_negative(self) -> None:\n"
                "        self.assertEqual(add(-1, 1), 0)\n",
                encoding="utf-8",
            )
            rc_init, _o, err_i = _run_cli(["init", "--repo-root", str(root), "--level", "1", "--skip-hooks"])
            self.assertEqual(rc_init, 0, err_i)

            _git(root, "init", "-b", "main")
            _git(root, "config", "user.email", "test@example.com")
            _git(root, "config", "user.name", "Test")
            _git(root, "add", "-A")
            _git(root, "commit", "-m", "baseline tests")
            _git(root, "checkout", "-b", "feat/weaken-test")

            # Delete test_add_negative and weaken test_add_exact to assertIsNotNone
            (root / "tests" / "test_math_ops.py").write_text(
                "import unittest\nfrom src.math_ops import add\n\n"
                "class MathTests(unittest.TestCase):\n"
                "    def test_add_exact(self) -> None:\n"
                "        self.assertIsNotNone(add(2, 3))\n",
                encoding="utf-8",
            )
            rc_fail, out_fail, _err_f = _run_cli(["verify", "--repo-root", str(root), "--json"])
            self.assertEqual(rc_fail, 1)
            payload = json.loads(out_fail)
            self.assertFalse(payload["ok"])
            self.assertFalse(payload["tests"]["ok"])
            self.assertEqual(len(payload["tests"]["diff_violations"]), 2)
            self.assertTrue(all("[TestAssertionWeakened]" in v for v in payload["tests"]["diff_violations"]))

    def test_adapter_templates_recommend_rule0_verify_and_level3_init_detects_default_branch(self) -> None:
        # 1. Generated Cursor, Codex, and Antigravity adapter snippets all recommend `rule0 verify --repo-root .`
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "src").mkdir()
            (root / "src" / "app.py").write_text("def run() -> int:\n    return 1\n", encoding="utf-8")
            _git(root, "init", "-b", "master")
            _git(root, "config", "user.email", "test@example.com")
            _git(root, "config", "user.name", "Test")
            _git(root, "add", "-A")
            _git(root, "commit", "-m", "initial commit on master")

            rc_i, _out_i, err_i = _run_cli(
                [
                    "init",
                    "--repo-root",
                    str(root),
                    "--level",
                    "3",
                    "--harness",
                    "cursor,codex,antigravity",
                    "--skip-hooks",
                ]
            )
            self.assertEqual(rc_i, 0, err_i)
            for rel_adapter in (".cursor/rules/rule0.mdc", "AGENTS.md", ".agents/rules/rule0.md"):
                text = (root / rel_adapter).read_text(encoding="utf-8")
                self.assertIn("rule0 verify --repo-root .", text, rel_adapter)

            cfg_doc = json.loads((root / ".agents" / "rule0.json").read_text(encoding="utf-8"))
            self.assertEqual(cfg_doc["worktree"]["protected_branches"], ["master"])

        # 2. Remote origin/HEAD symbolic-ref (`origin/trunk`) takes precedence even when checked out on a feature branch
        with tempfile.TemporaryDirectory() as td2:
            root2 = Path(td2).resolve()
            (root2 / "src").mkdir()
            (root2 / "src" / "app.py").write_text("def run() -> int:\n    return 1\n", encoding="utf-8")
            _git(root2, "init", "-b", "trunk")
            _git(root2, "config", "user.email", "test@example.com")
            _git(root2, "config", "user.name", "Test")
            _git(root2, "add", "-A")
            _git(root2, "commit", "-m", "initial trunk")
            _git(root2, "update-ref", "refs/remotes/origin/trunk", "HEAD")
            _git(root2, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/trunk")
            _git(root2, "checkout", "-b", "feat/onboarding")

            rc_i2, _out_i2, err_i2 = _run_cli(
                ["init", "--repo-root", str(root2), "--level", "3", "--skip-hooks"]
            )
            self.assertEqual(rc_i2, 0, err_i2)
            cfg_doc2 = json.loads((root2 / ".agents" / "rule0.json").read_text(encoding="utf-8"))
            self.assertEqual(cfg_doc2["worktree"]["protected_branches"], ["trunk"])


class TestSurgicalUpgradeNotes(unittest.TestCase):
    def _write_sample_changelog(self, path: Path) -> None:
        blocks = ["# Changelog\n"]
        for ver, note in (
            ("1.3.0", "- Action required: migrate `foo` to `bar`."),
            ("1.2.0", "- Drop-in compatible; optional `--with-tests` added."),
            ("1.1.0", "- Legacy 1.1 upgrade note that must stay excluded."),
            ("1.0.0", "- Initial 1.0 upgrade note that must stay excluded."),
        ):
            verbose_history = "\n".join(
                f"- Detailed internal change item {i} for release {ver}." for i in range(25)
            )
            blocks.append(
                f"## {ver} (2026-12-21)\n\n{verbose_history}\n\n### Upgrade Notes\n{note}\n"
            )
        path.write_text("\n".join(blocks), encoding="utf-8")

    def test_upgrade_notes_extracts_bounded_range_and_fails_closed_on_invalid_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            cl_path = root / "CHANGELOG.md"
            self._write_sample_changelog(cl_path)

            rc, out, err = _run_cli(
                [
                    "upgrade-notes",
                    "--repo-root",
                    str(root),
                    "--changelog-path",
                    str(cl_path),
                    "--from-version",
                    "v1.1.0",
                    "--to-version",
                    "1.3.0",
                ]
            )
            self.assertEqual(rc, 0, err)
            self.assertIn("## 1.3.0", out)
            self.assertIn("migrate `foo` to `bar`", out)
            self.assertIn("## 1.2.0", out)
            self.assertIn("optional `--with-tests` added", out)
            self.assertNotIn("## 1.1.0", out)
            self.assertNotIn("## 1.0.0", out)
            self.assertNotIn("Legacy 1.1 upgrade note", out)
            self.assertNotIn("Detailed internal change item", out)
            self.assertLess(len(out.splitlines()), 20)

            # JSON output carries exact version list.
            rc_j, out_j, err_j = _run_cli(
                [
                    "upgrade-notes",
                    "--changelog-path",
                    str(cl_path),
                    "--from-version",
                    "1.1.0",
                    "--to-version",
                    "1.3.0",
                    "--json",
                ]
            )
            self.assertEqual(rc_j, 0, err_j)
            payload = json.loads(out_j)
            self.assertEqual(payload["versions"], ["1.3.0", "1.2.0"])

            # Negative tests: inverted range, invalid semver, and missing target version fail closed.
            for bad_args in (
                ["upgrade-notes", "--changelog-path", str(cl_path), "--from-version", "1.3.0", "--to-version", "1.1.0"],
                ["upgrade-notes", "--changelog-path", str(cl_path), "--from-version", "not-semver"],
                ["upgrade-notes", "--changelog-path", str(cl_path), "--to-version", "9.9.9"],
            ):
                rc_bad, _out_b, err_b = _run_cli(bad_args)
                self.assertEqual(rc_bad, 1, f"Expected fail-closed exit for {bad_args}")
                self.assertIn("ERROR:", err_b)

    def test_sync_show_upgrade_notes_uses_prior_recorded_version_and_supports_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "src").mkdir()
            (root / "src" / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
            rc_init, _o, err_i = _run_cli(
                ["init", "--repo-root", str(root), "--level", "1", "--skip-hooks"]
            )
            self.assertEqual(rc_init, 0, err_i)

            # Simulate an older recorded `.agents/rule0/VERSION` before upgrading.
            cl_path = root / "CUSTOM_CHANGELOG.md"
            cl_path.write_text(
                f"# Changelog\n\n"
                f"## {__version__} (2026-12-21)\n\n"
                f"- Verbose body bullet that should be omitted.\n\n"
                f"### Upgrade Notes\n"
                f"- Current version upgrade note.\n\n"
                f"## 0.1.0 (2026-01-01)\n\n"
                f"### Upgrade Notes\n"
                f"- Old baseline note.\n",
                encoding="utf-8",
            )
            version_file = root / ".agents" / "rule0" / "VERSION"
            version_file.write_text("0.1.0\n", encoding="utf-8")

            # 1. --dry-run previews upgrade notes without mutating `.agents/rule0/VERSION`.
            rc_dry, out_dry, err_dry = _run_cli(
                [
                    "sync",
                    "--repo-root",
                    str(root),
                    "--skip-hooks",
                    "--show-upgrade-notes",
                    "--changelog-path",
                    str(cl_path),
                    "--dry-run",
                ]
            )
            self.assertEqual(rc_dry, 0, err_dry)
            self.assertIn("Would sync", out_dry)
            self.assertIn("Current version upgrade note.", out_dry)
            self.assertNotIn("Verbose body bullet", out_dry)
            self.assertNotIn("Old baseline note.", out_dry)
            self.assertEqual(version_file.read_text(encoding="utf-8").strip(), "0.1.0")

            # 2. Real sync refreshes VERSION to __version__ and includes upgrade_notes in --json.
            rc_sync, out_sync, err_sync = _run_cli(
                [
                    "sync",
                    "--repo-root",
                    str(root),
                    "--skip-hooks",
                    "--show-upgrade-notes",
                    "--changelog-path",
                    str(cl_path),
                    "--json",
                ]
            )
            self.assertEqual(rc_sync, 0, err_sync)
            sync_payload = json.loads(out_sync)
            self.assertEqual(sync_payload["prior_version"], "0.1.0")
            self.assertEqual(sync_payload["upgrade_notes"]["versions"], [__version__])
            self.assertEqual(version_file.read_text(encoding="utf-8").strip(), __version__)

    def test_real_repo_changelog_extraction_stays_under_60_lines(self) -> None:
        rc, out, err = _run_cli(
            [
                "upgrade-notes",
                "--repo-root",
                str(REPO_ROOT),
                "--from-version",
                "0.19.0",
                "--to-version",
                "0.21.0",
            ]
        )
        self.assertEqual(rc, 0, err)
        self.assertIn("## 0.21.0", out)
        self.assertIn("## 0.20.0", out)
        self.assertNotIn("## 0.19.0", out)
        self.assertLess(len(out.splitlines()), 60)
        self.assertTrue(re.search(r"^### Upgrade Notes$", out, re.MULTILINE))

    def test_upgrade_notes_resolves_bundled_changelog_when_repo_has_none(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            consumer = root / "consumer"
            consumer.mkdir()
            fake_pkg = root / "site_pkg" / "rule0"
            bundled = fake_pkg / "_bundled_assets"
            for rel in ("standards", "skills", "enforcement/git-hooks", "examples"):
                (bundled / rel).mkdir(parents=True)
            bundled_cl = bundled / "CHANGELOG.md"
            self._write_sample_changelog(bundled_cl)
            fake_cli_file = root / "no_checkout" / "rule0" / "cli.py"
            fake_cli_file.parent.mkdir(parents=True)

            with (
                patch.object(cli.importlib.resources, "files", return_value=fake_pkg),
                patch.object(cli, "__file__", str(fake_cli_file)),
            ):
                rc, out, err = _run_cli(
                    ["upgrade-notes", "--repo-root", str(consumer), "--from-version", "1.1.0", "--json"]
                )
            self.assertEqual(rc, 0, err)
            payload = json.loads(out)
            self.assertEqual(payload["versions"], ["1.3.0", "1.2.0"])
            self.assertEqual(Path(payload["changelog_path"]).resolve(), bundled_cl.resolve())

            # Fails closed when CHANGELOG.md is missing from both packaged _bundled_assets and consumer repo.
            bundled_cl.unlink()
            with (
                patch.object(cli.importlib.resources, "files", return_value=fake_pkg),
                patch.object(cli, "__file__", str(fake_cli_file)),
            ):
                rc_fail, _out_f, err_fail = _run_cli(
                    ["upgrade-notes", "--repo-root", str(consumer), "--from-version", "1.1.0"]
                )
            self.assertEqual(rc_fail, 1)
            self.assertIn("ERROR:", err_fail)


if __name__ == "__main__":
    unittest.main()
