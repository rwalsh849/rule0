"""Dual-profile unit tests for Level-3 two-tier test selection, `spec_first` pre-filter & parity cache,
`Stop` cold-audit scope, and `--check-session-budget` (`DEC-017`)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from rule0._guard_context import check_session_context_budget
from rule0._guard_test_selection import select_affected_test_files
from rule0._spec_analysis import audit_spec_first_diff_impl
from rule0._spec_parity import resolve_spec_parity_cache_path
from rule0.cli import run_verify
from rule0.config import ConfigError, load_config
from rule0.guard import handle_hook_payload, main as guard_main
from rule0.spec import compile_index, validate_spec
from rule0.test_audit import main as test_audit_main


def _git_env() -> dict[str, str]:
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "Rule0 Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Rule0 Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        }
    )
    return env


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, env=_git_env(), timeout=15.0)


class TestDec017ConfigValidation(unittest.TestCase):
    def test_valid_dec017_config_fields_load_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "cold_audit_scope": "default_branch_and_train",
                            "cold_audit_min_changed_lines": 40,
                        },
                        "train": {"worker_verify_mode": "targeted"},
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_config(root, require_config=True)
            self.assertEqual(cfg.rule0.cold_audit_scope, "default_branch_and_train")
            self.assertEqual(cfg.rule0.cold_audit_min_changed_lines, 40)
            self.assertEqual(cfg.train.worker_verify_mode, "targeted")

    def test_invalid_dec017_config_fields_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            bad_payloads = [
                {"schema_version": "1.0", "rule0": {"cold_audit_scope": "never"}},
                {"schema_version": "1.0", "rule0": {"cold_audit_min_changed_lines": True}},
                {"schema_version": "1.0", "rule0": {"cold_audit_min_changed_lines": -5}},
                {"schema_version": "1.0", "train": {"worker_verify_mode": "skip"}},
            ]
            for payload in bad_payloads:
                (root / ".agents" / "rule0.json").write_text(json.dumps(payload), encoding="utf-8")
                with self.assertRaises(ConfigError):
                    load_config(root, require_config=True)


class TestAffectedByDiffAndWorkerVerifyTier(unittest.TestCase):
    def _init_profile_a_src_repo(self, root: Path, *, worker_mode: str = "targeted") -> None:
        (root / ".agents").mkdir(parents=True)
        (root / "src" / "mypkg").mkdir(parents=True)
        (root / "tests").mkdir(parents=True)
        (root / "docs").mkdir(parents=True)
        (root / ".agents" / "rule0.json").write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
                    "train": {"worker_verify_mode": worker_mode},
                    "test_audit": {"test_dirs": ["tests"]},
                }
            ),
            encoding="utf-8",
        )
        (root / "src" / "mypkg" / "__init__.py").write_text("", encoding="utf-8")
        (root / "src" / "mypkg" / "math_core.py").write_text("def double(x: int) -> int:\n    return x * 2\n", encoding="utf-8")
        (root / "src" / "mypkg" / "service.py").write_text(
            "from mypkg.math_core import double\n\ndef compute(x: int) -> int:\n    return double(x) + 1\n",
            encoding="utf-8",
        )
        (root / "src" / "mypkg" / "unrelated.py").write_text("def ping() -> str:\n    return 'pong'\n", encoding="utf-8")
        (root / "tests" / "helpers.py").write_text("FIXTURE_BASE = 10\n", encoding="utf-8")
        (root / "tests" / "test_service.py").write_text(
            "import unittest\nfrom mypkg.service import compute\n\n"
            "class TestService(unittest.TestCase):\n    def test_compute(self) -> None:\n        self.assertEqual(compute(3), 7)\n",
            encoding="utf-8",
        )
        (root / "tests" / "test_unrelated.py").write_text(
            "import unittest\nfrom mypkg.unrelated import ping\n\n"
            "class TestUnrelated(unittest.TestCase):\n    def test_ping(self) -> None:\n        self.assertEqual(ping(), 'pong')\n",
            encoding="utf-8",
        )
        (root / "docs" / "guide.md").write_text("# Guide\n", encoding="utf-8")
        _git(root, "init", "-b", "main")
        _git(root, "config", "user.name", "Rule0 Test")
        _git(root, "config", "user.email", "test@example.com")
        _git(root, "add", "-A")
        _git(root, "commit", "-m", "baseline")

    def test_transitive_reverse_import_selection_and_targeted_worker_verify(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._init_profile_a_src_repo(root, worker_mode="targeted")
            _git(root, "checkout", "-b", "feat/math-tweak")

            # 1. Pure docs change selects 0 test files
            (root / "docs" / "guide.md").write_text("# Guide v2\n", encoding="utf-8")
            sel_docs = select_affected_test_files(root, base_ref="main")
            self.assertFalse(sel_docs["fallback_full_suite"])
            self.assertEqual(sel_docs["selected_test_files"], [])

            # 2. Modifying math_core.py transitively selects test_service.py (via service.py) and skips test_unrelated.py
            (root / "src" / "mypkg" / "math_core.py").write_text(
                "def double(x: int) -> int:\n    return x + x\n", encoding="utf-8"
            )
            sel_math = select_affected_test_files(root, base_ref="main")
            self.assertFalse(sel_math["fallback_full_suite"])
            self.assertEqual(sel_math["selected_test_files"], ["tests/test_service.py"])

            # 3. `rule0 verify --with-tests` on worker branch runs only the 1 impacted test; `--no-cache` runs full suite (2 tests)
            rep_targeted = run_verify(root, base_ref="main", with_tests=True, use_cache=True)
            self.assertTrue(rep_targeted["ok"], rep_targeted)
            self.assertEqual(rep_targeted["tests"]["tests_run"], 1)

            rep_cold = run_verify(root, base_ref="main", with_tests=True, use_cache=False)
            self.assertTrue(rep_cold["ok"], rep_cold)
            self.assertEqual(rep_cold["tests"]["tests_run"], 2)

            # 4. CLI `test_audit --run-unittest --affected-by-diff --base-ref main` succeeds
            rc = test_audit_main(["--repo-root", str(root), "--run-unittest", "--affected-by-diff", "--base-ref", "main"])
            self.assertEqual(rc, 0)

    def test_shared_helper_change_and_missing_base_ref_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._init_profile_a_src_repo(root, worker_mode="targeted")
            _git(root, "checkout", "-b", "feat/helper-edit")

            # Missing --base-ref on --affected-by-diff fails closed with exit 1
            rc_missing = test_audit_main(["--repo-root", str(root), "--affected-by-diff"])
            self.assertNotEqual(rc_missing, 0)

            # Editing tests/helpers.py triggers fail-closed full-suite fallback
            (root / "tests" / "helpers.py").write_text("FIXTURE_BASE = 20\n", encoding="utf-8")
            sel_fb = select_affected_test_files(root, base_ref="main")
            self.assertTrue(sel_fb["fallback_full_suite"])
            self.assertEqual(len(sel_fb["selected_test_files"]), 2)


class TestSpecFirstPrefilterParityCacheStopScopeAndSessionBudget(unittest.TestCase):
    def _init_profile_b_monorepo_spec_first(self, root: Path) -> None:
        (root / ".agents").mkdir(parents=True)
        (root / "backend" / "api").mkdir(parents=True)
        (root / "frontend" / "src").mkdir(parents=True)
        (root / "tests").mkdir(parents=True)
        (root / "spec" / "architecture").mkdir(parents=True)
        (root / "spec" / "schemas").mkdir(parents=True)
        (root / "spec" / "capabilities").mkdir(parents=True)
        (root / "spec" / "decisions").mkdir(parents=True)
        (root / "spec" / "contracts").mkdir(parents=True)

        (root / ".agents" / "rule0.json").write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "rule0": {
                        "scan_dirs": ["backend"],
                        "strict_src_dirs": ["backend"],
                        "watch_paths": ["backend", "spec"],
                        "cold_audit_scope": "default_branch_and_train",
                        "cold_audit_min_changed_lines": 10,
                    },
                    "train": {"base_branch": "integrate/train", "worker_verify_mode": "targeted"},
                    "spec": {"workflow_mode": "spec_first"},
                    "test_audit": {"test_dirs": ["tests"]},
                }
            ),
            encoding="utf-8",
        )
        (root / "backend" / "api" / "handler.py").write_text(
            "def handle(x: int) -> int:\n    return x + 1\n", encoding="utf-8"
        )
        (root / "tests" / "test_handler.py").write_text(
            "import unittest\nfrom backend.api.handler import handle\n\n"
            "class TestHandler(unittest.TestCase):\n"
            "    def test_ok(self) -> None:\n        self.assertEqual(handle(1), 2)\n"
            "    def test_reject_negative(self) -> None:\n        self.assertNotEqual(handle(1), 0)\n",
            encoding="utf-8",
        )
        (root / "spec" / "architecture" / "system_graph.json").write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "nodes": [
                        {
                            "id": "backend_api",
                            "name": "Backend API",
                            "tier": "service",
                            "purpose": "Serve API requests.",
                            "depends_on": [],
                            "forbidden_deps": [],
                            "capabilities": ["CAP-001"],
                            "module_globs": ["backend/api/**"],
                        }
                    ],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        (root / "spec" / "capabilities" / "CAP-001.md").write_text(
            "---\n"
            "id: CAP-001\n"
            "title: Backend API Capability\n"
            "status: active\n"
            "owner_node: backend_api\n"
            "tier: service\n"
            "schemas: []\n"
            "decisions: [DEC-001]\n"
            "contracts: []\n"
            "verification_tests:\n"
            "  - tests/test_handler.py::TestHandler::test_ok\n"
            "negative_verification_tests:\n"
            "  - tests/test_handler.py::TestHandler::test_reject_negative\n"
            "source_issues: []\n"
            "source_prs: []\n"
            "---\n\n"
            "## Purpose & Behavior\n\nServes API.\n\n"
            "## Fail-Closed Invariants\n\n- Rejects invalid requests.\n\n"
            "## Abstract Operator Affordances\n\n- Handler API.\n",
            encoding="utf-8",
        )
        (root / "spec" / "decisions" / "DEC-001.md").write_text(
            "---\n"
            "id: DEC-001\n"
            "title: Initial API Decision\n"
            "status: accepted\n"
            "evidence_refs: [test:tests/test_handler.py]\n"
            "verification_tests:\n"
            "  - tests/test_handler.py::TestHandler::test_ok\n"
            "negative_verification_tests:\n"
            "  - tests/test_handler.py::TestHandler::test_reject_negative\n"
            "reopen_triggers: ['API protocol changes']\n"
            "anti_specs: ['Never return silent defaults']\n"
            "capabilities: [CAP-001]\n"
            "source_issues: []\n"
            "source_prs: []\n"
            "---\n\n"
            "## Context & Evidence\n\nContext.\n\n"
            "## Decision\n\nDecision.\n\n"
            "## Anti-Specs (Do Not Rebuild)\n\n- Never return silent defaults.\n",
            encoding="utf-8",
        )
        self.assertTrue(compile_index(root)["ok"])
        _git(root, "init", "-b", "main")
        _git(root, "config", "user.name", "Rule0 Test")
        _git(root, "config", "user.email", "test@example.com")
        _git(root, "add", "-A")
        _git(root, "commit", "-m", "baseline")
        _git(root, "branch", "integrate/train")

    def test_spec_first_prefilter_skips_validate_spec_on_internal_edit_and_populates_parity_cache(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._init_profile_b_monorepo_spec_first(root)
            _git(root, "checkout", "-b", "feat/internal-body-edit")

            # 1. Internal body edit (0 spec/** edits, 0 new modules/public symbols) short-circuits without calling validate_spec_fn
            (root / "backend" / "api" / "handler.py").write_text(
                "def handle(x: int) -> int:\n    val = x + 1\n    return val\n", encoding="utf-8"
            )
            _git(root, "add", "backend/api/handler.py")
            _git(root, "commit", "-m", "refactor: internal variable")

            calls = {"count": 0}

            def _counting_validate(*args: object, **kwargs: object) -> dict[str, object]:
                calls["count"] += 1
                return validate_spec(root)

            self.assertEqual(
                audit_spec_first_diff_impl(root, validate_spec_fn=_counting_validate, base_ref="main"),
                [],
            )
            self.assertEqual(calls["count"], 0)

            # 2. Persistent parity cache is created on validate_spec(use_cache=True) and invalidated when test file changes
            cache_path = resolve_spec_parity_cache_path(root)
            self.assertIsNotNone(cache_path)
            assert cache_path is not None
            cache_path.unlink(missing_ok=True)
            res1 = validate_spec(root, use_cache=True)
            self.assertTrue(res1["ok"], res1["errors"])
            self.assertTrue(cache_path.is_file())
            cache_doc = json.loads(cache_path.read_text(encoding="utf-8"))
            self.assertIn("tests/test_handler.py", cache_doc["files"])

            # Removing test_reject_negative invalidates mtime/size and fails closed immediately!
            (root / "tests" / "test_handler.py").write_text(
                "import unittest\nfrom backend.api.handler import handle\n\n"
                "class TestHandler(unittest.TestCase):\n"
                "    def test_ok(self) -> None:\n        self.assertEqual(handle(1), 2)\n",
                encoding="utf-8",
            )
            res_broken = validate_spec(root, use_cache=True)
            self.assertFalse(res_broken["ok"])
            self.assertTrue(any("[SpecMissingVerificationTest]" in e for e in res_broken["errors"]), res_broken["errors"])

    def test_stop_cold_audit_scope_and_session_budget_preflight(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._init_profile_b_monorepo_spec_first(root)
            _git(root, "checkout", "-b", "feat/small-worker-pr")

            # 1. Small clean edit (< 10 changed lines) on worker branch suppresses Stop cold-audit bounce
            (root / "backend" / "api" / "handler.py").write_text(
                "def handle(x: int) -> int:\n    return x + 2\n", encoding="utf-8"
            )
            stop_small = handle_hook_payload(
                {"hookEventName": "Stop", "fullyIdle": True, "conversationId": "c1"},
                repo_root=root,
            )
            self.assertEqual(stop_small["decision"], "stop")

            # 2. Deterministic Rule 0 AST/diff violation STILL blocks Stop even on worker branch!
            (root / "backend" / "api" / "handler.py").write_text(
                "def handle(x: int, mode: str = 'auto') -> int:\n    return x + 2\n", encoding="utf-8"
            )
            stop_viol = handle_hook_payload(
                {"hookEventName": "Stop", "fullyIdle": True, "conversationId": "c2"},
                repo_root=root,
            )
            self.assertEqual(stop_viol["decision"], "continue")
            self.assertIn("AutoDefault", stop_viol["reason"])

            # 3. Clean edit >= 10 changed lines triggers Stop cold-audit prompt
            big_lines = "\n".join(f"CONST_{i} = {i}" for i in range(12))
            (root / "backend" / "api" / "handler.py").write_text(
                f"def handle(x: int) -> int:\n    return x + 2\n\n{big_lines}\n", encoding="utf-8"
            )
            stop_big = handle_hook_payload(
                {"hookEventName": "Stop", "fullyIdle": True, "conversationId": "c3"},
                repo_root=root,
            )
            self.assertEqual(stop_big["decision"], "continue")
            self.assertIn("Cold Diff Audit", stop_big["reason"])

            # 4. Session budget preflight: missing transcript -> ok; small transcript -> ok; >= 200k tokens -> exit 1
            no_tp = check_session_context_budget(root, transcript_path="")
            self.assertTrue(no_tp["ok"])
            self.assertEqual(no_tp["status"], "no_transcript")

            tp = root / "transcript.jsonl"
            tp.write_text(json.dumps({"usage": {"input_tokens": 2000, "cache_read_tokens": 30000}}) + "\n", encoding="utf-8")
            self.assertEqual(
                guard_main(["--repo-root", str(root), "--check-session-budget", "--transcript-path", str(tp)]),
                0,
            )
            tp.write_text(json.dumps({"usage": {"input_tokens": 50000, "cache_read_tokens": 180000}}) + "\n", encoding="utf-8")
            self.assertEqual(
                guard_main(["--repo-root", str(root), "--check-session-budget", "--transcript-path", str(tp)]),
                1,
            )


if __name__ == "__main__":
    unittest.main()
