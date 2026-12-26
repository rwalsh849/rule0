"""Unit & dual-profile integration tests for benchmarks/eval_effort_harness.py and eval_effort_analyze.py."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks.eval_effort_analyze import (
    AnalysisError,
    analyze_runs,
    compute_pearson,
    compute_pr_auc,
    compute_roc_auc,
    compute_spearman,
    evaluate_binary_rule,
    load_runs_jsonl,
    render_markdown_report,
)
from benchmarks.eval_effort_analyze import main as analyze_main
from benchmarks.eval_effort_harness import (
    HarnessError,
    LeakGuardError,
    assert_no_leaks,
    cleanup_worktree,
    evaluate_attempt,
    evaluate_holdout,
    finalize_run,
    load_manifest,
    prepare_worktree,
    run_automated_matrix,
)
from benchmarks.eval_effort_harness import main as harness_main


def _init_git_repo(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q"], cwd=str(repo_dir), check=True, timeout=30)
    subprocess.run(["git", "config", "user.email", "bench@example.com"], cwd=str(repo_dir), check=True, timeout=30)
    subprocess.run(["git", "config", "user.name", "Bench Tester"], cwd=str(repo_dir), check=True, timeout=30)


def _git_commit_all(repo_dir: Path, msg: str) -> str:
    subprocess.run(["git", "add", "."], cwd=str(repo_dir), check=True, timeout=30)
    subprocess.run(["git", "commit", "-q", "-m", msg], cwd=str(repo_dir), check=True, timeout=30)
    out = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=str(repo_dir),
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return out.stdout.strip()


def _create_profile_a_repo(root: Path) -> tuple[Path, str, str, str]:
    """Profile A: single-package src/ + tests/ repo with base, solution, and rework commits."""
    repo = root / "profile_a_repo"
    _init_git_repo(repo)
    (repo / ".agents").mkdir(parents=True)
    (repo / ".agents" / "rule0.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "repo_name": "profile_a_demo",
                "rule0": {
                    "scan_dirs": ["src"],
                    "strict_src_dirs": ["src"],
                    "check_broad_except": True,
                    "check_data_swallowers": True,
                    "check_auto_defaults": True,
                    "check_private_imports": True,
                    "check_hardcoded_paths_in_src": True,
                    "check_subprocess_timeout": True,
                },
                "test_audit": {
                    "test_dirs": ["tests"],
                    "check_sleep_calls": True,
                },
            }
        ),
        encoding="utf-8",
    )
    (repo / "src").mkdir()
    (repo / "src" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "src" / "calc.py").write_text(
        "def safe_divide(a: float, b: float) -> float:\n"
        "    return a / b\n",
        encoding="utf-8",
    )
    (repo / "tests").mkdir()
    (repo / "tests" / "test_calc.py").write_text(
        "import unittest\n"
        "from src.calc import safe_divide\n\n"
        "class TestCalc(unittest.TestCase):\n"
        "    def test_basic(self):\n"
        "        self.assertEqual(safe_divide(6, 2), 3.0)\n",
        encoding="utf-8",
    )
    base_sha = _git_commit_all(repo, "chore: initial base commit")

    # Historical solution commit: raises ValueError on zero divisor
    (repo / "src" / "calc.py").write_text(
        "def safe_divide(a: float, b: float) -> float:\n"
        "    if b == 0:\n"
        "        raise ValueError('divisor must be non-zero')\n"
        "    return a / b\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_calc.py").write_text(
        "import unittest\n"
        "from src.calc import safe_divide\n\n"
        "class TestCalc(unittest.TestCase):\n"
        "    def test_basic(self):\n"
        "        self.assertEqual(safe_divide(6, 2), 3.0)\n"
        "    def test_zero_raises(self):\n"
        "        with self.assertRaises(ValueError):\n"
        "            safe_divide(6, 0)\n",
        encoding="utf-8",
    )
    sol_sha = _git_commit_all(repo, "feat: raise ValueError on zero divisor")

    # Historical rework commit: also rejects NaN inputs + regression holdout test
    (repo / "src" / "calc.py").write_text(
        "import math\n\n"
        "def safe_divide(a: float, b: float) -> float:\n"
        "    if math.isnan(a) or math.isnan(b):\n"
        "        raise ValueError('inputs must not be NaN')\n"
        "    if b == 0:\n"
        "        raise ValueError('divisor must be non-zero')\n"
        "    return a / b\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_holdout_calc.py").write_text(
        "import math\n"
        "import unittest\n"
        "from src.calc import safe_divide\n\n"
        "class TestHoldoutCalc(unittest.TestCase):\n"
        "    def test_zero_raises(self):\n"
        "        with self.assertRaises(ValueError):\n"
        "            safe_divide(10, 0)\n"
        "    def test_nan_raises(self):\n"
        "        with self.assertRaises(ValueError):\n"
        "            safe_divide(math.nan, 2)\n",
        encoding="utf-8",
    )
    rework_sha = _git_commit_all(repo, "fix: reject NaN in safe_divide")
    return repo, base_sha, sol_sha, rework_sha


def _create_profile_b_monorepo(root: Path) -> tuple[Path, str, str]:
    """Profile B: monorepo backend/ + frontend/ layout."""
    repo = root / "profile_b_monorepo"
    _init_git_repo(repo)
    (repo / ".agents").mkdir(parents=True)
    (repo / ".agents" / "rule0.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "repo_name": "profile_b_demo",
                "rule0": {
                    "scan_dirs": ["backend/app"],
                    "strict_src_dirs": ["backend/app"],
                    "check_broad_except": True,
                    "check_data_swallowers": True,
                    "check_auto_defaults": True,
                },
                "test_audit": {
                    "test_dirs": ["backend/tests"],
                },
            }
        ),
        encoding="utf-8",
    )
    (repo / "backend" / "app").mkdir(parents=True)
    (repo / "backend" / "tests").mkdir(parents=True)
    (repo / "frontend" / "src").mkdir(parents=True)
    (repo / "backend" / "app" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "backend" / "app" / "service.py").write_text(
        "def normalize_tag(tag: str) -> str:\n"
        "    return tag.strip()\n",
        encoding="utf-8",
    )
    (repo / "frontend" / "src" / "tag.ts").write_text(
        "export const formatTag = (t: string): string => t.trim();\n",
        encoding="utf-8",
    )
    (repo / "backend" / "tests" / "test_service.py").write_text(
        "import unittest\n"
        "from backend.app.service import normalize_tag\n\n"
        "class TestService(unittest.TestCase):\n"
        "    def test_strip(self):\n"
        "        self.assertEqual(normalize_tag(' a '), 'a')\n",
        encoding="utf-8",
    )
    base_sha = _git_commit_all(repo, "chore: initial monorepo base")

    (repo / "backend" / "app" / "service.py").write_text(
        "def normalize_tag(tag: str) -> str:\n"
        "    cleaned = tag.strip().lower()\n"
        "    if not cleaned:\n"
        "        raise ValueError('tag must be non-empty')\n"
        "    return cleaned\n",
        encoding="utf-8",
    )
    (repo / "backend" / "tests" / "test_service.py").write_text(
        "import unittest\n"
        "from backend.app.service import normalize_tag\n\n"
        "class TestService(unittest.TestCase):\n"
        "    def test_lowercase(self):\n"
        "        self.assertEqual(normalize_tag(' Foo '), 'foo')\n"
        "    def test_empty_raises(self):\n"
        "        with self.assertRaises(ValueError):\n"
        "            normalize_tag('   ')\n",
        encoding="utf-8",
    )
    sol_sha = _git_commit_all(repo, "feat: normalize tags fail-closed")
    return repo, base_sha, sol_sha


class TestManifestAndLeakGuard(unittest.TestCase):
    def test_fail_closed_on_missing_or_invalid_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            with self.assertRaises(HarnessError):
                load_manifest(tmp_path / "does_not_exist.json")

            bad_json = tmp_path / "bad.json"
            bad_json.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(HarnessError):
                load_manifest(bad_json)

            bad_schema = tmp_path / "bad_schema.json"
            bad_schema.write_text(json.dumps({"schema_version": "2.0", "tasks": []}), encoding="utf-8")
            with self.assertRaises(HarnessError):
                load_manifest(bad_schema)

            bad_enum = tmp_path / "bad_enum.json"
            bad_enum.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "tasks": [
                            {
                                "task_id": "t1",
                                "repo_alias": "repo_1",
                                "repo_path": str(tmp_path),
                                "base_commit": "abc",
                                "solution_commit": "def",
                                "task_type": "invalid_type",
                                "complexity_tier": "M",
                                "had_historical_rework": False,
                                "issue_body": "Fix bug",
                                "test_cmd": ["python3", "-m", "unittest"],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(HarnessError):
                load_manifest(bad_enum)

    def test_leak_guard_blocks_private_tokens_host_paths_and_urls(self) -> None:
        assert_no_leaks({"repo_alias": "repo_1", "url": "https://github.com/rwalsh849/rule0/issues/276"}, ["SecretRepo"])

        with self.assertRaises(LeakGuardError):
            assert_no_leaks({"msg": "found inside secretrepo/src/a.py"}, ["SecretRepo"])

        host_sample = "/" + "Users/alice/private/file.py"
        with self.assertRaises(LeakGuardError):
            assert_no_leaks({"path": host_sample}, [])

        with self.assertRaises(LeakGuardError):
            assert_no_leaks({"url": "https://github.com/acme-corp/private-repo/issues/9"}, [])


class TestHarnessDualProfileEndToEnd(unittest.TestCase):
    def test_profile_a_worktree_thrash_holdout_and_clean_live_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo, base_sha, sol_sha, rework_sha = _create_profile_a_repo(tmp_path)
            manifest_path = tmp_path / "manifest.json"
            manifest_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "forbidden_leak_tokens": ["profile_a_repo", "profile_a_demo"],
                        "default_rule0_cmd": [sys.executable, str(REPO_ROOT / "rule0" / "cli.py")],
                        "tasks": [
                            {
                                "task_id": "task_01",
                                "repo_alias": "repo_1",
                                "repo_path": str(repo),
                                "base_commit": base_sha,
                                "solution_commit": sol_sha,
                                "rework_commits": [rework_sha],
                                "task_type": "pure_code",
                                "complexity_tier": "M",
                                "had_historical_rework": True,
                                "rework_kind": "code_redo",
                                "issue_title": "Harden safe_divide against zero and NaN",
                                "issue_body": "Raise ValueError when divisor is zero or inputs are NaN.",
                                "test_cmd": ["{python}", "-m", "unittest", "discover", "-s", "tests"],
                                "holdout_files": [
                                    {"path": "tests/test_holdout_calc.py", "ref": rework_sha, "source": "rework"}
                                ],
                                "holdout_test_cmd": ["{python}", "-m", "unittest", "tests/test_holdout_calc.py"],
                                "check_sdid": False,
                                "check_mutation": False,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            manifest = load_manifest(manifest_path)
            wt_root = tmp_path / "worktrees"
            attempts_jsonl = tmp_path / "out" / "attempts.jsonl"
            runs_jsonl = tmp_path / "out" / "runs.jsonl"

            prep = prepare_worktree(manifest, "task_01", "gemini-carbon", "low", wt_root)
            wt_dir = Path(prep["worktree_path"])
            state_file = Path(prep["state_file"])
            self.assertEqual(prep["base_commit"], base_sha)
            self.assertTrue((wt_dir / "src" / "calc.py").is_file())
            self.assertFalse((wt_dir / "tests" / "test_holdout_calc.py").exists())

            try:
                # Attempt 1: bad code with silent broad except swallower (Rule 0 violation)
                (wt_dir / "src" / "calc.py").write_text(
                    "def safe_divide(a: float, b: float) -> float:\n"
                    "    try:\n"
                    "        return a / b\n"
                    "    except Exception:\n"
                    "        return 0.0\n",
                    encoding="utf-8",
                )
                ev1 = evaluate_attempt(manifest, state_file, attempts_jsonl, skip_mutation=True)
                self.assertFalse(ev1["all_gates_passed"])
                self.assertGreaterEqual(ev1["attempt_record"]["guard_violations"], 1)
                self.assertFalse(ev1["attempt_record"]["thrash_detected"])

                # Attempt 2: still keeps broad except -> triggers [Rule0ThrashAdvisory]
                (wt_dir / "src" / "calc.py").write_text(
                    "def safe_divide(a: float, b: float) -> float:\n"
                    "    try:\n"
                    "        return a / b\n"
                    "    except Exception:\n"
                    "        pass\n"
                    "    return 0.0\n",
                    encoding="utf-8",
                )
                ev2 = evaluate_attempt(manifest, state_file, attempts_jsonl, skip_mutation=True)
                self.assertFalse(ev2["all_gates_passed"])
                self.assertTrue(ev2["attempt_record"]["thrash_detected"])
                self.assertIn("Rule0ThrashAdvisory", ev2["attempt_record"]["rule_breakdown"])

                # Attempt 3: clean zero check, but forgets NaN (passes local tests, FAILS rework holdout!)
                (wt_dir / "src" / "calc.py").write_text(
                    "def safe_divide(a: float, b: float) -> float:\n"
                    "    if b == 0:\n"
                    "        raise ValueError('zero')\n"
                    "    return a / b\n",
                    encoding="utf-8",
                )
                ev3 = evaluate_attempt(manifest, state_file, attempts_jsonl, skip_mutation=True)
                self.assertTrue(ev3["all_gates_passed"])

                holdout = evaluate_holdout(manifest, state_file)
                self.assertTrue(holdout["holdout_executed"])
                self.assertFalse(holdout["holdout_passed"])
                self.assertEqual(holdout["holdout_tests_failed"], 1)

                summary = finalize_run(manifest, state_file, runs_jsonl)
                self.assertEqual(summary["send_back_count"], 2)
                self.assertGreaterEqual(summary["first_pass_violations"], 1)
                self.assertEqual(summary["thrash_attempts"], 1)
                self.assertTrue(summary["final_gates_passed"])
                self.assertFalse(summary["holdout_passed"])
                self.assertTrue(summary["is_underpowered"])

                # Verify strict anonymization on JSONL files
                assert_no_leaks(runs_jsonl.read_text(encoding="utf-8"), ["profile_a_repo", "profile_a_demo"])
                assert_no_leaks(attempts_jsonl.read_text(encoding="utf-8"), ["profile_a_repo", "profile_a_demo"])
            finally:
                cleanup_worktree(repo, wt_dir)

            # Verify live repo HEAD and working tree were never polluted
            live_head = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            ).stdout.strip()
            self.assertEqual(live_head, rework_sha)
            live_status = subprocess.run(
                ["git", "-C", str(repo), "status", "--porcelain"],
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            ).stdout.strip()
            self.assertEqual(live_status, "")

    def test_profile_b_monorepo_automated_runner_passes_holdout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo, base_sha, sol_sha = _create_profile_b_monorepo(tmp_path)
            manifest_path = tmp_path / "manifest_b.json"
            manifest_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "forbidden_leak_tokens": ["profile_b_monorepo", "profile_b_demo"],
                        "default_rule0_cmd": [sys.executable, str(REPO_ROOT / "rule0" / "cli.py")],
                        "tasks": [
                            {
                                "task_id": "task_mono_01",
                                "repo_alias": "repo_2",
                                "repo_path": str(repo),
                                "base_commit": base_sha,
                                "solution_commit": sol_sha,
                                "task_type": "polyglot_arch",
                                "complexity_tier": "XS/S",
                                "had_historical_rework": False,
                                "rework_kind": "none",
                                "issue_title": "Normalize tags fail-closed",
                                "issue_body": "Lowercase tags and raise ValueError on blank tags.",
                                "test_cmd": ["{python}", "-m", "unittest", "discover", "-s", "backend/tests"],
                                "holdout_files": [
                                    {"path": "backend/tests/test_service.py", "ref": sol_sha, "source": "solution"}
                                ],
                                "holdout_test_cmd": ["{python}", "-m", "unittest", "discover", "-s", "backend/tests"],
                                "check_sdid": False,
                                "check_mutation": False,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            # Fake deterministic CLI agent script that writes the clean fix
            agent_script = tmp_path / "fake_agent.py"
            agent_script.write_text(
                "import pathlib, sys\n"
                "wt = pathlib.Path(sys.argv[1])\n"
                "(wt / 'backend' / 'app' / 'service.py').write_text(\n"
                "    'def normalize_tag(tag: str) -> str:\\n'\n"
                "    '    cleaned = tag.strip().lower()\\n'\n"
                "    '    if not cleaned:\\n'\n"
                "    '        raise ValueError(\"empty\")\\n'\n"
                "    '    return cleaned\\n',\n"
                "    encoding='utf-8',\n"
                ")\n",
                encoding="utf-8",
            )
            manifest = load_manifest(manifest_path)
            out_dir = tmp_path / "out_b"
            results = run_automated_matrix(
                manifest,
                models=["gemini-neon"],
                efforts=["high"],
                agent_cmd_template=f"{sys.executable} {agent_script} {{worktree}}",
                worktree_root=tmp_path / "wt_b",
                output_dir=out_dir,
            )
            self.assertEqual(len(results), 1)
            r0 = results[0]
            self.assertTrue(r0["first_pass_gates_passed"])
            self.assertTrue(r0["holdout_passed"])
            self.assertFalse(r0["is_underpowered"])
            self.assertEqual(r0["send_back_count"], 0)
            self.assertEqual(harness_main(["validate-manifest", "--manifest", str(manifest_path)]), 0)


class TestStatisticalAnalyzer(unittest.TestCase):
    def test_exact_roc_auc_pr_auc_and_correlations(self) -> None:
        # Perfect separation
        self.assertEqual(compute_roc_auc([0, 0, 2, 3], [False, False, True, True]), 1.0)
        self.assertEqual(compute_pr_auc([0, 0, 2, 3], [False, False, True, True]), 1.0)
        # Inverse separation
        self.assertEqual(compute_roc_auc([3, 2, 0, 0], [False, False, True, True]), 0.0)
        # Ties -> 0.5
        self.assertEqual(compute_roc_auc([1, 1, 1, 1], [False, True, False, True]), 0.5)
        # Monotonic Spearman
        self.assertEqual(compute_spearman([1, 2, 3, 4], [10, 20, 30, 40]), 1.0)
        self.assertEqual(compute_pearson([1, 2, 3, 4], [2, 4, 6, 8]), 1.0)

        m = evaluate_binary_rule([True, True, False, False], [True, False, False, True])
        self.assertEqual((m["tp"], m["fp"], m["tn"], m["fn"]), (1, 1, 1, 1))
        self.assertEqual(m["precision"], 0.5)
        self.assertEqual(m["recall"], 0.5)

    def test_analyze_runs_verdict_simulation_and_markdown(self) -> None:
        rows = []
        # Create 12 synthetic paired (low vs high) runs where violations cleanly separate underpowered runs
        for idx in range(1, 7):
            # Low effort: fails with violations
            rows.append(
                {
                    "run_id": f"task_{idx:02d}__gemini-carbon__low",
                    "task_id": f"task_{idx:02d}",
                    "repo_alias": "repo_1" if idx <= 3 else "repo_2",
                    "model": "gemini-carbon",
                    "effort": "low",
                    "task_type": "pure_code" if idx <= 3 else "sdid_spec",
                    "complexity_tier": "L/XL" if idx % 2 == 0 else "M",
                    "had_historical_rework": idx % 2 == 0,
                    "first_pass_violations": 3,
                    "total_governance_violations": 5,
                    "send_back_count": 2,
                    "max_same_rule_send_backs": 2,
                    "thrash_attempts": 1,
                    "exemption_attempts": 1,
                    "test_weakening_attempts": 0,
                    "review_pack_risk_tier": 2,
                    "final_mutation_survival_rate": 0.5,
                    "first_pass_gates_passed": False,
                    "first_pass_tests_ok": False,
                    "final_gates_passed": False,
                    "holdout_passed": False,
                    "completeness_score": 0.3,
                    "is_underpowered": True,
                }
            )
            # High effort: passes cleanly with 0 violations
            rows.append(
                {
                    "run_id": f"task_{idx:02d}__gemini-carbon__high",
                    "task_id": f"task_{idx:02d}",
                    "repo_alias": "repo_1" if idx <= 3 else "repo_2",
                    "model": "gemini-carbon",
                    "effort": "high",
                    "task_type": "pure_code" if idx <= 3 else "sdid_spec",
                    "complexity_tier": "L/XL" if idx % 2 == 0 else "M",
                    "had_historical_rework": idx % 2 == 0,
                    "first_pass_violations": 0,
                    "total_governance_violations": 0,
                    "send_back_count": 0,
                    "max_same_rule_send_backs": 0,
                    "thrash_attempts": 0,
                    "exemption_attempts": 0,
                    "test_weakening_attempts": 0,
                    "review_pack_risk_tier": 0,
                    "final_mutation_survival_rate": 0.0,
                    "first_pass_gates_passed": True,
                    "first_pass_tests_ok": True,
                    "final_gates_passed": True,
                    "holdout_passed": True,
                    "completeness_score": 1.0,
                    "is_underpowered": False,
                }
            )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            runs_path = tmp_path / "runs.jsonl"
            runs_path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
            loaded = load_runs_jsonl(runs_path)
            self.assertEqual(len(loaded), 12)

            analysis = analyze_runs(loaded)
            self.assertEqual(analysis["verdict"]["decision"], "GO")
            self.assertEqual(analysis["verdict"]["best_signal_roc_auc"], 1.0)
            sim = analysis["escalation_simulation"]
            self.assertEqual(sim["paired_low_high_count"], 6)
            self.assertEqual(sim["rescuable_low_to_high"], 6)
            self.assertEqual(sim["policies"][0]["rescued_failures"], 6)
            self.assertEqual(sim["policies"][0]["policy_underpowered_rate"], 0.0)

            sens = analysis["sensitivity_analysis"]
            self.assertEqual(sens["discriminating_oracle_cohort"]["task_count"], 6)
            self.assertEqual(sens["mechanical_gate_exhaustion_target"]["positive_count"], 6)
            self.assertEqual(sens["low_vs_high_effort_separation"]["positive_count"], 6)
            self.assertEqual(len(analysis["stratified"]["by_task_id"]), 6)

            md = render_markdown_report(analysis)
            self.assertIn("Executive Verdict: **GO**", md)
            self.assertIn("Counterfactual Auto-Escalation Simulation", md)
            self.assertIn("Sensitivity Analysis", md)
            self.assertIn("By Anonymized Task", md)

            json_out = tmp_path / "analysis.json"
            md_out = tmp_path / "report.md"
            rc = analyze_main(["--runs-jsonl", str(runs_path), "--json-out", str(json_out), "--md-out", str(md_out)])
            self.assertEqual(rc, 0)
            self.assertTrue(json_out.is_file())
            self.assertTrue(md_out.is_file())

            # Fail closed on corrupt JSONL
            bad_jsonl = tmp_path / "corrupt.jsonl"
            bad_jsonl.write_text("{bad\n", encoding="utf-8")
            with self.assertRaises(AnalysisError):
                load_runs_jsonl(bad_jsonl)


if __name__ == "__main__":
    unittest.main()
