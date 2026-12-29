"""Dual-profile unit tests for `rule0 scorecard` and `Rule0Plugin.on_scorecard()` (`#268`)."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from rule0 import cli, scorecard


def _git_commit_at(root: Path, message: str, ts: int) -> None:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        "GIT_AUTHOR_DATE": f"{ts} +0000",
        "GIT_COMMITTER_DATE": f"{ts} +0000",
    }
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True, timeout=15)
    subprocess.run(["git", "-C", str(root), "commit", "-m", message], env=env, check=True, capture_output=True, timeout=15)


def _git_tag_at(root: Path, tag: str, ts: int) -> None:
    env = {
        **os.environ,
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        "GIT_COMMITTER_DATE": f"{ts} +0000",
    }
    subprocess.run(["git", "-C", str(root), "tag", "-a", tag, "-m", f"Release {tag}"], env=env, check=True, capture_output=True, timeout=15)


class TestRule0ScorecardDualProfile(unittest.TestCase):
    def test_profile_a_exact_hunk_survival_right_censoring_fsa_and_turnover(self) -> None:
        base_ts = 1_760_000_000  # deterministic epoch
        day = 86400
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True, timeout=15)
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]}}),
                encoding="utf-8",
            )

            # Day 0: feat adds 10 lines to src/mod.py (lines 1..10) + test
            lines_d0 = [f"v{i} = {i}" for i in range(1, 11)]
            (root / "src" / "mod.py").write_text("\n".join(lines_d0) + "\n", encoding="utf-8")
            (root / "tests" / "test_mod.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
            _git_commit_at(root, "feat: add mod baseline", base_ts)
            _git_tag_at(root, "v1.0.0", base_ts + 3600)

            # Day 1: unrelated append at lines 11..15 (must cause ZERO false churn on Day 0 lines!)
            lines_d1 = [*lines_d0, *[f"extra{i} = {i}" for i in range(11, 16)]]
            (root / "src" / "mod.py").write_text("\n".join(lines_d1) + "\n", encoding="utf-8")
            _git_commit_at(root, "feat: append unrelated tail helpers", base_ts + 1 * day)

            # Day 2: fix rewrites exact lines 3..4 of Day 0 (2/10 = 20% 3d hunk churn!) + adds test (defense graduation)
            lines_d2 = list(lines_d1)
            lines_d2[2] = "v3 = 300"
            lines_d2[3] = "v4 = 400"
            (root / "src" / "mod.py").write_text("\n".join(lines_d2) + "\n", encoding="utf-8")
            (root / "tests" / "test_mod.py").write_text(
                "def test_ok():\n    assert True\n\ndef test_fix():\n    assert 300 == 300\n",
                encoding="utf-8",
            )
            _git_commit_at(root, "fix: correct v3 and v4 edge cases", base_ts + 2 * day)
            # Hotfix tag within 48h of v1.0.0 -> S5 release escape
            _git_tag_at(root, "v1.0.1", base_ts + 2 * day + 600)

            # Day 6: refactor rewrites lines 6..8 (3 more lines of Day 0 -> total 5/10 = 50% 7d, non-refactor stays 20%)
            lines_d6 = list(lines_d2)
            lines_d6[5] = "v6 = 600"
            lines_d6[6] = "v7 = 700"
            lines_d6[7] = "v8 = 800"
            (root / "src" / "mod.py").write_text("\n".join(lines_d6) + "\n", encoding="utf-8")
            _git_commit_at(root, "refactor: clean up v6-v8 constants", base_ts + 6 * day)

            # Day 14: recent untested commit adding 20 lines (0d old at as_of=Day 14 -> strictly right-censored!)
            (root / "src" / "recent.py").write_text("\n".join(f"r{i} = {i}" for i in range(20)) + "\n", encoding="utf-8")
            _git_commit_at(root, "feat: add recent module", base_ts + 14 * day)

            # Evaluate at Day 14: Day 0 is 14d old (observed in 14d), Day 1 is 13d old (right-censored from 14d!)
            rep = scorecard.build_scorecard(
                root,
                window_days=30,
                offline=True,
                as_of_ts=base_ts + 14 * day,
                plugins=(),
            )
            self.assertTrue(rep["human_diagnostic_only"])
            self.assertTrue(rep["offline"])

            # Verify exact right-censored 3d, 7d, and 14d hunk rewrite
            h3 = rep["code_survival"]["horizons"]["3d"]
            h7 = rep["code_survival"]["horizons"]["7d"]
            h14 = rep["code_survival"]["horizons"]["14d"]
            # Day 14 commit (20 lines) MUST be right-censored from 3d (only Day 0 [10], Day 1 [5], Day 2 [2], Day 6 [3] = 20 lines)
            self.assertEqual(h3["prod_lines_added"], 20)
            self.assertEqual(h3["rewrite_pct"], 10.0)  # 2 / 20 exact lines!
            # 14d horizon only observes Day 0 (10 lines, 5 rewritten: 2 fix + 3 refactor)
            self.assertEqual(h14["observed_commits"], 1)
            self.assertEqual(h14["prod_lines_added"], 10)
            self.assertEqual(h14["rewrite_pct"], 50.0)
            self.assertEqual(h14["non_refactor_rewrite_pct"], 20.0)
            self.assertEqual(h14["survival_pct"], 50.0)
            self.assertIsNotNone(h7["rewrite_pct"])

            # Verify Fault Slippage Analysis (S4 post-main 72h escape + 100% graduation + S5 hotfix tag)
            fsa = rep["fault_slippage"]
            self.assertEqual(fsa["s4_post_main_72h_escapes"], 1)
            self.assertEqual(fsa["defense_ladder_graduation_pct"], 100.0)
            self.assertEqual(fsa["s5_prod_release_escapes"], 1)
            self.assertIsNotNone(rep["lead_time"]["median_t_ship_hours"])

            # Verify system turnover & milestones
            self.assertIsNotNone(rep["code_survival"]["system_turnover"]["14d"]["system_rewrite_pct"])
            self.assertIsNotNone(rep["causal_diagnostics"]["milestones"]["first_rule0_config"])

    def test_profile_b_monorepo_plugin_scorecard_seam_bureaucracy_alarm_and_cli(self) -> None:
        base_ts = 1_760_000_000
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True, timeout=15)
            (root / ".agents").mkdir()
            (root / "backend").mkdir()
            (root / "frontend").mkdir()
            (root / "scripts").mkdir()

            # Register a real repo plugin implementing on_scorecard()
            (root / "scripts" / "score_plugin.py").write_text(
                "from rule0.plugins import Rule0Plugin\n\n"
                "class _ScorePlugin(Rule0Plugin):\n"
                "    name = 'z-demo-sdid'\n"
                "    def on_scorecard(self, repo_root, config, context):\n"
                "        return {\n"
                "            's0_design_catches': 4,\n"
                "            'median_t_design_hours': 3.5,\n"
                "            'design_vs_code_quadrant': 'target_state',\n"
                "            'median_design_redo_blast_radius_loc': 0,\n"
                "            'design_survival': {'horizons': {'7d': {'unplanned_redo_pct': 0.0}, '14d': {'unplanned_redo_pct': 0.0}}},\n"
                "        }\n\n"
                "def create_plugin(repo_root, config):\n"
                "    return _ScorePlugin()\n",
                encoding="utf-8",
            )
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["backend"],
                            "strict_src_dirs": ["backend"],
                            "plugin_modules": ["scripts/score_plugin.py"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            (root / "backend" / "api.py").write_text("def handle() -> int:\n    return 1\n", encoding="utf-8")
            (root / "frontend" / "view.ts").write_text("export const ok = () => true;\n", encoding="utf-8")
            _git_commit_at(root, "feat: monorepo baseline", base_ts)

            # Seed .git/rule0_friction.jsonl with 3 thrash loops to trigger Governance ROI bureaucracy alarm
            friction_path = root / ".git" / "rule0_friction.jsonl"
            now_iso_events = []
            import datetime as _dt

            now_utc = _dt.datetime.now(tz=_dt.timezone.utc)
            for b_idx in range(3):
                for attempt in range(4):
                    ev_ts = (now_utc - _dt.timedelta(minutes=30 - b_idx * 5 - attempt)).strftime("%Y-%m-%dT%H:%M:%SZ")
                    now_iso_events.append(
                        json.dumps(
                            {
                                "ts": ev_ts,
                                "source": "pre_tool_use",
                                "tool": "guard",
                                "outcome": "block",
                                "branch": f"feat/thrash-{b_idx}",
                                "rule_codes": {"NoisyRule": 1},
                            }
                        )
                    )
            friction_path.write_text("\n".join(now_iso_events) + "\n", encoding="utf-8")

            # Verify CLI dispatch via `rule0 scorecard --offline --json` and `--markdown`
            buf_j = io.StringIO()
            with contextlib.redirect_stdout(buf_j):
                rc_j = cli.main(["scorecard", "--repo-root", str(root), "--offline", "--json"])
            self.assertEqual(rc_j, 0)
            payload = json.loads(buf_j.getvalue())
            self.assertEqual(payload["fault_slippage"]["s0_design_catches"], 4)
            self.assertEqual(payload["lead_time"]["median_t_design_hours"], 3.5)
            self.assertEqual(payload["plugins"]["z-demo-sdid"]["design_vs_code_quadrant"], "target_state")
            self.assertTrue(payload["causal_diagnostics"]["governance_roi"]["bureaucracy_alarm"])
            self.assertGreaterEqual(payload["fault_slippage"]["s1_local_hook_blocks"], 12)

            buf_m = io.StringIO()
            with contextlib.redirect_stdout(buf_m):
                rc_m = scorecard.main(["--repo-root", str(root), "--offline", "--markdown"])
            self.assertEqual(rc_m, 0)
            md = buf_m.getvalue()
            self.assertIn("# Engineering Goodness Scorecard", md)
            self.assertIn("OVER-GOVERNANCE / BUREAUCRACY ALARM", md)
            self.assertIn("target_state", md)

    def test_negative_invalid_window_days_and_non_mapping_plugin_fail_closed(self) -> None:
        from rule0.plugins import PluginLoadError, Rule0Plugin, run_plugin_scorecard
        from rule0.config import ProjectConfig

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            with self.assertRaises(ValueError):
                scorecard.build_scorecard(root, window_days=0, offline=True, plugins=())
            with self.assertRaises(ValueError):
                scorecard.build_scorecard(root, window_days=True, offline=True, plugins=())  # type: ignore[arg-type]

            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf), self.assertRaises(SystemExit) as cm:
                scorecard.main(["--repo-root", str(root), "--window-days", "0", "--offline"])
            self.assertEqual(cm.exception.code, 2)
            self.assertIn("--window-days", err_buf.getvalue())

            class _BadPlugin(Rule0Plugin):
                name = "bad-scorecard"

                def on_scorecard(self, repo_root, config, context):
                    return ["not-a-dict"]  # type: ignore[return-value]

            with self.assertRaises(PluginLoadError):
                run_plugin_scorecard(root, ProjectConfig(), {"window_days": 30}, plugins=(_BadPlugin(),))

    def test_job_level_ci_disaggregation_review_pack_matching_and_weekly_template(self) -> None:
        from unittest import mock

        # 1. Verify space-separated workflow names ('PR Review Pack', 'Rule 0 PR Gate & Quality Checks')
        self.assertTrue(scorecard._is_governance_name("PR Review Pack", job_level=False))
        self.assertTrue(scorecard._is_governance_name("Rule 0 PR Gate & Quality Checks", job_level=False))
        self.assertFalse(scorecard._is_governance_name("CI", job_level=False))

        # 2. Verify job-level splitting of a combined workflow (`pr-quality` vs `rule0-review-pack`)
        now_ts = 1_760_000_000
        win_start = now_ts - 30 * 86400
        run_iso = "2025-10-08T12:00:00Z"
        fake_runs = {
            "workflow_runs": [
                {
                    "id": 101,
                    "name": "Rule 0 PR Gate & Quality Checks",
                    "conclusion": "failure",
                    "event": "pull_request",
                    "head_branch": "feat/x",
                    "created_at": run_iso,
                    "updated_at": "2025-10-08T12:03:00Z",
                },
                {
                    "id": 102,
                    "name": "PR Review Pack",
                    "conclusion": "success",
                    "event": "pull_request",
                    "head_branch": "feat/x",
                    "created_at": run_iso,
                    "updated_at": "2025-10-08T12:01:00Z",
                },
            ]
        }
        fake_jobs = {
            101: [
                {"name": "pr-quality", "conclusion": "success"},
                {"name": "rule0-review-pack / review-pack", "conclusion": "failure"},
            ],
            102: [
                {"name": "review-pack", "conclusion": "success"},
            ],
        }

        def _fake_run_cmd(cmd, *, cwd=None, timeout=30.0):
            url = cmd[2] if len(cmd) > 2 else ""
            if "/pulls?" in url:
                return 0, "[]", ""
            if "/actions/runs?" in url:
                return 0, json.dumps(fake_runs), ""
            if "/issues?" in url:
                return 0, "[]", ""
            for rid, jlist in fake_jobs.items():
                if f"/actions/runs/{rid}/jobs" in url:
                    return 0, json.dumps({"jobs": jlist}), ""
            return 1, "", "unexpected"

        with (
            mock.patch.object(scorecard, "_detect_github_repo_slug", return_value="org/repo"),
            mock.patch.object(scorecard.shutil, "which", return_value="/usr/bin/gh"),
            mock.patch.object(scorecard, "_run_cmd", side_effect=_fake_run_cmd),
        ):
            gh = scorecard._collect_github_enrichment(Path("."), window_start_ts=win_start, as_of_ts=now_ts)
        self.assertTrue(gh["available"])
        dci = gh["disaggregated_ci"]
        self.assertEqual(dci["granularity"], "job")
        # pr-quality passed (1/1 = 100%); review-pack had 1 fail + 1 pass (50%)
        self.assertEqual(dci["app_ci_runs"], 1)
        self.assertEqual(dci["app_ci_pass_pct"], 100.0)
        self.assertEqual(dci["rule0_ci_runs"], 2)
        self.assertEqual(dci["rule0_ci_pass_pct"], 50.0)
        self.assertEqual(
            dci["top_failing_jobs"],
            [{"job": "Rule 0 PR Gate & Quality Checks :: rule0-review-pack / review-pack", "failures": 1}],
        )

        # 3. Verify weekly scorecard GitHub Actions template is read-only/non-PR and injection-safe
        wf_path = Path(__file__).resolve().parent.parent / "enforcement" / "github-actions" / "rule0-scorecard-weekly.yml"
        self.assertTrue(wf_path.is_file(), f"Missing {wf_path}")
        wf_text = wf_path.read_text(encoding="utf-8")
        self.assertIn("schedule:", wf_text)
        self.assertIn("workflow_dispatch:", wf_text)
        self.assertNotIn("pull_request:", wf_text)
        self.assertIn("actions/checkout@v7", wf_text)
        self.assertIn("actions/setup-python@v7", wf_text)
        self.assertNotIn("${{ github.event.", wf_text)

    def test_s3_stage_partition_s1_breakdown_as_of_utc_and_pr_changes_requested(self) -> None:
        from unittest import mock

        base_ts = 1_760_000_000
        day = 86400
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True, timeout=15)
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["src"],
                            "strict_src_dirs": ["src"],
                            "friction_telemetry": True,
                        },
                    }
                ),
                encoding="utf-8",
            )
            (root / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
            _git_commit_at(root, "feat: initial app (#42)", base_ts)
            (root / "src" / "app.py").write_text("x = 2\n", encoding="utf-8")
            _git_commit_at(root, "fix: patch app bug (#43)", base_ts + day)

            # Seed mixed S1 + S3 friction events, plus one future event past as_of_ts
            def _iso(ts: int) -> str:
                import datetime as _dt

                return _dt.datetime.fromtimestamp(ts, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

            events = [
                {"ts": _iso(base_ts + 50), "source": "manual", "tool": "spec", "outcome": "fail", "branch": "feat/a", "codes": {"SpecMissingTest": 1}},
                {"ts": _iso(base_ts + 100), "source": "pre_tool_use", "tool": "guard", "outcome": "block", "branch": "feat/a", "codes": {"RuleA": 1}},
                {"ts": _iso(base_ts + 200), "source": "pre_commit", "tool": "guard", "outcome": "fail", "branch": "feat/a", "codes": {"RuleB": 1}},
                {"ts": _iso(base_ts + 300), "source": "manual", "tool": "review_pack", "outcome": "fail", "branch": "feat/a", "codes": {"ReviewPackFail": 1}},
                {"ts": _iso(base_ts + 400), "source": "cold_audit", "tool": "cold_audit", "outcome": "fail", "branch": "feat/a", "codes": {"ColdAuditP0": 1}},
                {"ts": _iso(base_ts + 500), "source": "train", "tool": "train", "outcome": "fail", "branch": "integrate/train", "codes": {"TrainGateFail": 1}},
                # Future event past as_of_ts = base_ts + 2*day -> MUST be excluded by upper_bound!
                {"ts": _iso(base_ts + 5 * day), "source": "pre_tool_use", "tool": "guard", "outcome": "block", "branch": "feat/future", "codes": {"Future": 1}},
            ]
            (root / ".git" / "rule0_friction.jsonl").write_text(
                "\n".join(json.dumps(e) for e in events) + "\n",
                encoding="utf-8",
            )

            as_of_ts = base_ts + 2 * day
            rep = scorecard.build_scorecard(root, window_days=30, offline=True, as_of_ts=as_of_ts, plugins=())
            fsa = rep["fault_slippage"]
            # S0 = 1 fallback spec friction event (excluded from S1 so zero S0/S1 double-counting!)
            self.assertEqual(fsa["s0_design_catches"], 1)
            # S1 = 2 (pre_tool_use + pre_commit; spec & S3 events NOT double-counted in S1!)
            self.assertEqual(fsa["s1_local_hook_blocks"], 2)
            self.assertEqual(fsa["s1_breakdown"]["pre_tool_use_blocks"], 1)
            self.assertEqual(fsa["s1_breakdown"]["git_hook_failures"], 1)
            self.assertTrue(fsa["s1_breakdown"]["friction_telemetry_enabled"])
            # S3 = 3 (review_pack + cold_audit + train)
            self.assertEqual(fsa["s3_pre_main_catches"], 3)
            self.assertEqual(fsa["s3_breakdown"]["review_pack_failures"], 1)
            self.assertEqual(fsa["s3_breakdown"]["cold_audit_catches"], 1)
            self.assertEqual(fsa["s3_breakdown"]["train_failures"], 1)
            # S4 escape attributed back to source PR #42
            self.assertEqual(fsa["s4_post_main_72h_escapes"], 1)
            self.assertEqual(fsa["s4_escape_source_prs"], [42])
            # Left-shift pre-main = (1 + 2 + 3) / (1 + 2 + 3 + 1) = 85.71%
            self.assertEqual(fsa["left_shift_index_pct"], 85.71)
            self.assertEqual(fsa["early_left_shift_index_pct"], 42.86)

            # Verify --as-of-utc CLI works and rejects malformed timestamps fail-closed
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = scorecard.main(["--repo-root", str(root), "--offline", "--as-of-utc", _iso(as_of_ts), "--json"])
            self.assertEqual(rc, 0)
            cli_rep = json.loads(buf.getvalue())
            self.assertEqual(cli_rep["fault_slippage"]["s3_pre_main_catches"], 3)

            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf), self.assertRaises(SystemExit) as cm:
                scorecard.main(["--repo-root", str(root), "--offline", "--as-of-utc", "not-a-timestamp"])
            self.assertEqual(cm.exception.code, 2)

            # Verify GraphQL CHANGES_REQUESTED enriches S3 and window_prs
            fake_pulls = [
                {
                    "number": 42,
                    "title": "feat: initial app",
                    "state": "closed",
                    "created_at": _iso(base_ts - 600),
                    "merged_at": _iso(base_ts),
                    "head": {"ref": "feat/initial-app"},
                    "body": "Tier 1",
                }
            ]
            fake_gql = {
                "data": {
                    "repository": {
                        "pullRequests": {
                            "nodes": [
                                {
                                    "number": 42,
                                    "reviews": {
                                        "nodes": [
                                            {"submittedAt": _iso(base_ts - 300)},
                                            {"submittedAt": _iso(base_ts - 100)},
                                        ]
                                    },
                                }
                            ]
                        }
                    }
                }
            }

            def _fake_gh(cmd, *, timeout=30.0):
                if len(cmd) > 2 and cmd[2] == "graphql":
                    return 0, json.dumps(fake_gql), ""
                url = cmd[2] if len(cmd) > 2 else ""
                if "/pulls?" in url:
                    return 0, json.dumps(fake_pulls), ""
                if "/actions/runs?" in url:
                    return 0, json.dumps({"workflow_runs": []}), ""
                if "/issues?" in url:
                    return 0, "[]", ""
                return 1, "", "unexpected"

            with (
                mock.patch.object(scorecard, "_detect_github_repo_slug", return_value="org/repo"),
                mock.patch.object(scorecard.shutil, "which", return_value="/usr/bin/gh"),
                mock.patch.object(scorecard, "_run_cmd", side_effect=_fake_gh),
            ):
                gh = scorecard._collect_github_enrichment(root, window_start_ts=base_ts - 86400, as_of_ts=as_of_ts)
            self.assertEqual(gh["s3_pr_changes_requested"], 2)
            self.assertEqual(gh["window_prs"][0]["number"], 42)
            self.assertEqual(gh["window_prs"][0]["changes_requested"], 2)

    def test_s5_fail_closed_unmeasured_planned_patch_non_escape_and_incident_log(self) -> None:
        base_ts = 1_760_000_000
        day = 86400
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True, timeout=15)
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]}}),
                encoding="utf-8",
            )
            (root / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
            _git_commit_at(root, "feat: baseline", base_ts)

            # 1. No tags, no incident log, offline -> S5 MUST be None (unmeasured), never 0!
            rep_unmeasured = scorecard.build_scorecard(root, window_days=30, offline=True, as_of_ts=base_ts + day, plugins=())
            self.assertEqual(rep_unmeasured["fault_slippage"]["s5_observability"], "unmeasured")
            self.assertIsNone(rep_unmeasured["fault_slippage"]["s5_prod_release_escapes"])

            # 2. Rapid planned feat patch tag (no fix/revert commit) -> tag_heuristic_only with 0 hotfix tags
            _git_tag_at(root, "v1.0.0", base_ts + 100)
            (root / "src" / "b.py").write_text("y = 2\n", encoding="utf-8")
            _git_commit_at(root, "feat: planned polish feature", base_ts + 3600)
            _git_tag_at(root, "v1.0.1", base_ts + 3700)
            rep_planned = scorecard.build_scorecard(root, window_days=30, offline=True, as_of_ts=base_ts + day, plugins=())
            self.assertEqual(rep_planned["fault_slippage"]["s5_observability"], "tag_heuristic_only")
            self.assertEqual(rep_planned["fault_slippage"]["s5_prod_release_escapes"], 0)

            # 3. Configured deploy_tag_pattern + incident_log_path -> instrumented with real S5 rollback count
            (root / ".agents" / "prod_incidents.jsonl").write_text(
                json.dumps({"ts": "2025-10-09T12:00:00Z", "kind": "deploy_rollback", "summary": "canary rollback"}) + "\n",
                encoding="utf-8",
            )
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
                        "scorecard": {
                            "prod_escape_labels": ["escape:prod", "priority:p0-prod"],
                            "deploy_tag_pattern": r"^rel_\d{8}_\d{6}$",
                            "incident_log_path": ".agents/prod_incidents.jsonl",
                        },
                    }
                ),
                encoding="utf-8",
            )
            rep_inst = scorecard.build_scorecard(root, window_days=30, offline=True, as_of_ts=base_ts + day, plugins=())
            self.assertEqual(rep_inst["fault_slippage"]["s5_observability"], "instrumented")
            self.assertEqual(rep_inst["fault_slippage"]["s5_prod_release_escapes"], 1)
            self.assertEqual(rep_inst["fault_slippage"]["s5_breakdown"]["incident_log_events"], 1)
            self.assertEqual(rep_inst["fault_slippage"]["s5_breakdown"]["incident_by_kind"], {"deploy_rollback": 1})

            # 4. Verify `rule0 record-incident` CLI appends validated CX-impact record & rejects traversal/invalid kind
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(
                    [
                        "record-incident",
                        "--repo-root",
                        str(root),
                        "--kind",
                        "cx_impact",
                        "--severity",
                        "p0",
                        "--ref",
                        "rel_20251009_120000",
                        "--summary",
                        "Post-deploy search 503",
                        "--ts",
                        "2025-10-09T13:00:00Z",
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            rec_out = json.loads(buf.getvalue())
            self.assertTrue(rec_out["ok"])
            self.assertTrue(rec_out["record"]["cx_impact"])

            rep_after = scorecard.build_scorecard(root, window_days=30, offline=True, as_of_ts=base_ts + day, plugins=())
            self.assertEqual(rep_after["fault_slippage"]["s5_prod_release_escapes"], 2)
            self.assertEqual(rep_after["fault_slippage"]["s5_breakdown"]["cx_impact_events"], 1)

            with self.assertRaises(ValueError):
                scorecard.record_prod_incident(root, kind="bogus", severity="p1", summary="bad")
            with self.assertRaises(ValueError):
                scorecard._resolve_confined_incident_log(root, "../outside.jsonl")

    def test_build_scorecard_series_matches_individual_calls_with_single_git_parse(self) -> None:
        from unittest import mock

        base_ts = 1_760_000_000
        day = 86400
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True, timeout=15)
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]}}),
                encoding="utf-8",
            )
            (root / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
            _git_commit_at(root, "feat: baseline", base_ts)
            (root / "src" / "a.py").write_text("x = 2\n", encoding="utf-8")
            _git_commit_at(root, "fix: adjust x", base_ts + day)

            ts_list = [base_ts + 2 * day, base_ts + day]
            single_0 = scorecard.build_scorecard(root, window_days=30, offline=True, as_of_ts=ts_list[0], plugins=())
            single_1 = scorecard.build_scorecard(root, window_days=30, offline=True, as_of_ts=ts_list[1], plugins=())

            with mock.patch.object(
                scorecard,
                "_collect_git_hunk_commits",
                wraps=scorecard._collect_git_hunk_commits,
            ) as spy_git:
                series = scorecard.build_scorecard_series(
                    root,
                    as_of_timestamps=ts_list,
                    window_days=30,
                    offline=True,
                    plugins=(),
                )
            self.assertEqual(spy_git.call_count, 1)
            self.assertEqual(len(series), 2)
            self.assertEqual(series[0]["fault_slippage"], single_0["fault_slippage"])
            self.assertEqual(series[1]["fault_slippage"], single_1["fault_slippage"])

            # Verify build_scorecard_series() shares one per-call series_cache dict with plugins (and standalone omits it)
            from rule0.plugins import Rule0Plugin

            seen_cache_ids: list[int | None] = []

            class _CacheProbePlugin(Rule0Plugin):
                name = "cache_probe"

                def on_scorecard(self, repo_root, config, context):
                    sc_cache = context.get("series_cache")
                    seen_cache_ids.append(id(sc_cache) if isinstance(sc_cache, dict) else None)
                    if isinstance(sc_cache, dict):
                        sc_cache["hits"] = sc_cache.get("hits", 0) + 1
                    return {"s0_design_catches": 0}

            scorecard.build_scorecard(root, window_days=30, offline=True, as_of_ts=ts_list[0], plugins=(_CacheProbePlugin(),))
            self.assertEqual(seen_cache_ids, [None])
            seen_cache_ids.clear()
            scorecard.build_scorecard_series(
                root,
                as_of_timestamps=ts_list,
                window_days=30,
                offline=True,
                plugins=(_CacheProbePlugin(),),
            )
            self.assertEqual(len(seen_cache_ids), 2)
            self.assertIsNotNone(seen_cache_ids[0])
            self.assertEqual(seen_cache_ids[0], seen_cache_ids[1])


if __name__ == "__main__":
    unittest.main()
