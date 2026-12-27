"""Dual-profile tests for DEC-023 Process Drift & Exemption/Friction Harvest Audit (`#244`)."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from rule0 import cli, guard
from rule0._guard_advise import build_adoption_advice, build_process_drift_inventory
from rule0._guard_friction import build_friction_report, format_friction_report_text, load_friction_events
from rule0._review_render import _matches_json_type
from rule0.config import ConfigError, load_config, record_friction_event, resolve_friction_log_path
from rule0.test_audit import _numeric_literal_value, load_timing_baseline


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
        timeout=10.0,
    )


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Rule0 Tester")
    (repo / "README.md").write_text("# demo\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "initial")


class TestProcessDriftAndExemptionHarvest(unittest.TestCase):
    def test_dual_profile_exemption_clusters_config_drift_and_stats_harvest(self) -> None:
        profiles = (
            ("profile_a", ["src", "scripts"], ["src"], ["src/a.py", "src/b.py", "scripts/c.py"]),
            ("profile_b", ["backend", "frontend/src"], ["backend"], ["backend/a.py", "backend/b.py", "frontend/src/c.py"]),
        )
        for profile_name, scan_dirs, strict_dirs, files in profiles:
            with self.subTest(profile=profile_name), tempfile.TemporaryDirectory() as td:
                repo = Path(td)
                _init_git_repo(repo)
                for idx, rel in enumerate(files):
                    fp = repo / rel
                    fp.parent.mkdir(parents=True, exist_ok=True)
                    reason_variant = (
                        "Legacy Vendor SDK quirk."
                        if idx == 0
                        else ("  legacy   vendor sdk quirk  " if idx == 1 else "legacy vendor sdk quirk")
                    )
                    fp.write_text(
                        f"LITERAL_ONLY = '# rule0-ok: should never count in strings'\n"
                        f"# Record `# rule0-ok: <reason>` prose comments must not count either\n"
                        f"def fn_{idx}():\n"
                        f"    try:\n"
                        f"        return {idx}\n"
                        f"    except Exception:  # rule0-ok: {reason_variant}\n"
                        f"        return 0\n",
                        encoding="utf-8",
                    )

                # Create a test file with path/credential-scrubbed directive and combined noqa directive
                tdir = repo / "tests"
                tdir.mkdir(parents=True, exist_ok=True)
                (tdir / "test_sample.py").write_text(
                    "import unittest\n"
                    "class T(unittest.TestCase):\n"
                    "    def test_ok(self):\n"
                    "        x = 1  # rule0-ok: external /Volumes/secret/a.json C:/tmp/b.txt https://u:p@host.internal/x\n"
                    "        y = 2  # noqa: E501  # rule0-ok: combined linter exemption\n"
                    "        self.assertEqual(x + y, 3)\n",
                    encoding="utf-8",
                )

                # Write config with disabled default-on guard + stagnant zero + tightenable ratchet cap + telemetry
                (repo / ".agents").mkdir(parents=True, exist_ok=True)
                (repo / ".agents" / "rule0.json").write_text(
                    json.dumps(
                        {
                            "schema_version": "1.0",
                            "repo_name": "private-secret-consumer-repo",
                            "rule0": {
                                "scan_dirs": scan_dirs,
                                "strict_src_dirs": strict_dirs,
                                "check_broad_except": False,
                                "ratchet_caps": {"auto_default": 0, "private_import": 3},
                                "friction_telemetry": True,
                            },
                            "test_audit": {"test_dirs": ["tests"]},
                        }
                    ),
                    encoding="utf-8",
                )
                cfg = load_config(repo)

                # Record repeated rule hits in local friction telemetry
                now = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)
                with mock.patch.dict(os.environ, {"RULE0_FRICTION_TELEMETRY": "1", "RULE0_MODEL": ""}, clear=False):
                    for m in (6, 4, 2):
                        record_friction_event(
                            repo,
                            source="pre_tool_use",
                            tool="guard",
                            outcome="block",
                            codes={"BroadExcept": 1},
                            branch="feat/demo",
                            config=cfg,
                            ts=(now - timedelta(minutes=m)).isoformat().replace("+00:00", "Z"),
                        )

                # 1. Programmatic inventory checks
                inv = build_process_drift_inventory(repo, config=cfg)
                self.assertTrue(inv["metadata_only"])
                self.assertTrue(inv["ok"])
                self.assertEqual(inv["total_rule0_ok_count"], 5)
                self.assertEqual(inv["bare_rule0_ok_count"], 0)
                self.assertEqual(len(inv["clustered_exemptions"]), 1)
                top_cluster = inv["clustered_exemptions"][0]
                self.assertEqual(top_cluster["reason"], "legacy vendor sdk quirk")
                self.assertEqual(top_cluster["file_count"], 3)
                self.assertEqual(top_cluster["occurrence_count"], 3)
                self.assertEqual(inv["disabled_core_guards"], ["check_broad_except"])
                self.assertEqual(inv["zero_ratchet_caps"], ["auto_default"])
                self.assertTrue(inv["config_present"])
                self.assertFalse(inv["config_wiring_missing"])

                # Metadata-only privacy invariant: zero paths, credentials, prose comments, raw code, or repo names
                inv_json = json.dumps(inv)
                self.assertNotIn("/Volumes/secret", inv_json)
                self.assertNotIn("C:/tmp", inv_json)
                self.assertNotIn("u:p@host", inv_json)
                self.assertNotIn("prose comments", inv_json)
                self.assertNotIn("LITERAL_ONLY", inv_json)
                self.assertNotIn("private-secret-consumer-repo", inv_json)
                self.assertNotIn(files[0], inv_json)
                self.assertIn("<path>", inv_json)

                # 2. `--advise --json` surfaces actionable recommendations + process_drift
                adv_buf = io.StringIO()
                with redirect_stdout(adv_buf):
                    rc_adv = guard.main(["--repo-root", str(repo), "--advise", "--json"])
                self.assertEqual(rc_adv, 0)
                adv_payload = json.loads(adv_buf.getvalue())
                rec_ids = {r["id"] for r in adv_payload["recommendations"]}
                self.assertIn("clustered_exemption_harvest", rec_ids)
                self.assertIn("disabled_core_guard", rec_ids)
                self.assertIn("stagnant_ratchet_cap", rec_ids)
                self.assertIn("ratchet_tighten", rec_ids)
                self.assertEqual(adv_payload["process_drift"]["clustered_exemptions"][0]["file_count"], 3)

                # 3. `rule0 stats --json` & text output surface high_frequency_rules, process_drift & tighten_ratchet_caps
                stats_buf = io.StringIO()
                with redirect_stdout(stats_buf):
                    rc_stats = cli.main(["stats", "--repo-root", str(repo), "--json"])
                self.assertEqual(rc_stats, 0)
                stats_payload = json.loads(stats_buf.getvalue())
                self.assertEqual(stats_payload["high_frequency_rules"], [{"code": "BroadExcept", "count": 3}])
                self.assertEqual(stats_payload["process_drift"]["total_rule0_ok_count"], 5)
                self.assertIn("private_import", stats_payload["process_drift"]["tighten_ratchet_caps"])
                stats_txt = format_friction_report_text(stats_payload)
                self.assertIn("High-frequency rules (>= 3 hits; refinement candidates):", stats_txt)
                self.assertIn("Clustered # rule0-ok: reasons (>= 3 files):", stats_txt)
                self.assertIn("Disabled core guards: check_broad_except", stats_txt)
                self.assertIn("Stagnant zero ratchet_caps: auto_default", stats_txt)
                self.assertIn("Tightenable ratchet_caps: private_import (3 -> 0)", stats_txt)

    def test_missing_config_wiring_and_negative_fail_closed_and_hot_path_silence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_git_repo(repo)
            (repo / "src").mkdir()
            (repo / "src" / "clean.py").write_text("X = 1\n", encoding="utf-8")

            # Missing .agents/rule0.json in governed source repo triggers config_wiring_missing
            advice = build_adoption_advice(repo)
            self.assertTrue(advice["process_drift"]["config_wiring_missing"])
            self.assertIn("missing_rule0_config", {r["id"] for r in advice["recommendations"]})

            # DEC-003 negative test: hot-path `--check` and `--check-diff` NEVER emit process-drift advisories
            chk_buf = io.StringIO()
            with redirect_stdout(chk_buf):
                rc_chk = guard.main(["--repo-root", str(repo), "--check", "--no-cache"])
            self.assertEqual(rc_chk, 0)
            self.assertNotIn("process_drift", chk_buf.getvalue())
            self.assertNotIn("missing_rule0_config", chk_buf.getvalue())

            diff_buf = io.StringIO()
            with redirect_stdout(diff_buf):
                rc_diff = guard.main(["--repo-root", str(repo), "--check-diff"])
            self.assertEqual(rc_diff, 0)
            self.assertNotIn("process_drift", diff_buf.getvalue())

            # Fail-closed negative test 1: invalid cluster_min_files raises ValueError
            with self.assertRaises(ValueError):
                build_process_drift_inventory(repo, cluster_min_files=0)

            # Fail-closed negative test 2: lexically valid SyntaxError (`x = 1 2`) fails closed on --advise and stats
            (repo / "src" / "broken.py").write_text("x = 1 2\n", encoding="utf-8")
            adv_err = io.StringIO()
            adv_out = io.StringIO()
            with redirect_stdout(adv_out), redirect_stderr(adv_err):
                rc_bad_adv = guard.main(["--repo-root", str(repo), "--advise"])
            self.assertEqual(rc_bad_adv, 1)
            self.assertIn("exemption_inventory_parse_error", adv_out.getvalue())
            self.assertIn("unparseable Python file", adv_err.getvalue())

            stats_err = io.StringIO()
            stats_out = io.StringIO()
            with redirect_stdout(stats_out), redirect_stderr(stats_err):
                rc_bad_stats = cli.main(["stats", "--repo-root", str(repo)])
            self.assertEqual(rc_bad_stats, 1)
            self.assertIn("Exemption inventory parse errors: 1", stats_out.getvalue())
            self.assertIn("unparseable Python file", stats_err.getvalue())

            # Fail-closed negative test 3: symlinked scan_dirs escaping repo_root are ignored
            (repo / "src" / "broken.py").unlink()
            outside = Path(td) / "outside_escape"
            outside.mkdir()
            (outside / "leak.py").write_text("x = 1  # rule0-ok: escaped symlink reason\n", encoding="utf-8")
            try:
                (repo / "escaped_dir").symlink_to(outside, target_is_directory=True)
            except (OSError, NotImplementedError):
                pass
            else:
                (repo / ".agents").mkdir(exist_ok=True)
                (repo / ".agents" / "rule0.json").write_text(
                    json.dumps({"schema_version": "1.0", "rule0": {"scan_dirs": ["src", "escaped_dir"], "strict_src_dirs": ["src"]}}),
                    encoding="utf-8",
                )
                esc_inv = build_process_drift_inventory(repo)
                self.assertEqual(esc_inv["total_rule0_ok_count"], 0)
                (repo / "escaped_dir").unlink()

            # Fail-closed negative test 4: corrupt .agents/rule0.json raises ConfigError
            (repo / ".agents").mkdir(exist_ok=True)
            (repo / ".agents" / "rule0.json").write_text("{corrupt json", encoding="utf-8")
            with self.assertRaises(ConfigError):
                build_process_drift_inventory(repo)

            # Fail-closed negative test 5: corrupt friction JSONL records skipped_corrupt_lines explicitly
            (repo / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"], "friction_telemetry": True}}),
                encoding="utf-8",
            )
            log_path = resolve_friction_log_path(repo)
            assert log_path is not None
            log_path.write_text("{bad jsonl line\n", encoding="utf-8")
            rep = build_friction_report(repo)
            self.assertEqual(rep["skipped_corrupt_lines"], 1)

            # Fail-closed negative test 6 (Probe 9): >308-digit integers fail closed cleanly instead of OverflowError
            huge_int = 10**400
            for bad_cfg in (
                {"schema_version": "1.0", "ledger": {"jump_warning_pp": huge_int}},
                {"schema_version": "1.0", "test_audit": {"max_total_seconds": huge_int}},
                {"schema_version": "1.0", "test_audit": {"max_sleep_seconds": huge_int}},
            ):
                (repo / ".agents" / "rule0.json").write_text(json.dumps(bad_cfg), encoding="utf-8")
                with self.assertRaises(ConfigError):
                    load_config(repo)

            bp = repo / "baseline.json"
            bp.write_text(json.dumps({"suite_elapsed_seconds": huge_int, "tests": {}}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_timing_baseline(bp)

            import ast as _ast

            self.assertIsNone(_numeric_literal_value(_ast.Constant(value=huge_int)))
            self.assertFalse(_matches_json_type(huge_int, "number"))
            with self.assertRaises(ValueError):
                load_friction_events(repo, since_days=huge_int)
            with self.assertRaises(ValueError):
                load_friction_events(repo, since_days=10**10)

            # Starter `rule0 init` config produces 0 disabled_core_guard recommendations
            init_repo = Path(td) / "fresh_init"
            init_repo.mkdir()
            (init_repo / "src").mkdir()
            (init_repo / "src" / "app.py").write_text("X = 1\n", encoding="utf-8")
            _init_git_repo(init_repo)
            out_i = io.StringIO()
            with redirect_stdout(out_i):
                self.assertEqual(cli.main(["init", "--repo-root", str(init_repo), "--level", "1", "--json"]), 0)
            init_advice = build_adoption_advice(init_repo)
            self.assertEqual(init_advice["recommendations"], [])

    def test_multi_cluster_breakdown_referenced_issues_and_opt_in_check_tracker(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_git_repo(repo)
            (repo / ".agents" / "rule0").mkdir(parents=True, exist_ok=True)
            import rule0
            (repo / ".agents" / "rule0" / "VERSION").write_text(f"{rule0.__version__}\n", encoding="utf-8")
            (repo / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["src", "scripts"],
                            "strict_src_dirs": ["src"],
                        },
                        "test_audit": {"test_dirs": ["tests"]},
                    }
                ),
                encoding="utf-8",
            )
            # Two distinct >=3-file clusters, one referencing closed issue #123 and one referencing open #456
            for idx in range(3):
                p1 = repo / "src" / f"mod_{idx}.py"
                p1.parent.mkdir(parents=True, exist_ok=True)
                p1.write_text(
                    "def f():\n"
                    "    try:\n"
                    "        return 1\n"
                    "    except Exception:  # rule0-ok: pre-existing adapter cleanup (#123)\n"
                    "        return 0\n",
                    encoding="utf-8",
                )
                p2 = repo / "scripts" / f"tool_{idx}.py"
                p2.parent.mkdir(parents=True, exist_ok=True)
                p2.write_text(
                    "def g():\n"
                    "    try:\n"
                    "        return 1\n"
                    "    except Exception:  # rule0-ok: intentional cli fallback (#456)\n"
                    "        return 0\n",
                    encoding="utf-8",
                )

            # 1. Default offline mode NEVER invokes gh (`subprocess.run`)
            with mock.patch("rule0._guard_advise.subprocess.run") as mocked_run:
                out_offline = io.StringIO()
                with redirect_stdout(out_offline):
                    rc_off = guard.main(["--repo-root", str(repo), "--advise"])
                self.assertEqual(rc_off, 0)
                mocked_run.assert_not_called()

            txt = out_offline.getvalue()
            self.assertIn("Actionable Burn-Down / Hygiene Follow-Ups:", txt)
            self.assertIn("pre-existing adapter cleanup (#123)", txt)
            self.assertIn("intentional cli fallback (#456)", txt)
            self.assertIn("src/mod_0.py", txt)
            self.assertIn("scripts/tool_2.py", txt)
            self.assertIn("#123", txt)
            self.assertIn("#456", txt)

            adv_default = build_adoption_advice(repo)
            self.assertNotIn("tracker_check", adv_default)
            harvest_rec = next(r for r in adv_default["recommendations"] if r["id"] == "clustered_exemption_harvest")
            self.assertEqual(harvest_rec["category"], "actionable_followup")
            self.assertEqual(len(harvest_rec["clustered_exemptions"]), 2)
            by_reason = {c["reason"]: c for c in harvest_rec["clustered_exemptions"]}
            self.assertEqual(
                by_reason["pre-existing adapter cleanup (#123)"]["files"],
                ["src/mod_0.py", "src/mod_1.py", "src/mod_2.py"],
            )
            self.assertEqual(by_reason["pre-existing adapter cleanup (#123)"]["referenced_issues"], [123])
            self.assertEqual(by_reason["intentional cli fallback (#456)"]["referenced_issues"], [456])

            # 2. Opt-in `--check-tracker` flags CLOSED tracking issue orphan + stale blocked governance issue
            def _fake_gh(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                if cmd[:3] == ["gh", "issue", "view"] and cmd[3] == "123":
                    return subprocess.CompletedProcess(
                        cmd, 0, stdout=json.dumps({"number": 123, "state": "CLOSED", "title": "Old refactor"}), stderr=""
                    )
                if cmd[:3] == ["gh", "issue", "view"] and cmd[3] == "456":
                    return subprocess.CompletedProcess(
                        cmd, 0, stdout=json.dumps({"number": 456, "state": "OPEN", "title": "Active CLI work"}), stderr=""
                    )
                if cmd[:3] == ["gh", "issue", "list"]:
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout=json.dumps(
                            [
                                {
                                    "number": 789,
                                    "title": "Blocked on rule0 v2.0.0 feature",
                                    "body": "Waiting on upstream rule0 2.0.0 release",
                                    "labels": [{"name": "blocked"}],
                                }
                            ]
                        ),
                        stderr="",
                    )
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected")

            with mock.patch("rule0._guard_advise.subprocess.run", side_effect=_fake_gh):
                out_tr = io.StringIO()
                with redirect_stdout(out_tr):
                    rc_tr = guard.main(["--repo-root", str(repo), "--advise", "--check-tracker", "--json"])
                self.assertEqual(rc_tr, 0)

            tr_payload = json.loads(out_tr.getvalue())
            rec_by_id = {r["id"]: r for r in tr_payload["recommendations"]}
            self.assertIn("orphaned_closed_issue_exemptions", rec_by_id)
            self.assertEqual(len(rec_by_id["orphaned_closed_issue_exemptions"]["orphaned_closed_issue_clusters"]), 1)
            self.assertEqual(
                rec_by_id["orphaned_closed_issue_exemptions"]["orphaned_closed_issue_clusters"][0]["closed_issues"][0]["number"],
                123,
            )
            self.assertIn("stale_blocked_governance_issues", rec_by_id)
            self.assertEqual(rec_by_id["stale_blocked_governance_issues"]["stale_blocked_issues"][0]["number"], 789)
            self.assertTrue(tr_payload["tracker_check"]["enabled"])

            # 3. `--check-tracker` without `--advise` fails closed with exit code 2
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc_bad = guard.main(["--repo-root", str(repo), "--check-tracker"])
            self.assertEqual(rc_bad, 2)
            self.assertIn("--check-tracker requires --advise", err_buf.getvalue())

            # 4. Cold-audit regressions: `rule0-sdid` future version is NOT compared against `rule0`'s VERSION,
            #    gh timeout bails out early (no 25x timeout storm), and include_files=True marks metadata_only=False.
            inv_with_files = build_process_drift_inventory(repo, include_files=True)
            self.assertFalse(inv_with_files["metadata_only"])

            def _fake_gh_sdid_future(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                if cmd[:3] == ["gh", "issue", "view"]:
                    return subprocess.CompletedProcess(
                        cmd, 0, stdout=json.dumps({"number": int(cmd[3]), "state": "OPEN", "title": "Open"}), stderr=""
                    )
                if cmd[:3] == ["gh", "issue", "list"]:
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout=json.dumps(
                            [
                                {
                                    "number": 901,
                                    "title": "Blocked on future rule0-sdid v9.9.9 feature",
                                    "body": "Requires rule0-sdid v9.9.9 and Python 3.12.0",
                                    "labels": [{"name": "blocked"}],
                                }
                            ]
                        ),
                        stderr="",
                    )
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected")

            with mock.patch("rule0._guard_advise.subprocess.run", side_effect=_fake_gh_sdid_future):
                adv_sdid = build_adoption_advice(repo, check_tracker=True)
            self.assertEqual(adv_sdid["tracker_check"]["stale_blocked_issues"], [])

            with mock.patch(
                "rule0._guard_advise.subprocess.run",
                side_effect=subprocess.TimeoutExpired(cmd=["gh"], timeout=10.0),
            ) as mocked_to:
                adv_to = build_adoption_advice(repo, check_tracker=True)
            self.assertEqual(mocked_to.call_count, 1)
            self.assertIn("gh_timeout", adv_to["tracker_check"]["warnings"])


if __name__ == "__main__":
    unittest.main()
