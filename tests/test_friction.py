"""Profile A & B tests for DEC-010 opt-in local friction telemetry & thrash advisory."""

from __future__ import annotations

import ast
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

from rule0 import cli, guard, review_pack, scorecard, test_audit
from rule0._guard_friction import (
    HUMAN_DIAGNOSTIC_NOTE,
    build_friction_report,
    check_thrash_advisory,
    format_friction_report_text,
)
from rule0.config import (
    ConfigError,
    FRICTION_LOG_FILENAME,
    VALID_FRICTION_SOURCES,
    VALID_FRICTION_TOOLS,
    load_config,
    record_friction_event,
    resolve_friction_log_path,
)


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
        timeout=10.0,
    )


def _init_git_repo(repo: Path, *, branch: str = "feat/demo") -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Rule0 Test")
    (repo / "README.md").write_text("# test\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "initial")
    _git(repo, "checkout", "-b", branch)


def _write_config(
    repo: Path,
    *,
    scan_dirs: list[str] | None = None,
    strict_src_dirs: list[str] | None = None,
    friction_telemetry: bool = False,
    friction_thrash_threshold: int = 5,
    friction_thrash_window_minutes: int = 15,
) -> Path:
    cfg = {
        "schema_version": "1.0",
        "rule0": {
            "scan_dirs": scan_dirs if scan_dirs is not None else ["src", "scripts"],
            "strict_src_dirs": strict_src_dirs if strict_src_dirs is not None else ["src"],
            "friction_telemetry": friction_telemetry,
            "friction_thrash_threshold": friction_thrash_threshold,
            "friction_thrash_window_minutes": friction_thrash_window_minutes,
        },
    }
    cfg_dir = repo / ".agents"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    cfg_path = cfg_dir / "rule0.json"
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    return cfg_path


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    updates = {"RULE0_FRICTION_TELEMETRY": "", "RULE0_MODEL": "", "RULE0_FRICTION_SOURCE": "", "CI": ""}
    if extra:
        updates.update(extra)
    return updates


class TestFrictionConfigAndDefaults(unittest.TestCase):
    def test_defaults_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            cfg = load_config(repo)
            self.assertFalse(cfg.rule0.friction_telemetry)
            self.assertEqual(cfg.rule0.friction_thrash_threshold, 5)
            self.assertEqual(cfg.rule0.friction_thrash_window_minutes, 15)

            _write_config(repo, friction_telemetry=True, friction_thrash_threshold=3, friction_thrash_window_minutes=20)
            loaded = load_config(repo)
            self.assertTrue(loaded.rule0.friction_telemetry)
            self.assertEqual(loaded.rule0.friction_thrash_threshold, 3)
            self.assertEqual(loaded.rule0.friction_thrash_window_minutes, 20)

            for bad_field, bad_val in (
                ("friction_thrash_threshold", 0),
                ("friction_thrash_threshold", -2),
                ("friction_thrash_threshold", True),
                ("friction_thrash_window_minutes", 0),
                ("friction_thrash_window_minutes", "15"),
                ("friction_telemetry", "true"),
            ):
                bad_cfg = {"schema_version": "1.0", "rule0": {bad_field: bad_val}}
                (repo / ".agents" / "rule0.json").write_text(json.dumps(bad_cfg), encoding="utf-8")
                with self.assertRaises(ConfigError, msg=f"{bad_field}={bad_val!r}"):
                    load_config(repo)

    def test_disabled_default_writes_nothing_and_skips_git_subprocess(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            _write_config(repo, friction_telemetry=False)
            (repo / "src").mkdir()
            (repo / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
            log_path = repo / ".git" / FRICTION_LOG_FILENAME

            with mock.patch.dict(os.environ, _clean_env(), clear=False):
                with mock.patch("rule0.config.subprocess.run") as mock_run:
                    wrote = record_friction_event(
                        repo,
                        source="manual",
                        tool="guard",
                        outcome="pass",
                        config=load_config(repo),
                    )
                    self.assertFalse(wrote)
                    mock_run.assert_not_called()

                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = guard.main(["--repo-root", str(repo), "--check", "--no-cache"])
                self.assertEqual(rc, 0)
                self.assertFalse(log_path.exists())

    def test_non_git_directory_skips_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write_config(repo, friction_telemetry=True)
            with mock.patch.dict(os.environ, _clean_env(), clear=False):
                self.assertIsNone(resolve_friction_log_path(repo))
                self.assertFalse(
                    record_friction_event(
                        repo,
                        source="manual",
                        tool="guard",
                        outcome="fail",
                        messages=["[BroadExcept] something"],
                        config=load_config(repo),
                    )
                )


class TestFrictionMetadataAndPrivacy(unittest.TestCase):
    def test_opt_in_config_and_env_var_and_no_secret_leak(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo, branch="feat/alpha")
            _write_config(repo, friction_telemetry=False)
            log_path = repo / ".git" / FRICTION_LOG_FILENAME
            secret_token = "sk-live-SUPER_SECRET_999"
            raw_cmd = f"curl -H 'Authorization: Bearer {secret_token}' https://example.internal/secret"

            with mock.patch.dict(
                os.environ,
                _clean_env({"RULE0_FRICTION_TELEMETRY": "1", "RULE0_MODEL": "model-tier-a"}),
                clear=False,
            ):
                wrote = record_friction_event(
                    repo,
                    source="pre_tool_use",
                    tool="guard",
                    outcome="block",
                    codes={raw_cmd: 2, "BroadExcept": 1},
                    messages=[
                        f"[CrossRepoLeakGuard] Blocked `{raw_cmd}` containing {secret_token}",
                        f"raw text with {secret_token} and /Users/alice/private.py",
                    ],
                    config=load_config(repo),
                )
                self.assertTrue(wrote)

            self.assertTrue(log_path.is_file())
            raw_log = log_path.read_text(encoding="utf-8")
            self.assertNotIn(secret_token, raw_log)
            self.assertNotIn("curl", raw_log)
            self.assertNotIn("/Users/alice", raw_log)
            self.assertNotIn("Authorization", raw_log)
            entry = json.loads(raw_log.strip())
            self.assertEqual(set(entry.keys()), {"ts", "branch", "source", "tool", "outcome", "codes", "model"})
            self.assertEqual(entry["branch"], "feat/alpha")
            self.assertEqual(entry["source"], "pre_tool_use")
            self.assertEqual(entry["tool"], "guard")
            self.assertEqual(entry["outcome"], "block")
            self.assertEqual(entry["model"], "model-tier-a")
            self.assertEqual(entry["codes"], {"BroadExcept": 1, "CrossRepoLeakGuard": 1, "unspecified": 3})
            self.assertTrue(entry["ts"].endswith("Z"))

            # Verify git status stays clean (log lives under <gitdir>, never working tree)
            status = _git(repo, "status", "--porcelain").stdout
            self.assertNotIn(FRICTION_LOG_FILENAME, status)

    def test_profile_a_single_package_end_to_end_guard_spec_test_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo, branch="feat/profile-a")
            _write_config(repo, scan_dirs=["src", "scripts"], strict_src_dirs=["src"], friction_telemetry=True)
            (repo / "src").mkdir()
            bad_file = repo / "src" / "bad.py"
            bad_file.write_text("def f():\n    try:\n        return 1\n    except Exception:\n        return 0\n", encoding="utf-8")
            (repo / "tests").mkdir()
            (repo / "tests" / "test_ok.py").write_text(
                "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
                encoding="utf-8",
            )

            with mock.patch.dict(os.environ, _clean_env(), clear=False):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc_guard = guard.main(["--repo-root", str(repo), "--check", "--no-cache"])
                self.assertEqual(rc_guard, 1)

                bad_file.write_text("def f():\n    return 1\n", encoding="utf-8")
                with redirect_stdout(buf):
                    rc_pass = guard.main(["--repo-root", str(repo), "--check", "--no-cache"])
                self.assertEqual(rc_pass, 0)

                with redirect_stdout(buf):
                    rc_ta = test_audit.main(["--repo-root", str(repo), "--check-static", "--fail-on-static"])
                self.assertEqual(rc_ta, 0)

                stats_buf = io.StringIO()
                with redirect_stdout(stats_buf):
                    rc_stats = cli.main(["stats", "--repo-root", str(repo), "--json"])
                self.assertEqual(rc_stats, 0)
                report = json.loads(stats_buf.getvalue())
                self.assertEqual(report["total_events"], 3)
                self.assertEqual(report["fail_events"], 1)
                self.assertEqual(report["pass_events"], 2)
                self.assertEqual(report["top_rules"][0]["code"], "BroadExcept")
                self.assertEqual(report["note"], HUMAN_DIAGNOSTIC_NOTE)

    def test_profile_b_monorepo_worktree_shares_common_gitdir_and_survives_worktree_remove(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            main_repo = base / "monorepo"
            wt_dir = base / "wt-backend"
            _init_git_repo(main_repo, branch="main")
            _write_config(
                main_repo,
                scan_dirs=["backend", "frontend/src"],
                strict_src_dirs=["backend"],
                friction_telemetry=True,
            )
            (main_repo / "backend").mkdir()
            (main_repo / "backend" / "svc.py").write_text("VAL = 1\n", encoding="utf-8")
            (main_repo / "frontend" / "src").mkdir(parents=True)
            (main_repo / "frontend" / "src" / "index.ts").write_text("export const x = 1;\n", encoding="utf-8")
            _git(main_repo, "add", ".")
            _git(main_repo, "commit", "-m", "monorepo base")
            _git(main_repo, "worktree", "add", "-b", "feat/backend-task", str(wt_dir), "main")

            with mock.patch.dict(os.environ, _clean_env({"RULE0_MODEL": "tier-b"}), clear=False):
                main_log_path = resolve_friction_log_path(main_repo)
                wt_log_path = resolve_friction_log_path(wt_dir)
                self.assertIsNotNone(wt_log_path)
                self.assertEqual(wt_log_path, main_log_path)
                assert wt_log_path is not None
                self.assertNotIn("worktrees", wt_log_path.parts)

                buf = io.StringIO()
                with redirect_stdout(buf):
                    self.assertEqual(guard.main(["--repo-root", str(main_repo), "--check", "--no-cache"]), 0)
                    self.assertEqual(guard.main(["--repo-root", str(wt_dir), "--check", "--no-cache"]), 0)
                self.assertTrue(wt_log_path.is_file())
                # Worktree working tree remains clean
                self.assertEqual(_git(wt_dir, "status", "--porcelain").stdout.strip(), "")

                # Remove the linked worktree; shared <common_gitdir>/rule0_friction.jsonl must survive
                _git(main_repo, "worktree", "remove", str(wt_dir))
                self.assertFalse(wt_dir.exists())
                self.assertTrue(wt_log_path.is_file())

                # `rule0 stats` from `main` sees events from both `main` and the removed worktree branch
                out_buf = io.StringIO()
                with redirect_stdout(out_buf):
                    rc_fr = cli.main(["stats", "--repo-root", str(main_repo), "--json"])
                self.assertEqual(rc_fr, 0)
                report = json.loads(out_buf.getvalue())
                self.assertEqual(report["total_events"], 2)
                self.assertEqual(report["total_branches"], 2)
                self.assertEqual(report["by_model"][0]["model"], "tier-b")
                logged_branches = {
                    json.loads(line)["branch"]
                    for line in wt_log_path.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                }
                self.assertEqual(logged_branches, {"main", "feat/backend-task"})

    def test_pre_tool_use_worktree_command_attributes_worktree_branch_not_main(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            main_repo = base / "monorepo"
            wt_dir = base / "wt-feature"
            _init_git_repo(main_repo, branch="main")
            _write_config(
                main_repo,
                scan_dirs=["backend"],
                strict_src_dirs=["backend"],
                friction_telemetry=True,
                friction_thrash_threshold=2,
            )
            (main_repo / "backend").mkdir()
            (main_repo / "backend" / "svc.py").write_text("VAL = 1\n", encoding="utf-8")
            _git(main_repo, "add", ".")
            _git(main_repo, "commit", "-m", "base")
            _git(main_repo, "worktree", "add", "-b", "feat/wt-hook", str(wt_dir), "main")

            # Introduce a Rule 0 violation inside the linked worktree only (`main` remains clean)
            (wt_dir / "backend" / "svc.py").write_text(
                "def f():\n    try:\n        return 1\n    except Exception:\n        return 0\n",
                encoding="utf-8",
            )
            main_cfg = load_config(main_repo)

            with mock.patch.dict(os.environ, _clean_env(), clear=False):
                # 1. PreToolUse invoked with repo_root=main_repo, Cwd=main_repo, but `git -C <wt_dir> commit`
                p_git_c = {
                    "hookEventName": "PreToolUse",
                    "cwd": str(main_repo),
                    "toolCall": {
                        "args": {"CommandLine": f"git -C {wt_dir} commit -m wip", "Cwd": str(main_repo)}
                    },
                }
                r1 = guard.handle_hook_payload(p_git_c, repo_root=main_repo, config=main_cfg)
                self.assertEqual(r1["decision"], "deny")

                # 2. PreToolUse PR integration guard block (`git push origin main`) from `Cwd=wt_dir`
                p_push = {
                    "hookEventName": "PreToolUse",
                    "cwd": str(main_repo),
                    "toolCall": {"args": {"CommandLine": "git push origin main", "Cwd": str(wt_dir)}},
                }
                r2 = guard.handle_hook_payload(p_push, repo_root=main_repo, config=main_cfg)
                self.assertEqual(r2["decision"], "deny")
                # Threshold=2 hit on branch 'feat/wt-hook'
                self.assertIn("[Rule0ThrashAdvisory]", r2["reason"])
                self.assertIn("feat/wt-hook", r2["reason"])

            log_path = resolve_friction_log_path(main_repo)
            assert log_path is not None and log_path.is_file()
            rows = [json.loads(ln) for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(rows), 2)
            self.assertTrue(all(r["branch"] == "feat/wt-hook" for r in rows), rows)


class TestFrictionReportingAndThrashAdvisory(unittest.TestCase):
    def test_report_metrics_since_filter_and_model_roi(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo, branch="feat/one")
            _write_config(repo, friction_telemetry=True, friction_thrash_threshold=4, friction_thrash_window_minutes=15)
            cfg = load_config(repo)
            now = datetime(2026, 6, 15, 12, 0, 0, tzinfo=timezone.utc)

            def emit(branch: str, minutes_ago: float, outcome: str, model: str, codes: dict[str, int]) -> None:
                ts = (now - timedelta(minutes=minutes_ago)).isoformat().replace("+00:00", "Z")
                with mock.patch.dict(os.environ, _clean_env({"RULE0_MODEL": model}), clear=False):
                    self.assertTrue(
                        record_friction_event(
                            repo,
                            source="pre_tool_use",
                            tool="guard",
                            outcome=outcome,
                            codes=codes,
                            branch=branch,
                            config=cfg,
                            ts=ts,
                        )
                    )

            # Old event outside --since 7
            emit("feat/old", 60 * 24 * 12, "block", "small-model", {"AutoDefault": 2})

            # Branch 1: first-try pass (0 retries)
            emit("feat/clean", 10, "pass", "big-model", {})

            # Branch 2: 3 repeat BroadExcept blocks then pass (3 retries, thrash loop!)
            emit("feat/thrash", 12, "block", "small-model", {"BroadExcept": 1})
            emit("feat/thrash", 9, "block", "small-model", {"BroadExcept": 1})
            emit("feat/thrash", 6, "block", "small-model", {"BroadExcept": 1})
            emit("feat/thrash", 3, "pass", "small-model", {})

            # Branch 3: 1 block then pass (1 retry, healthy guardrail)
            emit("feat/single-miss", 8, "block", "big-model", {"HardcodedPath": 1})
            emit("feat/single-miss", 4, "pass", "big-model", {})

            # Append a corrupt line to ensure resilience + counter tracking
            log_path = resolve_friction_log_path(repo)
            assert log_path is not None
            with log_path.open("a", encoding="utf-8") as fh:
                fh.write("{not valid json\n")

            report = build_friction_report(repo, since_days=7, thrash_repeat_threshold=3, window_minutes=15, now=now)
            self.assertEqual(report["skipped_corrupt_lines"], 1)
            self.assertEqual(report["total_events"], 7)
            self.assertEqual(report["pass_events"], 3)
            self.assertEqual(report["block_events"], 4)
            self.assertEqual(report["total_branches"], 3)
            self.assertAlmostEqual(report["first_try_pass_rate"], round(1 / 3, 4))
            self.assertAlmostEqual(report["avg_retries_to_green"], round((0 + 3 + 1) / 3, 2))
            self.assertEqual(report["top_rules"][0], {"code": "BroadExcept", "count": 3})
            self.assertEqual(report["top_rules"][1], {"code": "HardcodedPath", "count": 1})
            self.assertEqual(report["thrash_loop_count"], 1)
            self.assertEqual(report["thrash_branches"], ["feat/thrash"])
            self.assertEqual(report["thrash_loops"][0]["code"], "BroadExcept")

            models = {m["model"]: m for m in report["by_model"]}
            self.assertEqual(models["big-model"]["thrash_rate"], 0.0)
            self.assertEqual(models["small-model"]["thrash_rate"], 1.0)
            self.assertEqual(models["small-model"]["blocks"], 3)

            text = format_friction_report_text(report)
            self.assertIn("Human diagnostic only", text)
            self.assertIn("BroadExcept: 3", text)
            self.assertIn("feat/thrash", text)
            self.assertIn("small-model", text)
            self.assertIn("Skipped corrupt/invalid JSONL lines: 1", text)

            # All-history report includes old AutoDefault event
            all_report = build_friction_report(repo, since_days=None, now=now)
            self.assertEqual(all_report["total_events"], 8)
            codes_all = {row["code"]: row["count"] for row in all_report["top_rules"]}
            self.assertEqual(codes_all["AutoDefault"], 2)

    def test_thrash_advisory_fires_only_in_hooks_never_on_check_or_check_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo, branch="feat/hook-loop")
            _write_config(
                repo,
                scan_dirs=["src"],
                strict_src_dirs=["src"],
                friction_telemetry=True,
                friction_thrash_threshold=3,
                friction_thrash_window_minutes=15,
            )
            (repo / "src").mkdir()
            (repo / "src" / "bad.py").write_text(
                "def f():\n    try:\n        return 1\n    except Exception:\n        return 0\n",
                encoding="utf-8",
            )
            cfg = load_config(repo)

            with mock.patch.dict(os.environ, _clean_env(), clear=False):
                # First 2 PreToolUse blocks: no advisory yet
                payload = {
                    "hookEventName": "PreToolUse",
                    "cwd": str(repo),
                    "toolCall": {"args": {"CommandLine": "git commit -m test", "Cwd": str(repo)}},
                }
                r1 = guard.handle_hook_payload(payload, repo_root=repo, config=cfg)
                self.assertEqual(r1["decision"], "deny")
                self.assertNotIn("[Rule0ThrashAdvisory]", r1["reason"])

                r2 = guard.handle_hook_payload(payload, repo_root=repo, config=cfg)
                self.assertEqual(r2["decision"], "deny")
                self.assertNotIn("[Rule0ThrashAdvisory]", r2["reason"])

                # 3rd PreToolUse block hits threshold=3 -> advisory emitted!
                r3 = guard.handle_hook_payload(payload, repo_root=repo, config=cfg)
                self.assertEqual(r3["decision"], "deny")
                self.assertIn("[Rule0ThrashAdvisory]", r3["reason"])
                self.assertIn("decomposing", r3["reason"].lower())

                # Stop hook block also receives advisory when above threshold
                stop_payload = {
                    "hookEventName": "Stop",
                    "cwd": str(repo),
                    "fullyIdle": True,
                    "terminationReason": "NO_TOOL_CALL",
                }
                rs = guard.handle_hook_payload(stop_payload, repo_root=repo, config=cfg)
                self.assertEqual(rs["decision"], "continue")
                self.assertIn("[Rule0ThrashAdvisory]", rs["reason"])

                # DEC-003: --check and --check-diff NEVER emit [Rule0ThrashAdvisory]
                chk_buf = io.StringIO()
                with redirect_stdout(chk_buf):
                    rc_chk = guard.main(["--repo-root", str(repo), "--check", "--no-cache"])
                self.assertEqual(rc_chk, 1)
                self.assertNotIn("[Rule0ThrashAdvisory]", chk_buf.getvalue())

                diff_buf = io.StringIO()
                with redirect_stdout(diff_buf):
                    rc_diff = guard.main(["--repo-root", str(repo), "--check-diff"])
                self.assertIn(rc_diff, (0, 1))
                self.assertNotIn("[Rule0ThrashAdvisory]", diff_buf.getvalue())

    def test_sliding_window_expires_old_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo, branch="feat/window")
            _write_config(repo, friction_telemetry=True, friction_thrash_threshold=3, friction_thrash_window_minutes=10)
            cfg = load_config(repo)
            now = datetime(2026, 6, 15, 12, 0, 0, tzinfo=timezone.utc)
            for mins_ago in (30, 25, 2, 1):
                ts = (now - timedelta(minutes=mins_ago)).isoformat().replace("+00:00", "Z")
                record_friction_event(
                    repo,
                    source="stop",
                    tool="guard",
                    outcome="block",
                    codes={"BroadExcept": 1},
                    branch="feat/window",
                    config=cfg,
                    ts=ts,
                )
            # Only 2 blocks are inside the 10m window (< threshold=3)
            self.assertIsNone(check_thrash_advisory(repo, branch="feat/window", threshold=3, window_minutes=10, now=now))
            # One more recent block crosses threshold=3
            record_friction_event(
                repo,
                source="stop",
                tool="guard",
                outcome="block",
                codes={"BroadExcept": 1},
                branch="feat/window",
                config=cfg,
                ts=now.isoformat().replace("+00:00", "Z"),
            )
            adv = check_thrash_advisory(repo, branch="feat/window", threshold=3, window_minutes=10, now=now)
            self.assertIsNotNone(adv)
            assert adv is not None
            self.assertIn("[Rule0ThrashAdvisory]", adv)
            self.assertIn("3 blocks", adv)

    def test_since_cli_and_non_finite_guards_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo, branch="feat/since")
            _write_config(repo, friction_telemetry=True)

            # `--since` without `--friction-report` fails closed (both standalone and combined with `--check`)
            for bad_argv in (
                ["--repo-root", str(repo), "--since", "7"],
                ["--repo-root", str(repo), "--check", "--since", "7"],
            ):
                err_buf = io.StringIO()
                with redirect_stderr(err_buf):
                    rc = guard.main(bad_argv)
                self.assertEqual(rc, 2, bad_argv)
                self.assertIn("--since requires --friction-report", err_buf.getvalue())

            # Negative, NaN, and +/-Inf `--since` values fail closed in CLI and programmatic API
            for bad_since in ("-1", "nan", "inf", "-inf"):
                err_g = io.StringIO()
                with redirect_stderr(err_g):
                    self.assertEqual(
                        guard.main(["--repo-root", str(repo), "--friction-report", "--json", f"--since={bad_since}"]),
                        2,
                        bad_since,
                    )
                err_s = io.StringIO()
                with redirect_stderr(err_s):
                    self.assertEqual(
                        cli.main(["stats", "--repo-root", str(repo), "--json", f"--since={bad_since}"]),
                        2,
                        bad_since,
                    )
            for non_finite in (float("nan"), float("inf"), float("-inf"), -0.5):
                with self.assertRaises(ValueError):
                    build_friction_report(repo, since_days=non_finite)

    def test_review_pack_records_friction_event_and_unknown_tool_fails_closed(self) -> None:
        self.assertIn("review_pack", VALID_FRICTION_TOOLS)
        for profile_name, scan_dirs, strict_dirs, src_rel in (
            ("profile_a", ["src", "scripts"], ["src"], "src/app.py"),
            ("profile_b", ["backend", "frontend/src"], ["backend"], "backend/app.py"),
        ):
            with self.subTest(profile=profile_name), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                _init_git_repo(repo, branch="main")
                _write_config(
                    repo,
                    scan_dirs=scan_dirs,
                    strict_src_dirs=strict_dirs,
                    friction_telemetry=True,
                )
                src_path = repo / src_rel
                src_path.parent.mkdir(parents=True, exist_ok=True)
                src_path.write_text("def value() -> int:\n    return 1\n", encoding="utf-8")
                _git(repo, "add", "-A")
                _git(repo, "commit", "-m", "base")
                _git(repo, "checkout", "-b", f"feat/{profile_name}-rp")
                src_path.write_text("def value() -> int:\n    return 2\n", encoding="utf-8")
                _git(repo, "add", "-A")
                _git(repo, "commit", "-m", "update value")

                cfg = load_config(repo)
                with mock.patch.dict(os.environ, _clean_env(), clear=False):
                    out_buf = io.StringIO()
                    err_buf = io.StringIO()
                    with redirect_stdout(out_buf), redirect_stderr(err_buf):
                        rc = review_pack.main(["--repo-root", str(repo), "--base-ref", "main", "--json"])
                    self.assertEqual(rc, 0, err_buf.getvalue())
                    receipt = json.loads(out_buf.getvalue())
                    self.assertIn("receipt_sha256", receipt)

                    log_path = resolve_friction_log_path(repo)
                    self.assertIsNotNone(log_path)
                    assert log_path is not None
                    lines = [json.loads(ln) for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
                    self.assertEqual(len(lines), 1)
                    self.assertEqual(lines[0]["tool"], "review_pack")
                    self.assertEqual(lines[0]["outcome"], "pass")

                    stats_buf = io.StringIO()
                    with redirect_stdout(stats_buf):
                        self.assertEqual(cli.main(["stats", "--repo-root", str(repo), "--json"]), 0)
                    report = json.loads(stats_buf.getvalue())
                    self.assertEqual(report["total_events"], 1)
                    self.assertEqual(report["pass_events"], 1)
                    self.assertIn("Events: 1 total", format_friction_report_text(report))

                    # Fail-closed: unknown friction tool names are still rejected.
                    with self.assertRaises(ValueError):
                        record_friction_event(
                            repo,
                            source="manual",
                            tool="unknown_tool",
                            outcome="pass",
                            config=cfg,
                        )

    def test_rule0_core_never_imports_extracted_sdid_modules(self) -> None:
        forbidden = ("sdid", "rule0.spec", "rule0._spec_", "rule0.ledger", "rule0.split_audit")
        for sf in sorted((REPO_ROOT / "rule0").glob("*.py")):
            tree = ast.parse(sf.read_text(encoding="utf-8"), filename=str(sf))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertFalse(
                            alias.name == "sdid" or alias.name.startswith(forbidden),
                            f"{sf} imports forbidden extracted module {alias.name}",
                        )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertFalse(
                        node.module == "sdid" or node.module.startswith(forbidden),
                        f"{sf} imports from forbidden extracted module {node.module}",
                    )

    def test_managed_and_portable_git_hooks_export_friction_source(self) -> None:
        pre_commit_portable = (REPO_ROOT / "enforcement" / "git-hooks" / "pre-commit").read_text(encoding="utf-8")
        pre_push_portable = (REPO_ROOT / "enforcement" / "git-hooks" / "pre-push").read_text(encoding="utf-8")
        self.assertIn('export RULE0_FRICTION_SOURCE="${RULE0_FRICTION_SOURCE:-pre_commit}"', pre_commit_portable)
        self.assertIn('export RULE0_FRICTION_SOURCE="${RULE0_FRICTION_SOURCE:-pre_push}"', pre_push_portable)

        if os.name == "nt":
            return

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            _init_git_repo(repo, branch="feat/friction-hook-source")
            _write_config(repo, friction_telemetry=True)
            (repo / "src").mkdir()
            (repo / "src" / "clean.py").write_text("VALUE = 1\n", encoding="utf-8")
            _git(repo, "add", ".")

            written = cli._write_managed_hooks(repo / ".git" / "hooks", only_existing_managed=False)
            self.assertEqual(written, ["pre-commit", "pre-push"])

            # Stub .venv/bin/rule0 to invoke this repo's rule0.cli directly so the hook executes end-to-end
            venv_rule0 = repo / ".venv" / "bin" / "rule0"
            venv_rule0.parent.mkdir(parents=True)
            venv_rule0.write_text(
                f"#!/bin/sh\nPYTHONPATH={REPO_ROOT} exec {sys.executable} -m rule0.cli \"$@\"\n",
                encoding="utf-8",
            )
            venv_rule0.chmod(0o755)

            clean_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": os.environ.get("HOME", str(repo)),
            }
            pc = subprocess.run(
                [str(repo / ".git" / "hooks" / "pre-commit")],
                cwd=repo,
                env=clean_env,
                capture_output=True,
                text=True,
                check=False,
                timeout=15.0,
            )
            self.assertEqual(pc.returncode, 0, pc.stderr + pc.stdout)

            pp = subprocess.run(
                [str(repo / ".git" / "hooks" / "pre-push")],
                cwd=repo,
                input="",
                env=clean_env,
                capture_output=True,
                text=True,
                check=False,
                timeout=15.0,
            )
            self.assertEqual(pp.returncode, 0, pp.stderr + pp.stdout)

            log_path = resolve_friction_log_path(repo)
            self.assertIsNotNone(log_path)
            assert log_path is not None
            entries = [json.loads(ln) for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            sources = {e["source"] for e in entries}
            self.assertIn("pre_commit", sources)
            self.assertIn("pre_push", sources)
            self.assertNotIn("manual", sources)

    def test_disable_telemetry_env_suppresses_friction_and_hook_blocks(self) -> None:
        from rule0._guard_friction import record_hook_block

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            _init_git_repo(repo, branch="feat/no-telemetry")
            _write_config(repo, friction_telemetry=True)
            cfg = load_config(repo)
            log_path = resolve_friction_log_path(repo)
            self.assertIsNotNone(log_path)
            assert log_path is not None

            with mock.patch.dict(
                os.environ,
                _clean_env({"RULE0_FRICTION_TELEMETRY": "1", "RULE0_DISABLE_TELEMETRY": "1"}),
                clear=False,
            ):
                wrote = record_friction_event(
                    repo,
                    source="manual",
                    tool="guard",
                    outcome="fail",
                    messages=["[BroadExcept] blocked"],
                    config=cfg,
                )
                self.assertFalse(wrote)
                reason = record_hook_block(
                    repo,
                    source="pre_tool_use",
                    reason="[Rule 0 AST Gate] blocked",
                    config=cfg,
                )
                self.assertEqual(reason, "[Rule 0 AST Gate] blocked")
                self.assertFalse(log_path.exists())

    def test_test_audit_logs_advisory_outcome_when_non_blocking_budget_warnings_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            _init_git_repo(repo, branch="feat/advisory-budget")
            _write_config(repo, friction_telemetry=True)
            junit = repo / "junit.xml"
            junit.write_text(
                '<?xml version="1.0" encoding="utf-8"?>'
                '<testsuite name="pytest" tests="1" failures="0" errors="0" skipped="0" time="12.5">'
                '<testcase classname="tests.test_slow" name="test_heavy" time="12.5"/>'
                "</testsuite>\n",
                encoding="utf-8",
            )
            log_path = resolve_friction_log_path(repo)
            self.assertIsNotNone(log_path)
            assert log_path is not None

            with mock.patch.dict(os.environ, _clean_env(), clear=False):
                out_buf = io.StringIO()
                with redirect_stdout(out_buf):
                    rc = test_audit.main(
                        [
                            "--repo-root",
                            str(repo),
                            "--junit-xml",
                            str(junit),
                            "--max-test-s",
                            "1.0",
                        ]
                    )
            # Non-blocking budget exceedance exits 0, but records outcome="advisory" (not "pass")
            self.assertEqual(rc, 0)
            entries = [json.loads(ln) for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["tool"], "test_audit")
            self.assertEqual(entries[0]["outcome"], "advisory")
            self.assertIn("TestCaseBudgetExceeded", entries[0]["codes"])

    def test_record_cold_audit_friction_source_and_scorecard_counting(self) -> None:
        self.assertIn("cold_audit", VALID_FRICTION_SOURCES)
        self.assertIn("cold_audit", VALID_FRICTION_TOOLS)
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            _init_git_repo(repo, branch="main")
            _write_config(repo, friction_telemetry=True)
            (repo / "src").mkdir()
            (repo / "src" / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
            _git(repo, "add", "-A")
            _git(repo, "commit", "-m", "base")
            _git(repo, "checkout", "-b", "feat/cold-audit-369")
            (repo / "src" / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
            _git(repo, "add", "-A")
            _git(repo, "commit", "-m", "feat: update value")

            att_pass = repo / ".git" / "cold_audit_pass.json"
            att_fail = repo / ".git" / "cold_audit_fail.json"
            with mock.patch.dict(os.environ, _clean_env(), clear=False):
                # Positive: 0 findings exits 0 and writes valid cold_audit pass event
                out_pass = io.StringIO()
                err_pass = io.StringIO()
                with redirect_stdout(out_pass), redirect_stderr(err_pass):
                    rc_pass = review_pack.main(
                        [
                            "--repo-root",
                            str(repo),
                            "--base-ref",
                            "main",
                            "--record-cold-audit",
                            str(att_pass),
                            "--p0-findings",
                            "0",
                            "--p1-findings",
                            "0",
                            "--json",
                        ]
                    )
                self.assertEqual(rc_pass, 0, f"stdout={out_pass.getvalue()} stderr={err_pass.getvalue()}")
                pass_payload = json.loads(out_pass.getvalue())
                self.assertTrue(pass_payload["ok"])
                self.assertTrue(att_pass.is_file())

                # Findings > 0: seals attestation, logs fail event with ColdAuditP0/P1, exits 1 (not ValueError)
                out_fail = io.StringIO()
                err_fail = io.StringIO()
                with redirect_stdout(out_fail), redirect_stderr(err_fail):
                    rc_fail = review_pack.main(
                        [
                            "--repo-root",
                            str(repo),
                            "--base-ref",
                            "main",
                            "--record-cold-audit",
                            str(att_fail),
                            "--p0-findings",
                            "1",
                            "--p1-findings",
                            "2",
                            "--json",
                        ]
                    )
                self.assertEqual(rc_fail, 1)
                fail_payload = json.loads(out_fail.getvalue())
                self.assertTrue(fail_payload["ok"])
                self.assertNotIn("error", fail_payload)
                self.assertTrue(att_fail.is_file())

                log_path = resolve_friction_log_path(repo)
                self.assertIsNotNone(log_path)
                assert log_path is not None
                entries = [json.loads(ln) for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
                self.assertEqual(len(entries), 2)
                self.assertEqual(entries[0]["source"], "cold_audit")
                self.assertEqual(entries[0]["tool"], "cold_audit")
                self.assertEqual(entries[0]["outcome"], "pass")
                self.assertEqual(entries[0]["codes"], {})
                self.assertEqual(entries[1]["source"], "cold_audit")
                self.assertEqual(entries[1]["tool"], "cold_audit")
                self.assertEqual(entries[1]["outcome"], "fail")
                self.assertEqual(entries[1]["codes"], {"ColdAuditP0": 1, "ColdAuditP1": 2})

                f_report = build_friction_report(repo)
                self.assertEqual(f_report["stage_breakdown"]["s3_cold_audit_catches"], 1)

                sc_report = scorecard.build_scorecard(repo, window_days=30, offline=True, plugins=())
                self.assertEqual(sc_report["fault_slippage"]["s3_breakdown"]["cold_audit_catches"], 1)
                self.assertGreaterEqual(sc_report["fault_slippage"]["s3_pre_main_catches"], 1)

                # Negative: invalid source and invalid tool remain rejected fail-closed
                cfg = load_config(repo)
                with self.assertRaises(ValueError):
                    record_friction_event(repo, source="not_a_source", tool="cold_audit", outcome="pass", config=cfg)
                with self.assertRaises(ValueError):
                    record_friction_event(repo, source="cold_audit", tool="not_a_tool", outcome="pass", config=cfg)


if __name__ == "__main__":
    unittest.main()
