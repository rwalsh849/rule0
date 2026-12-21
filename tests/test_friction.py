"""Profile A & B tests for DEC-010 opt-in local friction telemetry & thrash advisory."""

from __future__ import annotations

import ast
from contextlib import redirect_stdout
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

from rule0 import cli, guard, spec, test_audit
from rule0._guard_friction import (
    HUMAN_DIAGNOSTIC_NOTE,
    build_friction_report,
    check_thrash_advisory,
    format_friction_report_text,
)
from rule0.config import (
    ConfigError,
    FRICTION_LOG_FILENAME,
    ProjectConfig,
    Rule0Config,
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

    def test_profile_b_monorepo_worktree_writes_to_worktree_gitdir(self) -> None:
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
                log_path = resolve_friction_log_path(wt_dir)
                self.assertIsNotNone(log_path)
                assert log_path is not None
                self.assertIn("worktrees", str(log_path))
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = guard.main(["--repo-root", str(wt_dir), "--check", "--no-cache"])
                self.assertEqual(rc, 0)
                self.assertTrue(log_path.is_file())
                # Worktree working tree remains clean
                self.assertEqual(_git(wt_dir, "status", "--porcelain").stdout.strip(), "")
                # Report reads the same worktree gitdir log via guard --friction-report
                out_buf = io.StringIO()
                with redirect_stdout(out_buf):
                    rc_fr = guard.main(["--repo-root", str(wt_dir), "--friction-report", "--json"])
                self.assertEqual(rc_fr, 0)
                report = json.loads(out_buf.getvalue())
                self.assertEqual(report["total_events"], 1)
                self.assertEqual(report["by_model"][0]["model"], "tier-b")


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

    def test_spec_engine_never_imports_guard_engine(self) -> None:
        spec_files = [REPO_ROOT / "rule0" / "spec.py", *sorted((REPO_ROOT / "rule0").glob("_spec_*.py"))]
        for sf in spec_files:
            tree = ast.parse(sf.read_text(encoding="utf-8"), filename=str(sf))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertFalse(
                            alias.name.startswith(("rule0.guard", "rule0._guard", "rule0.test_audit")),
                            f"{sf} imports forbidden guard module {alias.name}",
                        )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertFalse(
                        node.module.startswith(("rule0.guard", "rule0._guard", "rule0.test_audit")),
                        f"{sf} imports from forbidden guard module {node.module}",
                    )


if __name__ == "__main__":
    unittest.main()
