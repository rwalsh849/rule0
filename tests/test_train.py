"""Unit tests for rule0.train config-driven rolling integration sweep."""

from __future__ import annotations

from contextlib import redirect_stderr
import io
import json
from pathlib import Path
import tempfile
import unittest

from rule0.config import load_config
from rule0.train import CommandResult, TrainSweepError, build_parser, run_sweep


class TestTrainSweep(unittest.TestCase):
    def test_rejects_main_base_and_mark_integrated_without_push(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(TrainSweepError):
                run_sweep(prs=[10], base="main", repo_dir=Path(td))
            with self.assertRaises(TrainSweepError):
                run_sweep(prs=[10], base="integrate/train", mark_integrated=[5], push=False, repo_dir=Path(td))

    def test_dry_run_and_dirty_tree_fail_closed(self) -> None:
        def dirty_runner(cmd, cwd, env):
            if cmd[:2] == ["git", "status"]:
                return CommandResult(0, stdout=" M src/foo.py\n")
            return CommandResult(0)

        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(TrainSweepError) as ctx:
                run_sweep(prs=[12], base="integrate/train", repo_dir=Path(td), runner=dirty_runner)
            self.assertIn("dirty", str(ctx.exception).lower())

        def clean_runner(cmd, cwd, env):
            if cmd[:2] == ["git", "status"]:
                return CommandResult(0, stdout="")
            if cmd[:3] == ["git", "rev-parse", "--verify"] and cmd[3] == "origin/integrate/train":
                return CommandResult(0, stdout="abc1234\n")
            if cmd[:3] == ["git", "rev-list", "--count"]:
                return CommandResult(0, stdout="0\n")
            if cmd[:2] == ["git", "show-ref"]:
                return CommandResult(1)
            if cmd[:2] == ["git", "log"]:
                return CommandResult(0, stdout="Merge PR #1 into integrate/train\n")
            return CommandResult(0)

        with tempfile.TemporaryDirectory() as td:
            res = run_sweep(prs=[12, 13], base="integrate/train", dry_run=True, drift_cap_prs=3, repo_dir=Path(td), runner=clean_runner)
            self.assertEqual(res["status"], "dry_run")
            self.assertEqual(res["prs_ahead_of_main"], 3)
            self.assertTrue(res["drift_cap_reached"])

    def test_full_sweep_rolls_back_on_rule0_failure(self) -> None:
        calls = []

        def runner(cmd, cwd, env):
            calls.append(list(cmd))
            if cmd[:2] == ["git", "status"]:
                return CommandResult(0, stdout="")
            if cmd[:3] == ["git", "rev-parse", "--verify"] and cmd[3] == "origin/integrate/train":
                return CommandResult(0, stdout="base111\n")
            if cmd[:3] == ["git", "rev-list", "--count"]:
                return CommandResult(0, stdout="0\n")
            if cmd[:2] == ["git", "show-ref"]:
                return CommandResult(1)
            if cmd[:2] == ["git", "log"]:
                return CommandResult(0, stdout="")
            if cmd[:2] == ["git", "rev-parse"] and cmd[2] == "HEAD":
                return CommandResult(0, stdout="merged222\n")
            if any("guard.py" in str(x) for x in cmd):
                return CommandResult(1, stdout="VIOLATION: bad except\n")
            return CommandResult(0)

        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(TrainSweepError) as ctx:
                run_sweep(prs=[42], base="integrate/train", skip_retarget=True, repo_dir=Path(td), runner=runner)
            self.assertEqual(ctx.exception.details["rolled_back_to"], "base111")
            self.assertTrue(any(c == ["git", "reset", "--hard", "base111"] for c in calls))

    def test_alphanumeric_mark_integrated_custom_test_command_and_no_legacy_shim(self) -> None:
        parser = build_parser()
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parser.parse_args(["--prs", "1", "--skip-full-t0"])

        parsed = parser.parse_args(["--prs", "1", "--mark-integrated", "ENG-142", "LOCAL-7", "--push"])
        self.assertEqual(parsed.mark_integrated, ["ENG-142", "LOCAL-7"])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "train": {
                            "test_command": ["npm", "test"],
                            "extra_validation_commands": [["npm", "run", "lint"]],
                        },
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_config(root, require_config=True)
            for bad_id in ("", "0", "-5"):
                with self.assertRaises(TrainSweepError):
                    run_sweep(prs=[1], base="integrate/train", mark_integrated=[bad_id], push=True, repo_dir=root, config=cfg)

            calls: list[list[str]] = []

            def runner(cmd, cwd, env):
                calls.append(list(cmd))
                if cmd[:2] == ["git", "status"]:
                    return CommandResult(0, stdout="")
                if cmd[:3] == ["git", "symbolic-ref", "--short"]:
                    return CommandResult(0, stdout="origin/main\n")
                if cmd[:3] == ["git", "rev-parse", "--verify"] and cmd[3] == "origin/integrate/train":
                    return CommandResult(0, stdout="base111\n")
                if cmd[:3] == ["git", "rev-list", "--count"]:
                    return CommandResult(0, stdout="0\n")
                if cmd[:2] == ["git", "show-ref"]:
                    return CommandResult(1)
                if cmd[:2] == ["git", "log"]:
                    return CommandResult(0, stdout="")
                if cmd[:2] == ["git", "rev-parse"] and cmd[2] == "HEAD":
                    return CommandResult(0, stdout="merged222\n")
                if "mark-integrated" in cmd:
                    return CommandResult(
                        0,
                        stdout=json.dumps(
                            {
                                "issues": [{"number": "ENG-142"}, {"number": "LOCAL-7"}],
                                "newly_unblocked_on_train": [{"number": "ENG-143", "title": "Next"}],
                            }
                        ),
                    )
                return CommandResult(0, stdout="ok")

            res = run_sweep(
                prs=[42],
                base="integrate/train",
                mark_integrated=["ENG-142", "LOCAL-7"],
                push=True,
                skip_retarget=True,
                repo_dir=root,
                config=cfg,
                runner=runner,
            )
            self.assertEqual(res["marked_issues"], ["ENG-142", "LOCAL-7"])
            self.assertEqual(res["unlocked_issues"], [{"number": "ENG-143", "title": "Next"}])
            self.assertTrue(any(c == ["npm", "run", "lint"] for c in calls))
            self.assertTrue(any(c == ["npm", "test"] for c in calls))
            self.assertFalse(any("pytest" in str(x) for c in calls for x in c))


if __name__ == "__main__":
    unittest.main()
