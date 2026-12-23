"""Unit tests for rule0.train config-driven rolling integration sweep."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from rule0.config import load_config
from tests._sdid_test_helper import require_sdid
from rule0.train import (
    CommandResult,
    TrainSweepError,
    build_parser,
    default_command_runner,
    discover_promotion_issue_references,
    extract_issue_references,
    main as train_main,
    promote_main,
    run_promotion_sdid_gate,
    run_sweep,
)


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
            self.assertFalse(any(c[:2] == ["git", "submodule"] for c in calls))

    def test_submodule_sync_after_no_ff_merge_and_fail_closed_rollback(self) -> None:
        sub_cmd = ["git", "submodule", "update", "--init", "--recursive"]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".gitmodules").write_text(
                '[submodule ".rule0"]\n\tpath = .rule0\n\turl = https://example.com/rule0.git\n',
                encoding="utf-8",
            )

            calls: list[list[str]] = []

            def make_runner(*, origin_ahead: int = 0, fail_on_submodule_call: int = 0, fail_reset: bool = False):
                sub_seen = 0

                def _runner(cmd, cwd, env):
                    nonlocal sub_seen
                    cmd_list = list(cmd)
                    calls.append(cmd_list)
                    if cmd_list[:2] == ["git", "status"]:
                        return CommandResult(0, stdout="")
                    if cmd_list[:3] == ["git", "symbolic-ref", "--short"]:
                        return CommandResult(0, stdout="origin/main\n")
                    if cmd_list[:3] == ["git", "rev-parse", "--verify"] and cmd_list[3] == "origin/integrate/train":
                        return CommandResult(0, stdout="base111\n")
                    if cmd_list[:3] == ["git", "rev-list", "--count"]:
                        if cmd_list[3] == "origin/integrate/train..origin/main":
                            return CommandResult(0, stdout=f"{origin_ahead}\n")
                        return CommandResult(0, stdout="0\n")
                    if cmd_list[:2] == ["git", "show-ref"]:
                        return CommandResult(1)
                    if cmd_list[:2] == ["git", "log"]:
                        return CommandResult(0, stdout="")
                    if cmd_list[:2] == ["git", "rev-parse"] and cmd_list[2] == "HEAD":
                        return CommandResult(0, stdout="merged222\n")
                    if fail_reset and cmd_list[:3] == ["git", "reset", "--hard"]:
                        return CommandResult(1, stderr="fatal: reset failed\n")
                    if cmd_list == sub_cmd:
                        sub_seen += 1
                        if fail_on_submodule_call and sub_seen == fail_on_submodule_call:
                            return CommandResult(1, stderr="fatal: Unable to checkout submodule '.rule0'\n")
                    return CommandResult(0, stdout="ok")

                return _runner

            # 1. PR --no-ff merge with .gitmodules runs git submodule update before guard.py and git push
            res = run_sweep(
                prs=[42],
                base="integrate/train",
                push=True,
                skip_retarget=True,
                skip_full_tests=True,
                repo_dir=root,
                runner=make_runner(),
            )
            self.assertEqual(res["status"], "swept")
            merge_idx = calls.index(["git", "merge", "--no-ff", "pr-42", "-m", "Merge PR #42 into integrate/train"])
            sub_idx = calls.index(sub_cmd)
            guard_idx = next(i for i, c in enumerate(calls) if any("guard.py" in str(x) for x in c))
            push_idx = calls.index(["git", "push", "origin", "integrate/train"])
            self.assertLess(merge_idx, sub_idx)
            self.assertLess(sub_idx, guard_idx)
            self.assertLess(guard_idx, push_idx)

            # 2. Mid-sprint --merge-main sync also updates submodules after merging origin/main
            calls.clear()
            res_mm = run_sweep(
                prs=[42],
                base="integrate/train",
                merge_main=True,
                skip_retarget=True,
                skip_full_tests=True,
                repo_dir=root,
                runner=make_runner(origin_ahead=1),
            )
            self.assertEqual(res_mm["status"], "swept")
            self.assertEqual(sum(1 for c in calls if c == sub_cmd), 2)

            # 3. Failing git submodule update after PR merge rolls back fail-closed before guard.py or push
            calls.clear()
            with self.assertRaises(TrainSweepError) as ctx_pr:
                run_sweep(
                    prs=[42],
                    base="integrate/train",
                    push=True,
                    skip_retarget=True,
                    skip_full_tests=True,
                    repo_dir=root,
                    runner=make_runner(fail_on_submodule_call=1),
                )
            self.assertEqual(ctx_pr.exception.details["stage"], "submodule_sync")
            self.assertEqual(ctx_pr.exception.details["failed_pr"], 42)
            self.assertEqual(ctx_pr.exception.details["merged_prs_before_failure"], [42])
            self.assertEqual(ctx_pr.exception.details["rolled_back_to"], "base111")
            self.assertIn(["git", "reset", "--hard", "base111"], calls)
            self.assertEqual(sum(1 for c in calls if c == sub_cmd), 2)
            self.assertFalse(any("guard.py" in str(x) for c in calls for x in c))
            self.assertNotIn(["git", "push", "origin", "integrate/train"], calls)

            # 4. Failing git submodule update after --merge-main rolls back fail-closed (and surfaces None if reset fails)
            calls.clear()
            with self.assertRaises(TrainSweepError) as ctx_mm:
                run_sweep(
                    prs=[42],
                    base="integrate/train",
                    merge_main=True,
                    skip_retarget=True,
                    skip_full_tests=True,
                    repo_dir=root,
                    runner=make_runner(origin_ahead=1, fail_on_submodule_call=1),
                )
            self.assertEqual(ctx_mm.exception.details["stage"], "submodule_sync")
            self.assertEqual(ctx_mm.exception.details["synced_ref"], "origin/main")
            self.assertEqual(ctx_mm.exception.details["rolled_back_to"], "base111")
            self.assertIn(["git", "reset", "--hard", "base111"], calls)
            self.assertNotIn(["git", "merge", "--no-ff", "pr-42", "-m", "Merge PR #42 into integrate/train"], calls)

            calls.clear()
            with self.assertRaises(TrainSweepError) as ctx_mm_fail_reset:
                run_sweep(
                    prs=[42],
                    base="integrate/train",
                    merge_main=True,
                    skip_retarget=True,
                    skip_full_tests=True,
                    repo_dir=root,
                    runner=make_runner(origin_ahead=1, fail_on_submodule_call=1, fail_reset=True),
                )
            self.assertIsNone(ctx_mm_fail_reset.exception.details["rolled_back_to"])
            self.assertEqual(sum(1 for c in calls if c == sub_cmd), 1)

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

    def test_custom_pr_refspec_template_and_default_branch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "train": {
                            "pr_refspec_template": "merge-requests/{pr}/head",
                            "test_command": ["echo", "ok"],
                        },
                        "worktree": {"default_branch": "develop"},
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_config(root, require_config=True)
            calls: list[list[str]] = []

            def runner(cmd, cwd, env):
                calls.append(list(cmd))
                if cmd[:2] == ["git", "status"]:
                    return CommandResult(0, stdout="")
                if cmd[:3] == ["git", "symbolic-ref", "--short"]:
                    return CommandResult(1, stdout="")
                if cmd[:3] == ["git", "rev-parse", "--verify"] and cmd[3] == "origin/develop":
                    return CommandResult(0, stdout="dev000\n")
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
                return CommandResult(0, stdout="ok")

            res = run_sweep(
                prs=[17],
                base="integrate/train",
                push=False,
                skip_retarget=True,
                repo_dir=root,
                config=cfg,
                runner=runner,
            )
            self.assertEqual(res["merged_prs"], [17])
            self.assertIn(["git", "fetch", "origin", "merge-requests/17/head:pr-17"], calls)
            self.assertTrue(any(c[:4] == ["git", "rev-parse", "--verify", "origin/develop"] for c in calls))

            # Custom default_branch sync merge must NOT count toward drift_cap_prs, and sweeping onto it must fail
            from rule0.train import _count_prs_ahead_of_main, _validate_inputs

            def log_runner(cmd, cwd, env):
                return CommandResult(
                    0,
                    stdout="Merge origin/trunk into integrate/train\nMerge PR #42 into integrate/train\n",
                )

            self.assertEqual(_count_prs_ahead_of_main(log_runner, root, "HEAD", "origin/trunk"), 1)
            with self.assertRaises(TrainSweepError):
                _validate_inputs(
                    [1],
                    "trunk",
                    0,
                    5,
                    [],
                    push=False,
                    dry_run=True,
                    default_branch="trunk",
                )

    def test_emitted_queue_and_guard_argv_parse_against_real_cli_parsers(self) -> None:
        from rule0.guard import build_parser as build_guard_parser
        from rule0.queue import build_parser as build_queue_parser

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            cfg_path = root / ".agents" / "rule0.json"
            cfg_path.write_text(json.dumps({"schema_version": "1.0"}), encoding="utf-8")
            cfg = load_config(root, config_path=cfg_path, require_config=True)

            captured_cmds: list[list[str]] = []

            def runner(cmd, cwd, env):
                captured_cmds.append(list(cmd))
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
                if any("queue.py" in str(x) for x in cmd) and "mark-integrated" in cmd:
                    return CommandResult(0, stdout=json.dumps({"issues": [{"number": 9}], "newly_unblocked_on_train": []}))
                return CommandResult(0, stdout="ok")

            res = run_sweep(
                prs=[12],
                base="integrate/train",
                mark_integrated=["9"],
                push=True,
                repo_dir=root,
                config=cfg,
                runner=runner,
            )
            self.assertEqual(res["status"], "swept")

            q_parser = build_queue_parser()
            g_parser = build_guard_parser()
            queue_cmds = [c for c in captured_cmds if len(c) >= 2 and Path(str(c[1])).name == "queue.py"]
            guard_cmds = [c for c in captured_cmds if len(c) >= 2 and Path(str(c[1])).name == "guard.py"]
            self.assertEqual(len(queue_cmds), 2, queue_cmds)
            self.assertTrue(guard_cmds, captured_cmds)

            for qcmd in queue_cmds:
                parsed = q_parser.parse_args(qcmd[2:])
                self.assertEqual(parsed.config, str(cfg_path.resolve()))
            for gcmd in guard_cmds:
                g_parser.parse_args(gcmd[2:])

    def test_missing_configured_queue_script_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            cfg_path = root / ".agents" / "rule0.json"
            cfg_path.write_text(
                json.dumps({"schema_version": "1.0", "train": {"queue_script": "scripts/missing_queue.py"}}),
                encoding="utf-8",
            )
            cfg = load_config(root, config_path=cfg_path, require_config=True)

            def runner(cmd, cwd, env):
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
                return CommandResult(0, stdout="ok")

            # 1. Fails closed during retarget-pr
            with self.assertRaisesRegex(TrainSweepError, "queue_script not found"):
                run_sweep(prs=[1], base="integrate/train", push=False, repo_dir=root, config=cfg, runner=runner)

            # 2. Fails closed during mark-integrated even when skip_retarget=True
            with self.assertRaisesRegex(TrainSweepError, "queue_script not found"):
                run_sweep(
                    prs=[1],
                    base="integrate/train",
                    mark_integrated=["5"],
                    push=True,
                    skip_retarget=True,
                    repo_dir=root,
                    config=cfg,
                    runner=runner,
                )

    def test_promotion_sdid_gate_argv_seam_rollback_and_cli_validation(self) -> None:
        require_sdid(self)
        from sdid.spec import build_parser as build_spec_parser

        # Parser validation: --check-promotion-gate works without --prs; --check-api-drift and --base-ref require --check-promotion-gate
        t_parser = build_parser()
        parsed_gate = t_parser.parse_args(
            ["--check-promotion-gate", "--check-api-drift", "--fail-on-unacked-accepted-amendment", "--base-ref", "origin/main"]
        )
        self.assertTrue(parsed_gate.check_promotion_gate)
        self.assertTrue(parsed_gate.check_api_drift)
        self.assertTrue(parsed_gate.fail_on_unacked_accepted_amendment)
        self.assertEqual(parsed_gate.base_ref, "origin/main")
        self.assertIsNone(parsed_gate.prs)

        for bad_argv in (
            ["--prs", "1", "--merge-main", "--check-api-drift"],
            ["--prs", "1", "--merge-main", "--fail-on-unacked-accepted-amendment"],
            ["--prs", "1", "--merge-main", "--base-ref", "origin/main"],
            ["--prs", "1", "--base-ref", "origin/main"],
        ):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
                train_main(bad_argv)
            self.assertEqual(cm.exception.code, 2)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            cfg_path = root / ".agents" / "rule0.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "train": {"test_command": ["echo", "ok"]},
                        "spec": {
                            "spec_dir": "spec",
                            "pending_dir": "spec/pending",
                            "enforce_promotion_sdid_gate": True,
                            "enforce_declared_depends_on": True,
                            "enforce_unique_module_ownership": True,
                            "enforce_polyglot_roots": True,
                        },
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_config(root, config_path=cfg_path, require_config=True)

            captured: list[list[str]] = []

            def ok_runner(cmd, cwd, env):
                captured.append(list(cmd))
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
                if len(cmd) >= 2 and Path(str(cmd[1])).name == "spec.py" and "--json" in cmd:
                    return CommandResult(
                        0,
                        stdout=json.dumps(
                            {
                                "ok": True,
                                "check_accepted_amendments": {
                                    "ok": True,
                                    "errors": [],
                                    "amended_accepted_specs": [],
                                    "conformance_promotions": [],
                                },
                            }
                        ),
                    )
                return CommandResult(0, stdout="ok")

            # 1. Mid-sprint --merge-main with enforce_promotion_sdid_gate=True does NOT run promotion gate (--fail-on-pending-fragments)
            mid_res = run_sweep(
                prs=[95],
                base="integrate/train",
                merge_main=True,
                skip_retarget=True,
                repo_dir=root,
                config=cfg,
                runner=ok_runner,
            )
            self.assertEqual(mid_res["status"], "swept")
            self.assertIsNone(mid_res["promotion_sdid_gate"])
            self.assertTrue(mid_res["promotion_sdid_gate_required"])
            mid_spec_cmds = [c for c in captured if len(c) >= 2 and Path(str(c[1])).name == "spec.py"]
            self.assertEqual(len(mid_spec_cmds), 1, captured)
            mid_parsed = build_spec_parser().parse_args(mid_spec_cmds[0][2:])
            self.assertTrue(mid_parsed.check_pending_fragments)
            self.assertFalse(mid_parsed.fail_on_pending_fragments)

            # 2. Explicit --check-promotion-gate emits full spec.py promotion gate argv
            captured.clear()
            res = run_sweep(
                prs=[95],
                base="integrate/train",
                check_promotion_gate=True,
                check_api_drift=True,
                fail_on_unacked_accepted_amendment=True,
                skip_retarget=True,
                repo_dir=root,
                config=cfg,
                runner=ok_runner,
            )
            self.assertEqual(res["status"], "swept")
            self.assertTrue(res["promotion_sdid_gate"]["promotion_sdid_ok"])
            self.assertEqual(res["promotion_sdid_gate"]["amended_accepted_specs"], [])
            self.assertFalse(res["promotion_sdid_gate_required"])
            spec_cmds = [c for c in captured if len(c) >= 2 and Path(str(c[1])).name == "spec.py"]
            self.assertEqual(len(spec_cmds), 1, captured)
            spec_args = spec_cmds[0][2:]
            for flag in (
                "--check",
                "--check-index-fresh",
                "--check-graph-imports",
                "--strict-undeclared-deps",
                "--check-module-coverage",
                "--disallow-ambiguous-ownership",
                "--check-polyglot-roots",
                "--check-pending-fragments",
                "--fail-on-pending-fragments",
                "--check-api-drift",
                "--check-accepted-amendments",
                "--fail-on-unacked-accepted-amendment",
                "--base-ref",
                "origin/main",
                "--json",
            ):
                self.assertIn(flag, spec_args)
            parsed_spec = build_spec_parser().parse_args(spec_args)
            self.assertTrue(parsed_spec.fail_on_pending_fragments)
            self.assertTrue(parsed_spec.strict_undeclared_deps)
            self.assertTrue(parsed_spec.check_polyglot_roots)
            self.assertTrue(parsed_spec.check_accepted_amendments)
            self.assertTrue(parsed_spec.fail_on_unacked_accepted_amendment)
            self.assertTrue(parsed_spec.json)
            self.assertEqual(parsed_spec.base_ref, "origin/main")

            # 3. Failing --check-promotion-gate refuses promotion, prints --defrag --base-ref remediation, and rolls back
            fail_calls: list[list[str]] = []

            def fail_spec_runner(cmd, cwd, env):
                fail_calls.append(list(cmd))
                if len(cmd) >= 2 and Path(str(cmd[1])).name == "spec.py":
                    return CommandResult(1, stdout="SPEC VIOLATION: [SpecPendingFragments] 1 unmerged fragment\n")
                return ok_runner(cmd, cwd, env)

            with self.assertRaises(TrainSweepError) as ctx:
                run_sweep(
                    prs=[95],
                    base="integrate/train",
                    check_promotion_gate=True,
                    skip_retarget=True,
                    repo_dir=root,
                    config=cfg,
                    runner=fail_spec_runner,
                )
            self.assertEqual(ctx.exception.details["stage"], "promotion_sdid_gate")
            self.assertEqual(ctx.exception.details["rolled_back_to"], "base111")
            self.assertIn("--defrag --base-ref origin/main", str(ctx.exception))
            self.assertTrue(any(c == ["git", "reset", "--hard", "base111"] for c in fail_calls))

    def test_promotion_sdid_gate_real_spec_blocks_pending_undeclared_polyglot_and_passes_clean(self) -> None:
        require_sdid(self)
        from sdid.spec import compile_index, defrag_pending_fragments

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
                        "spec": {
                            "spec_dir": "spec",
                            "pending_dir": "spec/pending",
                            "enforce_promotion_sdid_gate": True,
                            "enforce_declared_depends_on": True,
                            "enforce_polyglot_roots": True,
                        },
                    }
                ),
                encoding="utf-8",
            )
            for d in ("spec/architecture", "spec/schemas", "spec/capabilities", "spec/decisions", "spec/contracts", "src/core", "src/edge"):
                (root / d).mkdir(parents=True, exist_ok=True)
            for pkg in ("src", "src/core", "src/edge"):
                (root / pkg / "__init__.py").write_text("", encoding="utf-8")
            (root / "spec" / "architecture" / "system_graph.json").write_text(
                json.dumps(
                    {
                        "nodes": [
                            {
                                "id": "core_kernel",
                                "name": "Core",
                                "tier": "core",
                                "purpose": "Core",
                                "depends_on": [],
                                "forbidden_deps": [],
                                "capabilities": ["CAP-001"],
                                "module_globs": ["src/core/*.py"],
                            },
                            {
                                "id": "edge_adapter",
                                "name": "Edge",
                                "tier": "adapter",
                                "purpose": "Edge",
                                "depends_on": [],
                                "forbidden_deps": [],
                                "capabilities": [],
                                "module_globs": ["src/edge/*.py"],
                            },
                        ]
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            (root / "spec" / "capabilities" / "CAP-001.md").write_text(
                "---\nid: CAP-001\ntitle: Core\nstatus: active\nowner_node: core_kernel\ntier: core\n"
                "schemas: []\ndecisions: [DEC-001]\ncontracts: []\nsource_issues: []\nsource_prs: []\n---\n"
                "## Purpose & Behavior\nCore.\n## Fail-Closed Invariants\nStrict.\n## Abstract Operator Affordances\nCLI.\n",
                encoding="utf-8",
            )
            (root / "spec" / "decisions" / "DEC-001.md").write_text(
                "---\nid: DEC-001\ntitle: Core ADR\nstatus: accepted\nevidence_refs: [pr:1]\n"
                'reopen_triggers: ["Change"]\nanti_specs: []\ncapabilities: [CAP-001]\nsource_issues: []\nsource_prs: [1]\n---\n'
                "## Context & Evidence\nCtx.\n## Decision\nDec.\n## Anti-Specs (Do Not Rebuild)\nNone.\n",
                encoding="utf-8",
            )
            (root / "src" / "core" / "engine.py").write_text("VAL = 1\n", encoding="utf-8")
            (root / "src" / "edge" / "client.py").write_text("OK = 1\n", encoding="utf-8")
            self.assertTrue(compile_index(root)["ok"])
            for gcmd in (
                ["git", "-C", str(root), "init", "-b", "main"],
                ["git", "-C", str(root), "config", "user.email", "test@example.com"],
                ["git", "-C", str(root), "config", "user.name", "Test"],
                ["git", "-C", str(root), "add", "-A"],
                ["git", "-C", str(root), "commit", "-m", "chore: baseline main"],
                ["git", "-C", str(root), "checkout", "-b", "integrate/train"],
            ):
                subprocess.run(gcmd, check=True, capture_output=True, timeout=15.0)
            # Undeclared cross-node import
            (root / "src" / "edge" / "client.py").write_text("from src.core import engine\n", encoding="utf-8")
            # Unmapped polyglot root
            (root / "rust_sidecar" / "src").mkdir(parents=True)
            (root / "rust_sidecar" / "Cargo.toml").write_text('[package]\nname = "s"\n', encoding="utf-8")
            (root / "rust_sidecar" / "src" / "lib.rs").write_text("pub fn f() {}\n", encoding="utf-8")
            # Unmerged pending fragment
            (root / "spec" / "pending").mkdir(parents=True)
            (root / "spec" / "pending" / "pr-95.md").write_text(
                "---\nkind: delta\ntargets: [DEC-001]\nsource_pr: 95\nsource_prs: [95]\n---\n",
                encoding="utf-8",
            )
            cfg = load_config(root, require_config=True)

            # Fails closed reporting pending fragments, undeclared import, and polyglot root (both with explicit and default spec toggles)
            default_cfg_doc = {
                "schema_version": "1.0",
                "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
                "spec": {"spec_dir": "spec", "pending_dir": "spec/pending"},
            }
            (root / ".agents" / "rule0.json").write_text(json.dumps(default_cfg_doc), encoding="utf-8")
            default_cfg = load_config(root, require_config=True)
            with self.assertRaises(TrainSweepError) as ctx_def:
                run_promotion_sdid_gate(repo_dir=root, config=default_cfg, base_ref="main")
            for tag in ("[SpecPendingFragments]", "[SpecUndeclaredImport]", "[SpecUnmappedSourceRoot]", "--defrag"):
                self.assertIn(tag, str(ctx_def.exception))

            with self.assertRaises(TrainSweepError) as ctx:
                run_promotion_sdid_gate(repo_dir=root, config=cfg, base_ref="main")
            err_msg = str(ctx.exception)
            self.assertIn("[SpecPendingFragments]", err_msg)
            self.assertIn("[SpecUndeclaredImport]", err_msg)
            self.assertIn("[SpecUnmappedSourceRoot]", err_msg)
            self.assertIn("--defrag", err_msg)

            # Fix undeclared import, remove unmapped polyglot root, and run --defrag -> promotion gate passes
            (root / "src" / "edge" / "client.py").write_text("OK = 1\n", encoding="utf-8")
            (root / "rust_sidecar" / "src" / "lib.rs").unlink()
            self.assertTrue(defrag_pending_fragments(root)["ok"])
            gate_ok = run_promotion_sdid_gate(repo_dir=root, config=cfg, base_ref="main")
            self.assertTrue(gate_ok["promotion_sdid_ok"])
            self.assertEqual(len(gate_ok["amended_accepted_specs"]), 1)
            self.assertEqual(gate_ok["amended_accepted_specs"][0]["id"], "DEC-001")

    def test_merge_main_mid_sprint_sync_allows_pending_fragments_while_promotion_gate_blocks(self) -> None:
        require_sdid(self)
        from sdid.spec import compile_index, defrag_pending_fragments

        def _git(cwd: Path, *args: str) -> str:
            return subprocess.run(
                ["git", "-C", str(cwd), *args],
                capture_output=True,
                text=True,
                check=True,
                timeout=15.0,
            ).stdout.strip()

        for monorepo in (False, True):
            with self.subTest(monorepo=monorepo), tempfile.TemporaryDirectory() as td:
                base_tmp = Path(td).resolve()
                origin_bare = base_tmp / "origin.git"
                work_repo = base_tmp / "work"
                work_repo.mkdir()
                _git(base_tmp, "init", "--bare", str(origin_bare))

                src_root = "backend" if monorepo else "src"
                scan_dirs = ["backend"] if monorepo else ["src", "scripts"]
                (work_repo / ".agents").mkdir()
                (work_repo / ".agents" / "rule0.json").write_text(
                    json.dumps(
                        {
                            "schema_version": "1.0",
                            "rule0": {"scan_dirs": scan_dirs, "strict_src_dirs": [src_root]},
                            "train": {"compileall_targets": [src_root]},
                            "spec": {
                                "spec_dir": "spec",
                                "pending_dir": "spec/pending",
                                "enforce_promotion_sdid_gate": True,
                            },
                        }
                    ),
                    encoding="utf-8",
                )
                for d in ("spec/architecture", "spec/schemas", "spec/capabilities", "spec/decisions", "spec/contracts", f"{src_root}/core"):
                    (work_repo / d).mkdir(parents=True, exist_ok=True)
                if monorepo:
                    (work_repo / "frontend").mkdir(parents=True, exist_ok=True)
                else:
                    (work_repo / "scripts").mkdir(parents=True, exist_ok=True)
                for pkg in (src_root, f"{src_root}/core"):
                    (work_repo / pkg / "__init__.py").write_text("", encoding="utf-8")
                for gov in ("AGENTS.md", "standards/RULE0.md", "skills/rule0-diff-audit/SKILL.md", "adapters/antigravity/hooks.json", "docs/agents/DOMAIN_PROBES.md"):
                    gp = work_repo / gov
                    gp.parent.mkdir(parents=True, exist_ok=True)
                    gp.write_text("# stub\n", encoding="utf-8")
                (work_repo / "spec" / "architecture" / "system_graph.json").write_text(
                    json.dumps(
                        {
                            "nodes": [
                                {
                                    "id": "core_kernel",
                                    "name": "Core",
                                    "tier": "core",
                                    "purpose": "Core",
                                    "depends_on": [],
                                    "forbidden_deps": [],
                                    "capabilities": ["CAP-001"],
                                    "module_globs": [f"{src_root}/core/*.py"],
                                }
                            ]
                        },
                        indent=2,
                    ),
                    encoding="utf-8",
                )
                (work_repo / "spec" / "capabilities" / "CAP-001.md").write_text(
                    "---\nid: CAP-001\ntitle: Core\nstatus: active\nowner_node: core_kernel\ntier: core\n"
                    "schemas: []\ndecisions: [DEC-001]\ncontracts: []\nsource_issues: []\nsource_prs: []\n---\n"
                    "## Purpose & Behavior\nCore.\n## Fail-Closed Invariants\nStrict.\n## Abstract Operator Affordances\nCLI.\n",
                    encoding="utf-8",
                )
                (work_repo / "spec" / "decisions" / "DEC-001.md").write_text(
                    "---\nid: DEC-001\ntitle: Core ADR\nstatus: accepted\nevidence_refs: [pr:1]\n"
                    'reopen_triggers: ["Change"]\nanti_specs: []\ncapabilities: [CAP-001]\nsource_issues: []\nsource_prs: [1]\n---\n'
                    "## Context & Evidence\nCtx.\n## Decision\nDec.\n## Anti-Specs (Do Not Rebuild)\nNone.\n",
                    encoding="utf-8",
                )
                (work_repo / src_root / "core" / "engine.py").write_text("VAL = 1\n", encoding="utf-8")
                self.assertTrue(compile_index(work_repo)["ok"])

                _git(work_repo, "init", "-b", "main")
                _git(work_repo, "config", "user.email", "test@example.com")
                _git(work_repo, "config", "user.name", "Test")
                _git(work_repo, "remote", "add", "origin", str(origin_bare))
                _git(work_repo, "add", ".")
                _git(work_repo, "commit", "-m", "chore: initial main")
                _git(work_repo, "push", "-u", "origin", "main")

                # Start integrate/train with an existing unmerged pending fragment
                _git(work_repo, "checkout", "-b", "integrate/train")
                (work_repo / "spec" / "pending").mkdir(parents=True)
                (work_repo / "spec" / "pending" / "pr-90.md").write_text(
                    "---\nkind: delta\ntargets: [DEC-001]\nsource_pr: 90\nsource_prs: [90]\n---\n",
                    encoding="utf-8",
                )
                _git(work_repo, "add", ".")
                _git(work_repo, "commit", "-m", "feat: existing train fragment pr-90")
                _git(work_repo, "push", "-u", "origin", "integrate/train")

                # Create PR #91 ref on bare origin carrying another valid pending fragment
                _git(work_repo, "checkout", "-b", "feat-pr-91")
                (work_repo / "spec" / "pending" / "pr-91.md").write_text(
                    "---\nkind: delta\ntargets: [CAP-001]\nsource_pr: 91\nsource_prs: [91]\n---\n",
                    encoding="utf-8",
                )
                _git(work_repo, "add", ".")
                _git(work_repo, "commit", "-m", "feat: pr-91 pending fragment")
                _git(work_repo, "push", "origin", "HEAD:refs/pull/91/head")

                # Advance origin/main out-of-band so --merge-main must merge origin/main INTO integrate/train
                _git(work_repo, "checkout", "main")
                (work_repo / "README.md").write_text("# Hotfix on main\n", encoding="utf-8")
                _git(work_repo, "add", "README.md")
                _git(work_repo, "commit", "-m", "fix: out-of-band hotfix on main")
                _git(work_repo, "push", "origin", "main")
                _git(work_repo, "checkout", "integrate/train")

                cfg = load_config(work_repo, require_config=True)
                sweep_res = run_sweep(
                    prs=[91],
                    base="integrate/train",
                    merge_main=True,
                    skip_retarget=True,
                    skip_full_tests=True,
                    repo_dir=work_repo,
                    config=cfg,
                )
                self.assertEqual(sweep_res["status"], "swept")
                self.assertEqual(sweep_res["origin_main_ahead"], 1)
                self.assertEqual(sweep_res["merged_prs"], [91])
                self.assertIsNone(sweep_res["promotion_sdid_gate"])
                self.assertTrue(sweep_res["promotion_sdid_gate_required"])
                self.assertTrue((work_repo / "README.md").is_file())
                self.assertTrue((work_repo / "spec" / "pending" / "pr-90.md").is_file())
                self.assertTrue((work_repo / "spec" / "pending" / "pr-91.md").is_file())

                # Explicit --check-promotion-gate blocks while fragments remain, then passes after --defrag
                err_buf = io.StringIO()
                with redirect_stderr(err_buf):
                    rc_block = train_main(["--repo-dir", str(work_repo), "--check-promotion-gate"])
                self.assertEqual(rc_block, 1)
                self.assertIn("[SpecPendingFragments]", err_buf.getvalue())

                self.assertTrue(defrag_pending_fragments(work_repo)["ok"])
                out_buf = io.StringIO()
                with redirect_stdout(out_buf):
                    rc_pass = train_main(["--repo-dir", str(work_repo), "--check-promotion-gate"])
                self.assertEqual(rc_pass, 0, out_buf.getvalue())
                self.assertTrue(json.loads(out_buf.getvalue())["promotion_sdid_ok"])

    def test_extract_issue_references_closing_vs_non_closing_and_alphanumeric(self) -> None:
        sample = (
            "feat: atomic promotion\n\n"
            "Closes #10, fixes: #11\n"
            "Resolves acme/app#12\n"
            "Fixed https://github.com/acme/app/issues/13\n"
            "- **Closes [#14 — clickable markdown link](https://github.com/acme/app/issues/14)**\n"
            "Closes [#98 — cross-repo link](https://github.com/other/repo/issues/98)\n"
            "Closes other/repo#99\n"
            "Refs #10\n"
            "Refs #20\n"
            "Part of #21\n"
            "Related to acme/app#22\n"
            "- **Refs [#23 — clickable ref link](https://github.com/acme/app/issues/23)**\n"
            "Fixes UTF-8 parsing\n"
            "```markdown\n"
            "Closes #999\n"
            "```\n"
        )
        closing, skipped = extract_issue_references(sample, github_repo="acme/app", allow_alphanumeric=False)
        self.assertEqual(closing, ["10", "11", "12", "13", "14"])
        self.assertEqual(skipped, ["20", "21", "22", "23"])
        self.assertNotIn("98", closing)
        self.assertNotIn("99", closing)
        self.assertNotIn("999", closing)
        self.assertNotIn("UTF-8", closing)

        # Non-GitHub tracker (alphanumeric ticket keys enabled, including clickable markdown link)
        alpha_text = (
            "Closes ENG-142\n"
            "Resolves: [LOCAL-7 — ticket](https://tracker.example/LOCAL-7)\n"
            "Refs ENG-99\n"
            "Part of LOCAL-8\n"
            "Refs ENG-142\n"
        )
        a_closing, a_skipped = extract_issue_references(alpha_text, allow_alphanumeric=True)
        self.assertEqual(a_closing, ["ENG-142", "LOCAL-7"])
        self.assertEqual(a_skipped, ["ENG-99", "LOCAL-8"])

    def test_promote_main_dry_run_and_full_execution_dual_profile_with_cli_seams(self) -> None:
        require_sdid(self)
        from rule0.queue import build_parser as build_queue_parser
        from sdid.spec import build_parser as build_spec_parser

        # CLI parser validation
        t_parser = build_parser()
        parsed_pm = t_parser.parse_args(["--promote-main", "--dry-run", "--check-api-drift", "--base-ref", "origin/main"])
        self.assertTrue(parsed_pm.promote_main)
        self.assertTrue(parsed_pm.dry_run)
        self.assertTrue(parsed_pm.check_api_drift)
        self.assertEqual(parsed_pm.base_ref, "origin/main")

        for bad_argv in (
            ["--promote-main", "--prs", "10"],
            ["--promote-main", "--merge-main"],
            ["--promote-main", "--mark-integrated", "10"],
        ):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
                train_main(bad_argv)
            self.assertEqual(cm.exception.code, 2)

        # Profile A (GitHub tracker, single-package) & Profile B (monorepo, local tracker with alphanumeric keys)
        profiles = [
            (
                "profile_a_github",
                {
                    "schema_version": "1.0",
                    "github_repo": "acme/single-app",
                    "train": {"base_branch": "integrate/train", "compileall_targets": ["src", "scripts"]},
                    "queue": {"tracker_backend": "github"},
                },
                "abc111\x1foldmain1111111111 abc222\x1fMerge PR #42 into integrate/train\x1fMerge PR #42 into integrate/train\n\nRefs #30\n\x1e"
                "abc222\x1foldmain1111111111\x1ffeat: add hook (#101)\x1ffeat: add hook (#101)\n\nFixes #101\nPart of #31\n\x1e",
                "abc111\n",
                {"number": 42, "title": "feat: atomic promote", "body": "Closes #100\nRefs #32\nCloses other/repo#77"},
                ["101", "100"],
                ["30", "31", "32"],
            ),
            (
                "profile_b_monorepo_local",
                {
                    "schema_version": "1.0",
                    "train": {"base_branch": "integrate/train", "compileall_targets": ["backend"]},
                    "queue": {"tracker_backend": "local"},
                },
                "def111\x1foldmain1111111111 def000\x1fMerge PR #88 into integrate/train\x1fMerge PR #88 into integrate/train\n\nCloses LOCAL-12\nRefs LOCAL-9\n\x1e",
                "def111\n",
                None,
                ["LOCAL-12"],
                ["LOCAL-9"],
            ),
        ]

        q_parser = build_queue_parser()
        s_parser = build_spec_parser()

        for label, cfg_doc, log_output, fp_output, pr_json, expected_closing, expected_skipped in profiles:
            with self.subTest(profile=label), tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                (root / ".agents").mkdir()
                cfg_path = root / ".agents" / "rule0.json"
                cfg_path.write_text(json.dumps(cfg_doc), encoding="utf-8")
                cfg = load_config(root, config_path=cfg_path, require_config=True)

                calls: list[list[str]] = []

                def make_runner(captured: list[list[str]]):
                    def _runner(cmd, cwd, env):
                        captured.append(list(cmd))
                        if cmd[:2] == ["git", "status"]:
                            return CommandResult(0, stdout="")
                        if cmd[:3] == ["git", "symbolic-ref", "--short"]:
                            return CommandResult(0, stdout="origin/main\n")
                        if cmd[:3] == ["git", "rev-parse", "--verify"] and cmd[3] == "origin/main":
                            return CommandResult(0, stdout="oldmain1111111111\n")
                        if cmd[:3] == ["git", "show-ref", "--verify"]:
                            return CommandResult(0)
                        if cmd[:3] == ["git", "rev-parse", "--verify"] and cmd[3] in ("origin/integrate/train", "integrate/train"):
                            return CommandResult(0, stdout="newtrain2222222222\n")
                        if cmd[:3] == ["git", "rev-list", "--count"]:
                            return CommandResult(0, stdout="0\n")
                        if cmd[:2] == ["git", "rev-parse"] and cmd[2] == "HEAD":
                            return CommandResult(0, stdout="newtrain2222222222\n")
                        if cmd[:3] == ["git", "merge-base", "--is-ancestor"]:
                            return CommandResult(0)
                        if cmd[:2] == ["git", "log"]:
                            if "--first-parent" in cmd:
                                return CommandResult(0, stdout=fp_output)
                            return CommandResult(0, stdout=log_output)
                        if cmd[:3] == ["git", "diff", "--stat"]:
                            return CommandResult(0, stdout=" rule0/train.py | 12 ++++++++++++\n")
                        if cmd[:3] == ["gh", "pr", "view"]:
                            return CommandResult(0, stdout=json.dumps(pr_json or {}))
                        if len(cmd) >= 2 and Path(str(cmd[1])).name == "queue.py" and "resolve" in cmd:
                            return CommandResult(
                                0,
                                stdout=json.dumps(
                                    {
                                        "resolved": expected_closing,
                                        "already_resolved": [],
                                        "commit": "newtrain2222222222",
                                    }
                                ),
                            )
                        if len(cmd) >= 2 and Path(str(cmd[1])).name == "spec.py" and "--json" in cmd:
                            return CommandResult(
                                0,
                                stdout=json.dumps(
                                    {
                                        "ok": True,
                                        "check_accepted_amendments": {
                                            "ok": True,
                                            "errors": [],
                                            "amended_accepted_specs": [
                                                {
                                                    "id": "DEC-001",
                                                    "kind": "decision",
                                                    "path": "spec/decisions/DEC-001.md",
                                                    "from_status": "accepted",
                                                    "to_status": "accepted",
                                                    "has_evidence_rationale": True,
                                                    "rationale_signals": ["test:tests/test_core.py"],
                                                }
                                            ],
                                            "conformance_promotions": [],
                                        },
                                    }
                                ),
                            )
                        return CommandResult(0, stdout="ok")

                    return _runner

                # 1. Dry-run previews diff, gate, closing & skipped refs WITHOUT pushing or resolving
                dry_calls: list[list[str]] = []
                dry_res = promote_main(
                    base="integrate/train",
                    dry_run=True,
                    check_api_drift=True,
                    repo_dir=root,
                    config=cfg,
                    runner=make_runner(dry_calls),
                )
                self.assertEqual(dry_res["status"], "dry_run")
                self.assertTrue(dry_res["dry_run"])
                self.assertTrue(dry_res["promotion_gate_ok"])
                self.assertEqual(len(dry_res["amended_accepted_specs"]), 1)
                self.assertEqual(dry_res["amended_accepted_specs"][0]["id"], "DEC-001")
                self.assertFalse(dry_res["pushed"])
                self.assertEqual(dry_res["old_main_sha"], "oldmain1111111111")
                self.assertEqual(dry_res["promoted_sha"], "newtrain2222222222")
                self.assertEqual(dry_res["planned_resolve_issues"], expected_closing)
                self.assertEqual(dry_res["resolved_issues"], [])
                self.assertEqual(dry_res["skipped_ref_issues"], expected_skipped)
                self.assertIn("rule0/train.py", dry_res["diff_stat"])
                self.assertFalse(any(c[:2] == ["git", "push"] for c in dry_calls))
                self.assertFalse(any(len(c) >= 2 and Path(str(c[1])).name == "queue.py" for c in dry_calls))

                # 2. Live --promote-main runs gate BEFORE push, pushes base:main, resolves ONLY closing issues
                live_res = promote_main(
                    base="integrate/train",
                    dry_run=False,
                    check_api_drift=True,
                    repo_dir=root,
                    config=cfg,
                    runner=make_runner(calls),
                )
                self.assertEqual(live_res["status"], "promoted")
                self.assertFalse(live_res["dry_run"])
                self.assertTrue(live_res["promotion_gate_ok"])
                self.assertEqual(len(live_res["amended_accepted_specs"]), 1)
                self.assertEqual(live_res["amended_accepted_specs"][0]["id"], "DEC-001")
                self.assertTrue(live_res["pushed"])
                self.assertEqual(live_res["old_main_sha"], "oldmain1111111111")
                self.assertEqual(live_res["promoted_sha"], "newtrain2222222222")
                self.assertEqual(live_res["resolved_issues"], expected_closing)
                self.assertEqual(live_res["skipped_ref_issues"], expected_skipped)

                spec_idx = next(i for i, c in enumerate(calls) if len(c) >= 2 and Path(str(c[1])).name == "spec.py")
                push_idx = next(i for i, c in enumerate(calls) if c == ["git", "push", "origin", "integrate/train:main"])
                queue_idx = next(i for i, c in enumerate(calls) if len(c) >= 2 and Path(str(c[1])).name == "queue.py")
                self.assertLess(spec_idx, push_idx, "Promotion gate MUST run before git push")
                self.assertLess(push_idx, queue_idx, "git push MUST run before queue.py resolve")

                # Validate generated CLI argv against real argparse parsers
                parsed_spec = s_parser.parse_args(calls[spec_idx][2:])
                self.assertTrue(parsed_spec.fail_on_pending_fragments)
                self.assertTrue(parsed_spec.check_api_drift)
                self.assertTrue(parsed_spec.check_accepted_amendments)
                self.assertTrue(parsed_spec.json)
                parsed_queue = q_parser.parse_args(calls[queue_idx][2:])
                self.assertEqual(parsed_queue.command, "resolve")
                self.assertEqual(parsed_queue.issues, expected_closing)
                self.assertTrue(parsed_queue.verify_on_main)
                self.assertEqual(parsed_queue.commit, "newtrain2222222222")

    def test_promote_main_fail_closed_on_diverged_main_failed_gate_and_dirty_tree(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(json.dumps({"schema_version": "1.0"}), encoding="utf-8")
            cfg = load_config(root, require_config=True)

            def _base_runner(cmd, cwd, env, *, ancestor_ok=True, spec_ok=True, dirty=False, head_sha="new222"):
                if cmd[:2] == ["git", "status"]:
                    return CommandResult(0, stdout=" M rule0/train.py\n" if dirty else "")
                if cmd[:3] == ["git", "symbolic-ref", "--short"]:
                    return CommandResult(0, stdout="origin/main\n")
                if cmd[:3] == ["git", "rev-parse", "--verify"] and cmd[3] == "origin/main":
                    return CommandResult(0, stdout="old111\n")
                if cmd[:3] == ["git", "show-ref", "--verify"]:
                    return CommandResult(0)
                if cmd[:3] == ["git", "rev-parse", "--verify"]:
                    return CommandResult(0, stdout="new222\n")
                if cmd[:3] == ["git", "rev-list", "--count"]:
                    return CommandResult(0, stdout="0\n")
                if cmd[:2] == ["git", "rev-parse"] and cmd[2] == "HEAD":
                    return CommandResult(0, stdout=f"{head_sha}\n")
                if cmd[:3] == ["git", "merge-base", "--is-ancestor"]:
                    return CommandResult(0 if ancestor_ok else 1)
                if len(cmd) >= 2 and Path(str(cmd[1])).name == "spec.py":
                    return CommandResult(0 if spec_ok else 1, stdout="SPEC VIOLATION: pending fragment\n")
                return CommandResult(0, stdout="")

            # 1. Diverged origin/main (not ancestor) -> fails closed, directs to --merge-main, never pushes
            div_calls: list[list[str]] = []

            def diverged_runner(cmd, cwd, env):
                div_calls.append(list(cmd))
                return _base_runner(cmd, cwd, env, ancestor_ok=False)

            with self.assertRaises(TrainSweepError) as ctx_div:
                promote_main(base="integrate/train", repo_dir=root, config=cfg, runner=diverged_runner)
            self.assertEqual(ctx_div.exception.details.get("stage"), "fast_forward_check")
            self.assertIn("--merge-main", str(ctx_div.exception))
            self.assertFalse(any(c[:2] == ["git", "push"] for c in div_calls))

            # 2. Failed promotion gate (on SDID-enabled repo with spec/) -> fails closed, never pushes
            (root / "spec").mkdir()
            gate_calls: list[list[str]] = []

            def fail_gate_runner(cmd, cwd, env):
                gate_calls.append(list(cmd))
                return _base_runner(cmd, cwd, env, spec_ok=False)

            with self.assertRaises(TrainSweepError) as ctx_gate:
                promote_main(base="integrate/train", repo_dir=root, config=cfg, runner=fail_gate_runner)
            self.assertEqual(ctx_gate.exception.details.get("stage"), "promotion_sdid_gate")
            self.assertFalse(any(c[:2] == ["git", "push"] for c in gate_calls))

            # 3. Dirty working tree -> fails closed before fetch/push
            with self.assertRaises(TrainSweepError) as ctx_dirty:
                promote_main(
                    base="integrate/train",
                    repo_dir=root,
                    config=cfg,
                    runner=lambda c, w, e: _base_runner(c, w, e, dirty=True),
                )
            self.assertIn("dirty", str(ctx_dirty.exception).lower())

            # 4. HEAD != <base> SHA -> fails closed so promotion gate validates the exact promoted commit
            with self.assertRaises(TrainSweepError) as ctx_head:
                promote_main(
                    base="integrate/train",
                    repo_dir=root,
                    config=cfg,
                    runner=lambda c, w, e: _base_runner(c, w, e, head_sha="other999"),
                )
            self.assertEqual(ctx_head.exception.details.get("stage"), "head_alignment")

    def test_discover_promotion_issue_references_no_ff_feature_issue_ref_and_first_parent_candidates(self) -> None:
        def _git(cwd: Path, *args: str) -> str:
            return subprocess.run(
                ["git", "-C", str(cwd), *args],
                capture_output=True,
                text=True,
                check=True,
                timeout=15.0,
            ).stdout.strip()

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td).resolve()
            (repo / ".agents").mkdir()
            (repo / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "github_repo": "acme/rule0-demo",
                        "queue": {"tracker_backend": "github"},
                    }
                ),
                encoding="utf-8",
            )
            cfg_gh = load_config(repo, require_config=True)

            _git(repo, "init", "-b", "main")
            _git(repo, "config", "user.email", "test@example.com")
            _git(repo, "config", "user.name", "Test")
            (repo / "README.md").write_text("# demo\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "chore: initial commit")
            old_sha = _git(repo, "rev-parse", "HEAD")

            # Create integrate/train and merge a --no-ff PR #117 whose feature commit ends with issue ref (#115)
            _git(repo, "checkout", "-b", "integrate/train")
            _git(repo, "checkout", "-b", "feat/pr-117", "main")
            (repo / "feature.txt").write_text("v1\n", encoding="utf-8")
            _git(repo, "add", "feature.txt")
            _git(
                repo,
                "commit",
                "-m",
                "feat(train,guard,ci): atomic --promote-main (#115)\n\nFixes #114\nRefs #112\n",
            )
            _git(repo, "checkout", "integrate/train")
            _git(repo, "merge", "--no-ff", "feat/pr-117", "-m", "Merge PR #117 into integrate/train")
            no_ff_sha = _git(repo, "rev-parse", "HEAD")

            # 1. --no-ff merge commit MUST NOT classify child feature commit's (#115) as a PR
            queried_prs: list[int] = []

            def _gh_runner_no_ff(cmd, cwd, env):
                if cmd[:3] == ["gh", "pr", "view"]:
                    pr_num = int(cmd[3])
                    queried_prs.append(pr_num)
                    if pr_num == 117:
                        return CommandResult(
                            0,
                            stdout=json.dumps(
                                {
                                    "number": 117,
                                    "title": "feat(train,guard,ci): atomic --promote-main (#115)",
                                    "body": "Closes #115\nRefs #112\n",
                                }
                            ),
                        )
                    return CommandResult(
                        1,
                        stderr=f"GraphQL: Could not resolve to a PullRequest with the number of {pr_num}. (repository.pullRequest)\n",
                    )
                return default_command_runner(cmd, cwd, env)

            res_no_ff = discover_promotion_issue_references(
                repo_dir=repo,
                old_sha=old_sha,
                new_sha=no_ff_sha,
                config=cfg_gh,
                runner=_gh_runner_no_ff,
            )
            self.assertEqual(queried_prs, [117], "Child feature commit (#115) must never trigger gh pr view")
            self.assertEqual(res_no_ff["merged_prs"], [117])
            self.assertEqual(res_no_ff["closing_issues"], ["114", "115"])
            self.assertEqual(res_no_ff["skipped_ref_issues"], ["112"])

            # 2. Add single-parent first-parent commits: one ending with issue (#99), one real squash PR (#120)
            (repo / "hotfix.txt").write_text("fix\n", encoding="utf-8")
            _git(repo, "add", "hotfix.txt")
            _git(repo, "commit", "-m", "fix(train): direct train follow-up (#99)")

            (repo / "squash.txt").write_text("squash\n", encoding="utf-8")
            _git(repo, "add", "squash.txt")
            _git(repo, "commit", "-m", "feat(train): squash-merged PR (#120)")
            new_sha = _git(repo, "rev-parse", "HEAD")

            queried_candidates: list[int] = []

            def _gh_runner_candidates(cmd, cwd, env):
                if cmd[:3] == ["gh", "pr", "view"]:
                    pr_num = int(cmd[3])
                    queried_candidates.append(pr_num)
                    if pr_num == 117:
                        return CommandResult(
                            0,
                            stdout=json.dumps({"number": 117, "title": "PR 117", "body": "Closes #115\nRefs #112"}),
                        )
                    if pr_num == 120:
                        return CommandResult(
                            0,
                            stdout=json.dumps({"number": 120, "title": "PR 120", "body": "Resolves #121\nRefs #113"}),
                        )
                    if pr_num == 99:
                        return CommandResult(
                            1,
                            stderr="GraphQL: Could not resolve to a PullRequest with the number of 99. (repository.pullRequest)\n",
                        )
                return default_command_runner(cmd, cwd, env)

            res_cand = discover_promotion_issue_references(
                repo_dir=repo,
                old_sha=old_sha,
                new_sha=new_sha,
                config=cfg_gh,
                runner=_gh_runner_candidates,
            )
            self.assertNotIn(115, queried_candidates)
            self.assertEqual(queried_candidates, [120, 99, 117])
            self.assertEqual(res_cand["merged_prs"], [120, 117])
            self.assertEqual(res_cand["closing_issues"], ["114", "121", "115"])
            self.assertEqual(res_cand["skipped_ref_issues"], ["112", "113"])

            # 3. Real API/auth error on a candidate (#99) MUST still fail closed
            def _gh_runner_auth_error(cmd, cwd, env):
                if cmd[:3] == ["gh", "pr", "view"]:
                    pr_num = int(cmd[3])
                    if pr_num == 99:
                        return CommandResult(1, stderr="HTTP 401: Bad credentials (https://api.github.com/graphql)\n")
                    return CommandResult(0, stdout=json.dumps({"number": pr_num, "title": "ok", "body": ""}))
                return default_command_runner(cmd, cwd, env)

            with self.assertRaises(TrainSweepError) as ctx_auth:
                discover_promotion_issue_references(
                    repo_dir=repo,
                    old_sha=old_sha,
                    new_sha=new_sha,
                    config=cfg_gh,
                    runner=_gh_runner_auth_error,
                )
            self.assertEqual(ctx_auth.exception.details.get("stage"), "inspect_pr_bodies")
            self.assertEqual(ctx_auth.exception.details.get("failed_pr"), 99)

            # 4. Definite merge PR (#117) returning PullRequest-not-found MUST still fail closed
            def _gh_runner_missing_definite_pr(cmd, cwd, env):
                if cmd[:3] == ["gh", "pr", "view"]:
                    pr_num = int(cmd[3])
                    if pr_num == 117:
                        return CommandResult(
                            1,
                            stderr="GraphQL: Could not resolve to a PullRequest with the number of 117. (repository.pullRequest)\n",
                        )
                    return CommandResult(0, stdout=json.dumps({"number": pr_num, "title": "ok", "body": ""}))
                return default_command_runner(cmd, cwd, env)

            with self.assertRaises(TrainSweepError) as ctx_def_pr:
                discover_promotion_issue_references(
                    repo_dir=repo,
                    old_sha=old_sha,
                    new_sha=no_ff_sha,
                    config=cfg_gh,
                    runner=_gh_runner_missing_definite_pr,
                )
            self.assertEqual(ctx_def_pr.exception.details.get("stage"), "inspect_pr_bodies")
            self.assertEqual(ctx_def_pr.exception.details.get("failed_pr"), 117)

            # 5. Profile B (local tracker): skips gh pr view, reports definite merge PRs only, keeps commit-body closing refs
            (repo / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "queue": {"tracker_backend": "local"}}),
                encoding="utf-8",
            )
            cfg_local = load_config(repo, require_config=True)
            res_local = discover_promotion_issue_references(
                repo_dir=repo,
                old_sha=old_sha,
                new_sha=new_sha,
                config=cfg_local,
                runner=default_command_runner,
            )
            self.assertEqual(res_local["merged_prs"], [117])
            self.assertEqual(res_local["closing_issues"], ["114"])
            self.assertEqual(res_local["skipped_ref_issues"], ["112"])

    def test_promote_main_skips_sdid_gate_for_non_sdid_repos_and_enforces_when_enabled(self) -> None:
        require_sdid(self)
        def _make_runner(captured: list[list[str]], *, spec_ok: bool = True):
            def _runner(cmd, cwd, env):
                captured.append(list(cmd))
                if cmd[:2] == ["git", "status"]:
                    return CommandResult(0, stdout="")
                if cmd[:3] == ["git", "symbolic-ref", "--short"]:
                    return CommandResult(0, stdout="origin/main\n")
                if cmd[:3] == ["git", "rev-parse", "--verify"] and cmd[3] == "origin/main":
                    return CommandResult(0, stdout="old111\n")
                if cmd[:3] == ["git", "show-ref", "--verify"]:
                    return CommandResult(0)
                if cmd[:3] == ["git", "rev-parse", "--verify"]:
                    return CommandResult(0, stdout="new222\n")
                if cmd[:3] == ["git", "rev-list", "--count"]:
                    return CommandResult(0, stdout="0\n")
                if cmd[:2] == ["git", "rev-parse"] and cmd[2] == "HEAD":
                    return CommandResult(0, stdout="new222\n")
                if cmd[:3] == ["git", "merge-base", "--is-ancestor"]:
                    return CommandResult(0)
                if cmd[:2] == ["git", "log"]:
                    return CommandResult(0, stdout="")
                if cmd[:3] == ["git", "diff", "--stat"]:
                    return CommandResult(0, stdout=" src/app.py | 2 ++\n")
                if len(cmd) >= 2 and Path(str(cmd[1])).name == "spec.py":
                    payload = {
                        "ok": spec_ok,
                        "check_accepted_amendments": {
                            "ok": spec_ok,
                            "errors": [] if spec_ok else ["[SpecAcceptedAmendment] unacked"],
                            "amended_accepted_specs": [],
                            "conformance_promotions": [],
                        },
                    }
                    return CommandResult(0 if spec_ok else 1, stdout=json.dumps(payload))
                return CommandResult(0, stdout="")

            return _runner

        # 1. Non-SDID repos (no spec/ dir and no SDID toggles) skip gate cleanly across Profile A & B
        profile_configs = (
            ("profile_a", {"schema_version": "1.0", "train": {"base_branch": "integrate/train", "compileall_targets": ["src", "scripts"]}}),
            ("profile_b", {"schema_version": "1.0", "train": {"base_branch": "integrate/train", "compileall_targets": ["backend"]}}),
        )
        for label, cfg_doc in profile_configs:
            with self.subTest(profile=label), tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                (root / ".agents").mkdir()
                (root / ".agents" / "rule0.json").write_text(json.dumps(cfg_doc), encoding="utf-8")
                cfg = load_config(root, require_config=True)

                dry_calls: list[list[str]] = []
                dry_res = promote_main(base="integrate/train", dry_run=True, repo_dir=root, config=cfg, runner=_make_runner(dry_calls))
                self.assertEqual(dry_res["status"], "dry_run")
                self.assertIsNone(dry_res["promotion_gate_ok"])
                self.assertEqual(
                    dry_res["promotion_sdid_gate"],
                    {"status": "skipped", "reason": "no_spec_dir_or_sdid_gates"},
                )
                self.assertFalse(any(len(c) >= 2 and Path(str(c[1])).name == "spec.py" for c in dry_calls))

                live_calls: list[list[str]] = []
                live_res = promote_main(base="integrate/train", dry_run=False, repo_dir=root, config=cfg, runner=_make_runner(live_calls))
                self.assertEqual(live_res["status"], "promoted")
                self.assertTrue(live_res["pushed"])
                self.assertIsNone(live_res["promotion_gate_ok"])
                self.assertEqual(
                    live_res["promotion_sdid_gate"],
                    {"status": "skipped", "reason": "no_spec_dir_or_sdid_gates"},
                )
                self.assertFalse(any(len(c) >= 2 and Path(str(c[1])).name == "spec.py" for c in live_calls))
                self.assertIn(["git", "push", "origin", "integrate/train:main"], live_calls)

        # 2. Explicit SDID toggle (without spec/ dir) runs and enforces the promotion gate
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "spec": {"enforce_promotion_sdid_gate": True}}),
                encoding="utf-8",
            )
            cfg_enforced = load_config(root, require_config=True)

            ok_calls: list[list[str]] = []
            ok_res = promote_main(base="integrate/train", dry_run=True, repo_dir=root, config=cfg_enforced, runner=_make_runner(ok_calls, spec_ok=True))
            self.assertTrue(ok_res["promotion_gate_ok"])
            self.assertEqual(ok_res["promotion_sdid_gate"]["status"], "passed")
            self.assertTrue(any(len(c) >= 2 and Path(str(c[1])).name == "spec.py" for c in ok_calls))

            fail_calls: list[list[str]] = []
            with self.assertRaises(TrainSweepError) as ctx:
                promote_main(base="integrate/train", dry_run=False, repo_dir=root, config=cfg_enforced, runner=_make_runner(fail_calls, spec_ok=False))
            self.assertEqual(ctx.exception.details.get("stage"), "promotion_sdid_gate")
            self.assertFalse(any(c[:2] == ["git", "push"] for c in fail_calls))

        # 3. Existing spec/ directory (even with all toggles false) runs and enforces the promotion gate
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / "spec").mkdir()
            (root / ".agents" / "rule0.json").write_text(json.dumps({"schema_version": "1.0"}), encoding="utf-8")
            cfg_spec_dir = load_config(root, require_config=True)

            spec_calls: list[list[str]] = []
            res_spec = promote_main(base="integrate/train", dry_run=False, repo_dir=root, config=cfg_spec_dir, runner=_make_runner(spec_calls, spec_ok=True))
            self.assertTrue(res_spec["promotion_gate_ok"])
            self.assertTrue(any(len(c) >= 2 and Path(str(c[1])).name == "spec.py" for c in spec_calls))

            fail_spec_calls: list[list[str]] = []
            with self.assertRaises(TrainSweepError) as ctx_spec:
                promote_main(base="integrate/train", dry_run=False, repo_dir=root, config=cfg_spec_dir, runner=_make_runner(fail_spec_calls, spec_ok=False))
            self.assertEqual(ctx_spec.exception.details.get("stage"), "promotion_sdid_gate")
            self.assertFalse(any(c[:2] == ["git", "push"] for c in fail_spec_calls))

    def test_promotion_gate_surfaces_amended_accepted_specs_and_fails_closed_when_unacked(self) -> None:
        require_sdid(self)
        from sdid.spec import compile_index

        def _git(cwd: Path, *args: str) -> str:
            return subprocess.run(
                ["git", "-C", str(cwd), *args],
                capture_output=True,
                text=True,
                check=True,
                timeout=15.0,
            ).stdout.strip()

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            for rel in (
                ".agents",
                "spec/architecture",
                "spec/schemas",
                "spec/capabilities",
                "spec/decisions",
                "spec/contracts",
                "src/core",
                "tests",
            ):
                (root / rel).mkdir(parents=True, exist_ok=True)
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
                        "spec": {"spec_dir": "spec", "enforce_promotion_sdid_gate": True},
                    }
                ),
                encoding="utf-8",
            )
            (root / "spec" / "architecture" / "system_graph.json").write_text(
                json.dumps(
                    {
                        "nodes": [
                            {
                                "id": "core_kernel",
                                "name": "Core",
                                "tier": "core",
                                "purpose": "Core.",
                                "depends_on": [],
                                "forbidden_deps": [],
                                "capabilities": ["CAP-001"],
                                "module_globs": ["src/core/*.py"],
                            }
                        ]
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            (root / "spec" / "capabilities" / "CAP-001.md").write_text(
                "---\nid: CAP-001\ntitle: Core\nstatus: active\nowner_node: core_kernel\ntier: core\n"
                "schemas: []\ndecisions: [DEC-001, DEC-002]\ncontracts: []\nsource_issues: []\nsource_prs: []\n---\n"
                "## Purpose & Behavior\nCore.\n## Fail-Closed Invariants\nStrict.\n## Abstract Operator Affordances\nCLI.\n",
                encoding="utf-8",
            )
            dec1 = root / "spec" / "decisions" / "DEC-001.md"
            dec1.write_text(
                "---\nid: DEC-001\ntitle: Accepted ADR\nstatus: accepted\nevidence_refs: [issue:1]\n"
                'reopen_triggers: ["Latency budget breached"]\nanti_specs: []\ncapabilities: [CAP-001]\nsource_issues: [1]\nsource_prs: []\n---\n'
                "## Context & Evidence\nBaseline.\n## Decision\nOriginal decision.\n## Anti-Specs (Do Not Rebuild)\nNone.\n",
                encoding="utf-8",
            )
            dec2 = root / "spec" / "decisions" / "DEC-002.md"
            dec2.write_text(
                "---\nid: DEC-002\ntitle: Provisional ADR\nstatus: provisional\nevidence_refs: [issue:2]\n"
                'reopen_triggers: ["Change"]\nanti_specs: []\ncapabilities: [CAP-001]\nsource_issues: [2]\nsource_prs: []\n---\n'
                "## Context & Evidence\nDraft.\n## Decision\nProvisional.\n## Anti-Specs (Do Not Rebuild)\nNone.\n",
                encoding="utf-8",
            )
            (root / "src" / "core" / "engine.py").write_text("VAL = 1\n", encoding="utf-8")
            (root / "tests" / "test_core.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
            self.assertTrue(compile_index(root)["ok"])

            _git(root, "init", "-b", "main")
            _git(root, "config", "user.email", "test@example.com")
            _git(root, "config", "user.name", "Test")
            _git(root, "add", "-A")
            _git(root, "commit", "-m", "chore: baseline main")
            _git(root, "checkout", "-b", "integrate/train")

            # 1. Unacked edit to already-accepted DEC-001: default gate passes and surfaces amended_accepted_specs
            dec1.write_text(
                dec1.read_text(encoding="utf-8").replace("Original decision.", "Changed decision without rationale."),
                encoding="utf-8",
            )
            self.assertTrue(compile_index(root)["ok"])
            cfg = load_config(root, require_config=True)
            gate_out = io.StringIO()
            with redirect_stdout(gate_out):
                rc_default = train_main(["--repo-dir", str(root), "--check-promotion-gate", "--base-ref", "main"])
            self.assertEqual(rc_default, 0, gate_out.getvalue())
            parsed_default = json.loads(gate_out.getvalue())
            self.assertTrue(parsed_default["promotion_sdid_ok"])
            self.assertEqual(len(parsed_default["amended_accepted_specs"]), 1)
            self.assertEqual(parsed_default["amended_accepted_specs"][0]["id"], "DEC-001")
            self.assertFalse(parsed_default["amended_accepted_specs"][0]["has_evidence_rationale"])

            # 2. Strict --fail-on-unacked-accepted-amendment fails closed on unacked edit
            with self.assertRaises(TrainSweepError) as ctx_unacked:
                run_promotion_sdid_gate(
                    repo_dir=root,
                    config=cfg,
                    base_ref="main",
                    fail_on_unacked_accepted_amendment=True,
                )
            self.assertIn("[SpecAcceptedAmendment]", str(ctx_unacked.exception))
            self.assertEqual(len(ctx_unacked.exception.details["amended_accepted_specs"]), 1)
            self.assertEqual(ctx_unacked.exception.details["amended_accepted_specs"][0]["id"], "DEC-001")

            # 3. Adding existing test: rationale satisfies --fail-on-unacked-accepted-amendment
            dec1.write_text(
                dec1.read_text(encoding="utf-8").replace(
                    "Changed decision without rationale.",
                    "Changed decision verified by test:tests/test_core.py.",
                ),
                encoding="utf-8",
            )
            self.assertTrue(compile_index(root)["ok"])
            strict_ok = run_promotion_sdid_gate(
                repo_dir=root,
                config=cfg,
                base_ref="main",
                fail_on_unacked_accepted_amendment=True,
            )
            self.assertTrue(strict_ok["promotion_sdid_ok"])
            self.assertEqual(len(strict_ok["amended_accepted_specs"]), 1)
            self.assertTrue(strict_ok["amended_accepted_specs"][0]["has_evidence_rationale"])
            self.assertIn("test:tests/test_core.py", strict_ok["amended_accepted_specs"][0]["rationale_signals"])

            # 4. Promoting provisional DEC-002 -> accepted without verification_tests fails closed even without strict flag
            dec2.write_text(
                dec2.read_text(encoding="utf-8").replace("status: provisional", "status: accepted"),
                encoding="utf-8",
            )
            self.assertTrue(compile_index(root)["ok"])
            with self.assertRaises(TrainSweepError) as ctx_vtests:
                run_promotion_sdid_gate(repo_dir=root, config=cfg, base_ref="main")
            self.assertIn("[SpecVerificationTests]", str(ctx_vtests.exception))


if __name__ == "__main__":
    unittest.main()
