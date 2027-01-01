"""Dual-profile tests for per-function LOC/cyclomatic-complexity guard (#400) and Mode B P1 oscillation breaker (#401)."""

from __future__ import annotations

import ast
import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from rule0._guard_ast import (
    compute_function_cyclomatic_complexity,
    compute_function_lines,
    matches_any_posix_glob,
)
from rule0.config import ConfigError, load_config
from rule0.guard import audit_diff_rule0_invariants as check_diff
from rule0.guard import audit_repo_rule0_invariants as check_repo
from rule0.review_pack import evaluate_cold_audit_oscillation, main as review_pack_main


def _init_git_repo(root: Path) -> None:
    subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True, timeout=15.0)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.com"], check=True, capture_output=True, timeout=15.0)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "Test User"], check=True, capture_output=True, timeout=15.0)


def _git_commit_all(root: Path, message: str) -> None:
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True, timeout=15.0)
    subprocess.run(["git", "-C", str(root), "commit", "-m", message], check=True, capture_output=True, timeout=15.0)


def _write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _complex_function_source(name: str = "over_branchy") -> str:
    return (
        f"def {name}(items, mode):\n"
        "    total = 0\n"
        "    for item in items:\n"
        "        if item > 0 and mode == 'a':\n"
        "            total += item\n"
        "        elif item < 0 or mode == 'b':\n"
        "            total -= item\n"
        "        else:\n"
        "            total += 1 if item == 0 else 2\n"
        "    if total > 10:\n"
        "        return total\n"
        "    return 0\n"
    )


class TestFunctionComplexityGuardDualProfile(unittest.TestCase):
    def test_cyclomatic_complexity_excludes_nested_defs_and_counts_match_cases(self) -> None:
        src = (
            "def outer(x, vals):\n"
            "    def inner(y):\n"
            "        if y > 0 and y < 10:\n"
            "            return y\n"
            "        return 0\n"
            "    evens = [v for v in vals if v % 2 == 0]\n"
            "    match x:\n"
            "        case 1:\n"
            "            return len(evens)\n"
            "        case 2 if len(evens) > 0:\n"
            "            return inner(x)\n"
            "        case _ if x < 0:\n"
            "            return -1\n"
            "        case _:\n"
            "            return 0\n"
        )
        tree = ast.parse(src)
        outer = tree.body[0]
        assert isinstance(outer, ast.FunctionDef)
        inner = outer.body[0]
        assert isinstance(inner, ast.FunctionDef)
        # outer: base(1) + comprehension if(1) + case 1(1) + case 2(1) + guarded wildcard(1) = 5
        self.assertEqual(compute_function_cyclomatic_complexity(outer), 5)
        # inner: base(1) + if(1) + and(1) = 3
        self.assertEqual(compute_function_cyclomatic_complexity(inner), 3)
        self.assertEqual(compute_function_lines(outer), 15)
        self.assertEqual(compute_function_lines(inner), 4)

    def test_posix_glob_matching_for_guard_modules(self) -> None:
        globs = ("scripts/rule0_*checks*.py", "scripts/*_guard*.py", "backend/**/custom_*_guard.py")
        self.assertTrue(matches_any_posix_glob("scripts/rule0_repo_checks.py", globs))
        self.assertTrue(matches_any_posix_glob("scripts/ast_guard_extra.py", globs))
        self.assertTrue(matches_any_posix_glob("backend/app/custom_io_guard.py", globs))
        # Single '*' must not cross '/' directory boundaries
        self.assertFalse(matches_any_posix_glob("scripts/sub/ast_guard_extra.py", globs))
        self.assertFalse(matches_any_posix_glob("src/service.py", globs))

    def test_profile_a_guard_module_stricter_ceiling_and_rule0_ok_exemption(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_json(
                root / ".agents/rule0.json",
                {
                    "schema_version": "1.0",
                    "repo_name": "profile_a_repo",
                    "rule0": {
                        "scan_dirs": ["src", "scripts"],
                        "strict_src_dirs": ["src"],
                        "max_function_lines": 50,
                        "max_cyclomatic_complexity": 12,
                        "guard_max_function_lines": 10,
                        "guard_max_cyclomatic_complexity": 4,
                    },
                },
            )
            (root / "src").mkdir(parents=True, exist_ok=True)
            (root / "scripts").mkdir(parents=True, exist_ok=True)
            # In src/, complexity=8 is <= 12 and 12 lines <= 50 -> clean
            (root / "src/worker.py").write_text(_complex_function_source("handle_work"), encoding="utf-8")
            # In scripts/rule0_repo_checks.py (guard module), complexity=8 > 4 AND 12 lines > 10 -> flagged
            (root / "scripts/rule0_repo_checks.py").write_text(
                _complex_function_source("bespoke_cfg_guard"), encoding="utf-8"
            )

            viols = check_repo(root, use_cache=False)
            self.assertEqual(len(viols), 1, viols)
            self.assertIn("[FunctionComplexity]", viols[0])
            self.assertIn("scripts/rule0_repo_checks.py:1", viols[0])
            self.assertIn("Trusted Choke-Point / Gateway", viols[0])

            # Adding `# rule0-ok:` on the def line exempts cleanly
            exempt_src = _complex_function_source("bespoke_cfg_guard").replace(
                "def bespoke_cfg_guard(items, mode):",
                "def bespoke_cfg_guard(items, mode):  # rule0-ok: intentional boundary state machine",
            )
            (root / "scripts/rule0_repo_checks.py").write_text(exempt_src, encoding="utf-8")
            self.assertEqual(check_repo(root, use_cache=False), [])

    def test_profile_b_monorepo_ratchet_locked_clean_paths_and_diff_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            _write_json(
                root / ".agents/rule0.json",
                {
                    "schema_version": "1.0",
                    "repo_name": "profile_b_monorepo",
                    "rule0": {
                        "scan_dirs": ["backend/src", "scripts"],
                        "strict_src_dirs": ["backend/src"],
                        "max_cyclomatic_complexity": 4,
                        "locked_clean_paths": ["backend/src/core"],
                        "ratchet_caps": {"function_complexity": 1},
                    },
                },
            )
            (root / "backend/src/legacy").mkdir(parents=True, exist_ok=True)
            (root / "backend/src/core").mkdir(parents=True, exist_ok=True)
            (root / "backend/src/legacy/old.py").write_text(_complex_function_source("legacy_fn"), encoding="utf-8")
            (root / "backend/src/core/clean.py").write_text("def ok(x):\n    return x + 1\n", encoding="utf-8")
            _git_commit_all(root, "initial baseline")

            # Ratchet cap of 1 allows the 1 legacy violation
            self.assertEqual(check_repo(root, use_cache=False), [])

            # Adding a complex function under locked_clean_paths fails BOTH check_repo and check_diff
            (root / "backend/src/core/clean.py").write_text(_complex_function_source("bad_core"), encoding="utf-8")
            repo_viols = check_repo(root, use_cache=False)
            self.assertTrue(any("[LockedCleanPath] [FunctionComplexity]" in v for v in repo_viols), repo_viols)

            diff_viols = check_diff(root, base_ref="HEAD", use_cache=False)
            self.assertTrue(any("[Diff FunctionComplexity]" in v and "bad_core" in v for v in diff_viols), diff_viols)

    def test_cache_invalidation_async_compound_nesting_and_decorator_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            cfg_path = root / ".agents/rule0.json"
            _write_json(
                cfg_path,
                {
                    "schema_version": "1.0",
                    "repo_name": "cache_edge_repo",
                    "rule0": {
                        "scan_dirs": ["src"],
                        "strict_src_dirs": ["src"],
                        "use_ast_cache": True,
                        "max_cyclomatic_complexity": 10,
                    },
                },
            )
            (root / "src").mkdir(parents=True, exist_ok=True)
            mod_src = (
                "def _deco(fn):\n"
                "    return fn\n\n"
                "if True:\n"
                "    async def hidden_in_if(items, mode):\n"
                "        total = 0\n"
                "        for item in items:\n"
                "            if item > 0 and mode == 'a':\n"
                "                total += item\n"
                "            elif item < 0 or mode == 'b':\n"
                "                total -= item\n"
                "        return total\n\n"
                "@_deco  # rule0-ok: decorated legacy boundary\n"
                + _complex_function_source("decorated_fn")
            )
            (root / "src/app.py").write_text(mod_src, encoding="utf-8")
            _git_commit_all(root, "initial")

            # Warm AST cache with ceiling=10 -> passes
            self.assertEqual(check_repo(root, use_cache=True), [])

            # Tighten ceiling to 4 -> cache key MUST invalidate and catch async def nested inside `if:`
            _write_json(
                cfg_path,
                {
                    "schema_version": "1.0",
                    "repo_name": "cache_edge_repo",
                    "rule0": {
                        "scan_dirs": ["src"],
                        "strict_src_dirs": ["src"],
                        "use_ast_cache": True,
                        "max_cyclomatic_complexity": 4,
                    },
                },
            )
            viols = check_repo(root, use_cache=True)
            self.assertEqual(len(viols), 1, viols)
            self.assertIn("hidden_in_if", viols[0])

            # Removing `# rule0-ok:` from the decorator line above `def` MUST be caught by check_diff
            (root / "src/app.py").write_text(
                mod_src.replace("@_deco  # rule0-ok: decorated legacy boundary", "@_deco"),
                encoding="utf-8",
            )
            diff_viols = check_diff(root, base_ref="HEAD", use_cache=False)
            self.assertTrue(
                any("[Diff FunctionComplexity]" in v and "decorated_fn" in v for v in diff_viols),
                diff_viols,
            )

    def test_config_validation_rejects_invalid_complexity_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for bad_rule0 in (
                {"max_cyclomatic_complexity": 1},
                {"guard_max_function_lines": 5},
                {"max_function_lines": True},
                {"max_cyclomatic_complexity": False},
            ):
                _write_json(
                    root / ".agents/rule0.json",
                    {
                        "schema_version": "1.0",
                        "repo_name": "bad_cfg",
                        "rule0": bad_rule0,
                    },
                )
                with self.assertRaises(ConfigError):
                    load_config(root)


class TestColdAuditOscillationCircuitBreaker(unittest.TestCase):
    def test_oscillation_trajectories(self) -> None:
        # Empty & initial
        self.assertEqual(evaluate_cold_audit_oscillation([])["status"], "INITIAL")
        self.assertFalse(evaluate_cold_audit_oscillation([4])["triggered"])

        # Strictly converging & converged
        conv = evaluate_cold_audit_oscillation([5, 3, 1])
        self.assertEqual(conv["status"], "CONVERGING")
        self.assertFalse(conv["triggered"])

        done = evaluate_cold_audit_oscillation([5, 6, 3, 0])
        self.assertEqual(done["status"], "CONVERGED")
        self.assertFalse(done["triggered"])

        # Immediate upward rebound triggers circuit-breaker
        rebound = evaluate_cold_audit_oscillation([5, 6])
        self.assertEqual(rebound["status"], "CIRCUIT_BREAKER_TRIGGERED")
        self.assertTrue(rebound["triggered"])
        self.assertTrue(any("upward_rebound" in r for r in rebound["reasons"]))

        # Post-rebound plateau (didn't drop below pre-rebound floor) stays triggered
        plateau = evaluate_cold_audit_oscillation([5, 6, 5])
        self.assertTrue(plateau["triggered"])
        self.assertTrue(any("post_rebound_plateau" in r for r in plateau["reasons"]))

        # Rebound from 0 (regression after clean pass) triggers immediately
        rebound_zero = evaluate_cold_audit_oscillation([0, 3])
        self.assertEqual(rebound_zero["status"], "CIRCUIT_BREAKER_TRIGGERED")
        self.assertTrue(rebound_zero["triggered"])
        self.assertFalse(evaluate_cold_audit_oscillation([0, 3, 0])["triggered"])

        # Dropping strictly below pre-rebound floor recovers cleanly, and a single flat round
        # after recovery does NOT spuriously trigger when max_stalled_transitions=2
        rec = evaluate_cold_audit_oscillation([5, 6, 2])
        self.assertEqual(rec["status"], "RECOVERING")
        self.assertFalse(rec["triggered"])
        rec_flat = evaluate_cold_audit_oscillation([5, 6, 2, 2], max_stalled_transitions=2)
        self.assertEqual(rec_flat["status"], "RECOVERING")
        self.assertFalse(rec_flat["triggered"])
        rec_stalled = evaluate_cold_audit_oscillation([5, 6, 2, 2, 2], max_stalled_transitions=2)
        self.assertTrue(rec_stalled["triggered"])

        # Consecutive flat stall (>= max_stalled_transitions=2) triggers
        flat_once = evaluate_cold_audit_oscillation([4, 3, 3])
        self.assertFalse(flat_once["triggered"])
        flat_twice = evaluate_cold_audit_oscillation([4, 3, 3, 3])
        self.assertTrue(flat_twice["triggered"])
        self.assertTrue(any("non_decreasing_stall" in r for r in flat_twice["reasons"]))

    def test_oscillation_fail_closed_on_invalid_inputs(self) -> None:
        with self.assertRaises(ValueError):
            evaluate_cold_audit_oscillation([-1, 0])
        with self.assertRaises(ValueError):
            evaluate_cold_audit_oscillation([True])  # type: ignore[list-item]
        with self.assertRaises(ValueError):
            evaluate_cold_audit_oscillation([3, 3], max_stalled_transitions=0)

    def test_review_pack_cli_check_cold_audit_oscillation(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc_trigger = review_pack_main(["--check-cold-audit-oscillation", "5,6,6", "--json"])
        self.assertEqual(rc_trigger, 1)
        payload = json.loads(buf.getvalue())
        self.assertFalse(payload["ok"])
        self.assertTrue(payload["triggered"])
        self.assertEqual(payload["status"], "CIRCUIT_BREAKER_TRIGGERED")

        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            rc_ok = review_pack_main(["--check-cold-audit-oscillation", "5 3 1 0", "--json"])
        self.assertEqual(rc_ok, 0)
        payload2 = json.loads(buf2.getvalue())
        self.assertTrue(payload2["ok"])
        self.assertEqual(payload2["status"], "CONVERGED")

        # Fail-closed CLI validation on empty CSV slots, Unicode digits, and bad --max-stalled-rounds
        for bad_argv in (
            ["--check-cold-audit-oscillation", "5,,6", "--json"],
            ["--check-cold-audit-oscillation", "5,²", "--json"],
            ["--check-cold-audit-oscillation", "5,٣", "--json"],
            ["--check-cold-audit-oscillation", "3,3", "--max-stalled-rounds", "0", "--json"],
        ):
            bad_buf = io.StringIO()
            with contextlib.redirect_stdout(bad_buf):
                rc_bad = review_pack_main(bad_argv)
            self.assertEqual(rc_bad, 1, bad_argv)
            self.assertFalse(json.loads(bad_buf.getvalue())["ok"])


if __name__ == "__main__":
    unittest.main()
