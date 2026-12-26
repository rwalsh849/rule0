"""Unit tests for DEC-014 pure-stdlib AST diff conditional-guard micro-mutation (`--mutate-diff`)."""

from __future__ import annotations

import ast
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import tempfile
from typing import Mapping, Sequence
import unittest

from rule0._guard_test_mutation import (
    audit_diff_mutations,
    collect_diff_changed_src_lines,
    enumerate_file_mutants,
    parse_unified_diff_added_lines,
    select_mutation_test_command,
)
from rule0.config import load_config
from rule0.test_audit import build_parser, main as audit_main


def _git(root: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=15.0,
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return proc.stdout


def _init_git_repo(root: Path) -> None:
    _git(root, "init", "-b", "main")
    _git(root, "config", "user.email", "tester@example.com")
    _git(root, "config", "user.name", "Rule0 Tester")


def _commit_all(root: Path, message: str) -> None:
    _git(root, "add", "-A")
    _git(root, "commit", "-m", message)


def _write_profile_a_config(root: Path) -> None:
    (root / ".agents").mkdir(parents=True, exist_ok=True)
    (root / ".agents" / "rule0.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "repo_name": "profile-a-mutation-demo",
                "rule0": {
                    "scan_dirs": ["src", "scripts"],
                    "strict_src_dirs": ["src"],
                },
                "test_audit": {
                    "test_dirs": ["tests"],
                },
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "scripts").mkdir(parents=True, exist_ok=True)
    (root / "tests").mkdir(parents=True, exist_ok=True)


def _write_profile_b_config(root: Path) -> None:
    (root / ".agents").mkdir(parents=True, exist_ok=True)
    (root / ".agents" / "rule0.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "repo_name": "profile-b-mutation-monorepo",
                "rule0": {
                    "scan_dirs": ["backend", "frontend/src"],
                    "strict_src_dirs": ["backend"],
                },
                "test_audit": {
                    "test_dirs": ["backend/tests", "tests"],
                },
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "backend" / "tests").mkdir(parents=True, exist_ok=True)
    (root / "frontend" / "src").mkdir(parents=True, exist_ok=True)
    (root / "tests").mkdir(parents=True, exist_ok=True)


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    build_parser().parse_args(argv)
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        rc = audit_main(argv)
    return rc, out_buf.getvalue(), err_buf.getvalue()


class TestAstDiffMutatorInProcess(unittest.TestCase):
    def test_parse_unified_diff_added_lines_handles_hunks_and_skips_pure_deletions(self) -> None:
        sample_diff = (
            "diff --git a/src/alpha.py b/src/alpha.py\n"
            "--- a/src/alpha.py\n"
            "+++ b/src/alpha.py\n"
            "@@ -4,0 +5 @@ def f():\n"
            "+    return x == 1\n"
            "@@ -10,2 +12,3 @@ def g():\n"
            "+    if a and b:\n"
            "+        return True\n"
            "+    return False\n"
            "@@ -22,4 +25,0 @@ def pure_delete():\n"
            "-    old = 1\n"
            "diff --git a/src/gone.py b/src/gone.py\n"
            "--- a/src/gone.py\n"
            "+++ /dev/null\n"
            "@@ -1,3 +0,0 @@\n"
            "-x = 1\n"
        )
        parsed = parse_unified_diff_added_lines(sample_diff)
        self.assertEqual(set(parsed.keys()), {"src/alpha.py"})
        self.assertEqual(parsed["src/alpha.py"], {5, 12, 13, 14})
        self.assertNotIn(25, parsed["src/alpha.py"])

    def test_enumerates_all_operator_flips_unicode_offsets_and_sorts_deterministically(self) -> None:
        source = (
            "def evaluate(a, b, items, tok, flag):\n"
            "    note = 'em—dash' ; eq_ok = (a == b) and (a != 0)\n"
            "    ord_ok = (a < b) or (a >= 1) or (b <= 9) or (b > 2)\n"
            "    id_ok = (tok is None) or (tok is not False)\n"
            "    mem_ok = (a in items) and (b not in items)\n"
            "    neg_ok = not flag\n"
            "    if eq_ok and ord_ok:\n"
            "        return True\n"
            "    if True:\n"
            "        _ = 1 if mem_ok else 0\n"
            "    return False\n"
        )
        changed = set(range(1, len(source.splitlines()) + 1))
        mutants = enumerate_file_mutants(source, "src/eval_ops.py", changed)
        self.assertGreaterEqual(len(mutants), 18)
        self.assertEqual(mutants, sorted(mutants, key=lambda m: m.sort_key()))

        flips = {(m.kind, m.operator_from, m.operator_to) for m in mutants}
        expected_flips = {
            ("compare_flip", "==", "!="),
            ("compare_flip", "!=", "=="),
            ("compare_flip", "<", ">="),
            ("compare_flip", ">=", "<"),
            ("compare_flip", "<=", ">"),
            ("compare_flip", ">", "<="),
            ("compare_flip", "is", "is not"),
            ("compare_flip", "is not", "is"),
            ("compare_flip", "in", "not in"),
            ("compare_flip", "not in", "in"),
            ("boolop_flip", "and", "or"),
            ("boolop_flip", "or", "and"),
            ("unary_not_strip", "not", "strip_not"),
            ("if_force_true", "if <cond>", "True"),
            ("if_force_false", "if <cond>", "False"),
            ("if_force_true", "ifexp <cond>", "True"),
            ("if_force_false", "ifexp <cond>", "False"),
            ("return_bool_flip", "return True", "return False"),
            ("return_bool_flip", "return False", "return True"),
        }
        self.assertTrue(expected_flips.issubset(flips), expected_flips - flips)

        # Already-constant `if True:` on line 9 must NOT generate redundant if_force_* mutants
        line9_mutants = [m for m in mutants if m.line == 9]
        self.assertEqual(line9_mutants, [])

        # Every generated mutant must be valid Python AST and distinct from original source
        for cand in mutants:
            self.assertNotEqual(cand.mutated_source, source)
            ast.parse(cand.mutated_source, filename="src/eval_ops.py")

    def test_skips_unchanged_lines_type_checking_main_guard_and_valid_rule0_ok_only(self) -> None:
        source = (
            '"""Docstring mentioning a == b and if cond: return True."""\n'
            "from typing import TYPE_CHECKING\n"
            "if TYPE_CHECKING:\n"
            "    x_tc = 1 == 2\n"
            "def unchanged_fn(x: int) -> bool:\n"
            "    if x == 10:\n"
            "        return True\n"
            "    return False\n"
            "def changed_fn(x: int, y: int) -> bool:\n"
            "    inline_exempt = x == 1  # rule0-ok: intentional defensive check\n"
            "    must_still_mutate = y == 2\n"
            "    # rule0-ok: preceding standalone exemption reason\n"
            "    if x < 0:\n"
            "        return False\n"
            "    # rule0-ok\n"
            "    if y < 0:\n"
            "        return True\n"
            "    return inline_exempt and must_still_mutate\n"
            "if __name__ == '__main__':\n"
            "    if changed_fn(1, 2):\n"
            "        print('ok')\n"
        )
        # Mark TYPE_CHECKING, changed_fn, and __main__ lines as changed, leaving unchanged_fn untouched
        changed = {1, 2, 3, 4, *range(9, 22)}
        mutants = enumerate_file_mutants(source, "src/exemptions.py", changed)
        mutated_lines = {m.line for m in mutants}

        # Unchanged lines (5..8), TYPE_CHECKING (3..4), __main__ (19..21), and valid rule0-ok (10, 13..14) excluded
        for excluded_ln in (1, 3, 4, 6, 7, 8, 10, 13, 19, 20):
            self.assertNotIn(excluded_ln, mutated_lines)

        # Line 11 (immediately following inline rule0-ok on line 10) and line 16 (bare `# rule0-ok`) MUST mutate
        self.assertIn(11, mutated_lines)
        self.assertIn(16, mutated_lines)
        self.assertIn(18, mutated_lines)


class TestMutationControlsAndValidation(unittest.TestCase):
    def test_max_mutants_cap_and_baseline_failure_abort_before_mutants(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _write_profile_a_config(root)
            _init_git_repo(root)
            (root / "src" / "policy.py").write_text(
                "def allow(x: int) -> bool:\n    return True\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_policy.py").write_text(
                "import unittest\nfrom src.policy import allow\n"
                "class TestPolicy(unittest.TestCase):\n"
                "    def test_allow(self) -> None:\n"
                "        self.assertTrue(allow(1))\n",
                encoding="utf-8",
            )
            _commit_all(root, "initial baseline")
            _git(root, "checkout", "-b", "feat/multi-guards")

            (root / "src" / "policy.py").write_text(
                "def allow(x: int, y: int = 1, active: bool = True) -> bool:\n"
                "    if not active:\n"
                "        return False\n"
                "    if x >= 0 and y > 0:\n"
                "        return x == y\n"
                "    return False\n",
                encoding="utf-8",
            )

            calls: list[str] = []

            def fake_killing_runner(
                cmd: Sequence[str],
                cwd: Path,
                env: Mapping[str, str],
                timeout_s: float,
            ) -> subprocess.CompletedProcess[str]:
                py_path = env.get("PYTHONPATH", "")
                is_overlay = "rule0-mutate-" in py_path
                calls.append("mutant" if is_overlay else "baseline")
                # Baseline passes (rc=0); first 2 mutants killed (rc=1); 3rd mutant survives (rc=0)
                rc = 0 if (not is_overlay or len(calls) == 4) else 1
                return subprocess.CompletedProcess(list(cmd), rc, stdout="", stderr="")

            report = audit_diff_mutations(
                root,
                base_ref="main",
                max_mutants=3,
                min_mutation_score=0.6,
                runner_fn=fake_killing_runner,
            )
            self.assertTrue(report["ok"])
            self.assertEqual(calls, ["baseline", "mutant", "mutant", "mutant"])
            self.assertGreater(report["total_candidates"], 3)
            self.assertEqual(report["total_evaluated"], 3)
            self.assertEqual(report["capped_skipped"], report["total_candidates"] - 3)
            self.assertTrue(report["truncated_by_max_mutants"])
            self.assertEqual(report["killed"], 2)
            self.assertEqual(report["survived"], 1)
            self.assertEqual(len(report["survivors"]), 1)

            # Failing unmutated baseline must fail closed immediately without running any mutants
            fail_calls: list[str] = []

            def failing_baseline_runner(
                cmd: Sequence[str],
                cwd: Path,
                env: Mapping[str, str],
                timeout_s: float,
            ) -> subprocess.CompletedProcess[str]:
                fail_calls.append("call")
                return subprocess.CompletedProcess(list(cmd), 1, stdout="", stderr="AssertionError: broken baseline")

            with self.assertRaisesRegex(ValueError, "Unmutated baseline tests failed"):
                audit_diff_mutations(root, base_ref="main", max_mutants=3, runner_fn=failing_baseline_runner)
            self.assertEqual(len(fail_calls), 1)

    def test_cli_fails_closed_on_missing_base_ref_and_invalid_numeric_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _write_profile_a_config(root)
            _init_git_repo(root)
            (root / "src" / "stub.py").write_text("X = 1\n", encoding="utf-8")
            (root / "tests" / "test_stub.py").write_text(
                "import unittest\nclass T(unittest.TestCase):\n    def test_x(self):\n        self.assertEqual(1, 1)\n",
                encoding="utf-8",
            )
            _commit_all(root, "init")

            rc_no_ref, _out, err_no_ref = _run_cli(["--repo-root", str(root), "--mutate-diff"])
            self.assertEqual(rc_no_ref, 1)
            self.assertIn("--mutate-diff requires --base-ref", err_no_ref)

            rc_bad_ref, out_bad_ref, _err = _run_cli(
                ["--repo-root", str(root), "--mutate-diff", "--base-ref", "no-such-branch", "--json"]
            )
            self.assertEqual(rc_bad_ref, 1)
            self.assertIn("Cannot resolve --base-ref", json.loads(out_bad_ref)["error"])

            rc_cap, _out, err_cap = _run_cli(
                ["--repo-root", str(root), "--mutate-diff", "--base-ref", "main", "--max-mutants", "0"]
            )
            self.assertEqual(rc_cap, 1)
            self.assertIn("--max-mutants", err_cap)

            rc_score, _out, err_score = _run_cli(
                ["--repo-root", str(root), "--mutate-diff", "--base-ref", "main", "--min-mutation-score", "1.5"]
            )
            self.assertEqual(rc_score, 1)
            self.assertIn("--min-mutation-score", err_score)

            rc_timeout, _out, err_timeout = _run_cli(
                ["--repo-root", str(root), "--mutate-diff", "--base-ref", "main", "--mutant-timeout-s", "-2.0"]
            )
            self.assertEqual(rc_timeout, 1)
            self.assertIn("--mutant-timeout-s", err_timeout)


class TestEndToEndSubprocessOverlayDualProfiles(unittest.TestCase):
    def test_profile_a_strong_tests_kill_all_mutants_and_keep_worktree_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _write_profile_a_config(root)
            _init_git_repo(root)
            (root / "src" / "gate.py").write_text(
                "def can_publish(score: int) -> str:\n    return 'denied'\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_gate.py").write_text(
                "import unittest\nfrom src.gate import can_publish\n"
                "class TestGate(unittest.TestCase):\n"
                "    def test_denied(self) -> None:\n"
                "        self.assertEqual(can_publish(0), 'denied')\n",
                encoding="utf-8",
            )
            _commit_all(root, "base commit")
            _git(root, "checkout", "-b", "feat/score-gate")

            new_gate_src = (
                "def can_publish(score: int) -> str:\n"
                "    if score >= 80:\n"
                "        return 'approved'\n"
                "    return 'denied'\n"
            )
            (root / "src" / "gate.py").write_text(new_gate_src, encoding="utf-8")
            (root / "tests" / "test_gate.py").write_text(
                "import unittest\nfrom src.gate import can_publish\n"
                "class TestGate(unittest.TestCase):\n"
                "    def test_boundary_and_branches(self) -> None:\n"
                "        self.assertEqual(can_publish(79), 'denied')\n"
                "        self.assertEqual(can_publish(80), 'approved')\n"
                "        self.assertEqual(can_publish(95), 'approved')\n",
                encoding="utf-8",
            )
            _commit_all(root, "add tested score threshold")

            rc, out_json, err = _run_cli(
                [
                    "--repo-root",
                    str(root),
                    "--mutate-diff",
                    "--base-ref",
                    "main",
                    "--min-mutation-score",
                    "1.0",
                    "--json",
                ]
            )
            self.assertEqual(rc, 0, err or out_json)
            doc = json.loads(out_json)
            self.assertTrue(doc["ok"])
            ms = doc["mutation_summary"]
            self.assertEqual(ms["total_evaluated"], 3)
            self.assertEqual(ms["killed"], 3)
            self.assertEqual(ms["survived"], 0)
            self.assertEqual(ms["score"], 1.0)
            self.assertEqual(ms["survivors"], [])
            self.assertIn("Diff Guard Mutation Score: 3/3 changed branches killed (100.0%)", ms["summary_line"])

            # Working tree must remain 100% clean and byte-for-byte identical
            self.assertEqual(_git(root, "status", "--porcelain").strip(), "")
            self.assertEqual((root / "src" / "gate.py").read_text(encoding="utf-8"), new_gate_src)

    def test_profile_b_monorepo_reports_surviving_branch_and_fails_threshold(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _write_profile_b_config(root)
            _init_git_repo(root)
            (root / "backend" / "orders").mkdir(parents=True, exist_ok=True)
            (root / "backend" / "__init__.py").write_text("", encoding="utf-8")
            (root / "backend" / "orders" / "__init__.py").write_text("", encoding="utf-8")
            (root / "backend" / "orders" / "currency.py").write_text(
                "def cents(amount: int) -> int:\n    return amount * 100\n",
                encoding="utf-8",
            )
            (root / "backend" / "orders" / "discount.py").write_text(
                "from backend.orders.currency import cents\n"
                "def final_cents(amount: int) -> int:\n"
                "    return cents(amount)\n",
                encoding="utf-8",
            )
            (root / "backend" / "tests" / "test_discount.py").write_text(
                "import unittest\nfrom backend.orders.discount import final_cents\n"
                "class TestDiscount(unittest.TestCase):\n"
                "    def test_standard_price(self) -> None:\n"
                "        self.assertEqual(final_cents(10), 1000)\n",
                encoding="utf-8",
            )
            _commit_all(root, "base monorepo")
            _git(root, "checkout", "-b", "feat/vip-branch")

            # Add `if vip:` branch, but never test `vip=True` in `test_discount.py`!
            (root / "backend" / "orders" / "discount.py").write_text(
                "from backend.orders.currency import cents\n"
                "def final_cents(amount: int, vip: bool = False) -> int:\n"
                "    if vip:\n"
                "        return cents(amount) // 2\n"
                "    return cents(amount)\n",
                encoding="utf-8",
            )
            _commit_all(root, "add untested vip branch")

            rc, out_txt, err = _run_cli(
                [
                    "--repo-root",
                    str(root),
                    "--mutate-diff",
                    "--base-ref",
                    "main",
                    "--min-mutation-score",
                    "1.0",
                ]
            )
            self.assertEqual(rc, 1, out_txt or err)
            self.assertIn("Diff Guard Mutation Score: 1/2 changed branches killed (50.0%)", out_txt)
            self.assertIn("SURVIVED backend/orders/discount.py:3:", out_txt)
            self.assertIn("[if_force_false]", out_txt)
            self.assertIn("MUTATION VIOLATION: [TestMutationScoreBelowThreshold]", out_txt)
            self.assertEqual(_git(root, "status", "--porcelain").strip(), "")

    def test_vacuous_diff_with_zero_changed_guards_passes_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _write_profile_a_config(root)
            _init_git_repo(root)
            (root / "src" / "constants.py").write_text("APP_TITLE = 'v1'\n", encoding="utf-8")
            (root / "tests" / "test_constants.py").write_text(
                "import unittest\nfrom src.constants import APP_TITLE\n"
                "class TestConstants(unittest.TestCase):\n"
                "    def test_title(self) -> None:\n"
                "        self.assertTrue(bool(APP_TITLE))\n",
                encoding="utf-8",
            )
            _commit_all(root, "base")
            _git(root, "checkout", "-b", "chore/update-label")
            (root / "src" / "constants.py").write_text(
                "APP_TITLE = 'updated'\nMAX_ITEMS = 50\n",
                encoding="utf-8",
            )
            _commit_all(root, "update constants only")

            rc, out_json, err = _run_cli(
                [
                    "--repo-root",
                    str(root),
                    "--mutate-diff",
                    "--base-ref",
                    "main",
                    "--min-mutation-score",
                    "1.0",
                    "--json",
                ]
            )
            self.assertEqual(rc, 0, err or out_json)
            ms = json.loads(out_json)["mutation_summary"]
            self.assertEqual(ms["total_evaluated"], 0)
            self.assertEqual(ms["killed"], 0)
            self.assertEqual(ms["score"], 1.0)
            self.assertEqual(ms["summary_line"], "Diff Guard Mutation Score: 0/0 changed branches killed (100.0%)")

    def test_timeout_kills_hung_mutant_and_selects_dec009_spec_verification_tests(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _write_profile_a_config(root)
            (root / "spec" / "architecture").mkdir(parents=True, exist_ok=True)
            (root / "spec" / "capabilities").mkdir(parents=True, exist_ok=True)
            (root / "spec" / "decisions").mkdir(parents=True, exist_ok=True)
            (root / "spec" / "contracts").mkdir(parents=True, exist_ok=True)
            (root / "spec" / "schemas").mkdir(parents=True, exist_ok=True)

            (root / "spec" / "architecture" / "system_graph.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "nodes": [
                            {
                                "id": "drain_core",
                                "name": "Drain Core",
                                "tier": "core",
                                "purpose": "Drain bounded step counters deterministically.",
                                "depends_on": [],
                                "forbidden_deps": [],
                                "capabilities": ["CAP-001"],
                                "module_globs": ["src/*.py"],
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
                "title: Bounded Step Drain\n"
                "status: active\n"
                "owner_node: drain_core\n"
                "tier: core\n"
                "schemas: []\n"
                "decisions: [DEC-001]\n"
                "contracts: []\n"
                "source_issues: [1]\n"
                "source_prs: []\n"
                "---\n\n"
                "## Purpose & Behavior\n\nDrains counters.\n\n"
                "## Fail-Closed Invariants\n\n- Terminates in finite steps.\n\n"
                "## Abstract Operator Affordances\n\n- `drain_steps(n)`.\n",
                encoding="utf-8",
            )
            # Custom verification file NOT matching `test_*.py` so only DEC-009 spec lookup discovers it
            (root / "tests" / "verify_drain_suite.py").write_text(
                "import unittest\nfrom src.drain import drain_steps\n"
                "class TestDrainSpec(unittest.TestCase):\n"
                "    def test_drains_to_zero(self) -> None:\n"
                "        self.assertEqual(drain_steps(2), 0)\n",
                encoding="utf-8",
            )
            (root / "spec" / "decisions" / "DEC-001.md").write_text(
                "---\n"
                "id: DEC-001\n"
                "title: Step Decrement Guard\n"
                "status: provisional\n"
                "verification_tests:\n"
                "  - tests/verify_drain_suite.py::TestDrainSpec::test_drains_to_zero\n"
                "evidence_refs:\n"
                "  - issue:1\n"
                "reopen_triggers:\n"
                "  - 'Step bounds change'\n"
                "anti_specs:\n"
                "  - 'Never loop unboundedly'\n"
                "capabilities: [CAP-001]\n"
                "source_issues: [1]\n"
                "source_prs: []\n"
                "---\n\n"
                "## Context & Evidence\n\nBounded loop.\n\n"
                "## Decision\n\nDecrement while positive.\n\n"
                "## Anti-Specs (Do Not Rebuild)\n\n- Never loop unboundedly.\n",
                encoding="utf-8",
            )
            (root / "src" / "drain.py").write_text(
                "def drain_steps(n: int) -> int:\n    return 0\n",
                encoding="utf-8",
            )
            _init_git_repo(root)
            _commit_all(root, "base spec and stub")
            _git(root, "checkout", "-b", "feat/drain-loop")

            # Mutating `if step_ok:` -> `if False:` prevents `rem -= 1` inside `while rem > 0:` (real infinite loop!)
            (root / "src" / "drain.py").write_text(
                "def drain_steps(n: int) -> int:\n"
                "    rem = n\n"
                "    step_ok = True\n"
                "    while rem > 0:\n"
                "        if step_ok:\n"
                "            rem -= 1\n"
                "    return rem\n",
                encoding="utf-8",
            )
            _commit_all(root, "implement guarded drain loop")

            from rule0.plugins import Rule0Plugin, register_builtin_plugin_factory, unregister_builtin_plugin_factory

            class _StubDrainSpecPlugin(Rule0Plugin):
                name = "stub_drain_spec"

                def on_discover_mutation_tests(self, repo_root, config, changed_files):
                    if any(str(f).endswith("src/drain.py") for f in changed_files):
                        return ["tests/verify_drain_suite.py::TestDrainSpec::test_drains_to_zero"]
                    return []

            register_builtin_plugin_factory("stub_drain_spec", lambda _r, _c: _StubDrainSpecPlugin())
            try:
                cfg = load_config(root)
                mb, _changed = collect_diff_changed_src_lines(root, base_ref="main", strict_src_dirs=("src",))
                cmd, sel_source = select_mutation_test_command(
                    root,
                    rel_posix="src/drain.py",
                    merge_base=mb,
                    cfg=cfg,
                    test_dirs=("tests",),
                )
                self.assertEqual(sel_source, "spec_and_convention")
                self.assertIn("tests.verify_drain_suite.TestDrainSpec.test_drains_to_zero", cmd)

                report = audit_diff_mutations(
                    root,
                    base_ref="main",
                    config=cfg,
                    max_mutants=2,
                    mutant_timeout_s=0.15,
                )
            finally:
                unregister_builtin_plugin_factory("stub_drain_spec")
            self.assertTrue(report["ok"])
            self.assertGreaterEqual(report["timed_out"], 1)
            self.assertGreaterEqual(report["killed"], 1)
            statuses = {m["status"] for m in report["mutants"]}
            self.assertIn("timeout_killed", statuses)
            self.assertEqual(_git(root, "status", "--porcelain").strip(), "")

    def test_pep517_src_pkg_and_monorepo_backend_src_pkg_strict_src_dirs_kill_mutants(self) -> None:
        # 1. PEP 517 `src/mypkg` layout where `strict_src_dirs=["src/mypkg"]` points directly to a package dir
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "pep517-src-mypkg",
                        "rule0": {
                            "scan_dirs": ["src/mypkg"],
                            "strict_src_dirs": ["src/mypkg"],
                        },
                        "test_audit": {"test_dirs": ["tests"]},
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            (root / "src" / "mypkg").mkdir(parents=True)
            (root / "tests").mkdir()
            (root / "src" / "mypkg" / "__init__.py").write_text("__all__ = ['limits']\n", encoding="utf-8")
            (root / "src" / "mypkg" / "limits.py").write_text(
                "def allow_request(count: int) -> bool:\n    return True\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_limits.py").write_text(
                "import unittest\n"
                "from mypkg.limits import allow_request\n\n"
                "class TestLimits(unittest.TestCase):\n"
                "    def test_allow_request_bounds(self) -> None:\n"
                "        self.assertFalse(allow_request(-1))\n"
                "        self.assertTrue(allow_request(10))\n"
                "        self.assertFalse(allow_request(11))\n",
                encoding="utf-8",
            )
            _init_git_repo(root)
            _commit_all(root, "base pep517 layout")
            _git(root, "checkout", "-b", "feat/limit-guard")

            (root / "src" / "mypkg" / "limits.py").write_text(
                "def allow_request(count: int) -> bool:\n"
                "    if count < 0:\n"
                "        return False\n"
                "    return count <= 10\n",
                encoding="utf-8",
            )
            _commit_all(root, "enforce 0 <= count <= 10")

            rc_ok, out_ok, err_ok = _run_cli(
                [
                    "--repo-root",
                    str(root),
                    "--mutate-diff",
                    "--base-ref",
                    "main",
                    "--min-mutation-score",
                    "1.0",
                    "--json",
                ]
            )
            self.assertEqual(rc_ok, 0, err_ok or out_ok)
            ms_ok = json.loads(out_ok)["mutation_summary"]
            self.assertGreaterEqual(ms_ok["killed"], 4)
            self.assertEqual(ms_ok["survived"], 0)
            self.assertEqual(ms_ok["score"], 1.0)

            # Negative: omitting negative-bound test lets `if count < 0` -> `if False` survive and fail closed!
            (root / "tests" / "test_limits.py").write_text(
                "import unittest\n"
                "from mypkg.limits import allow_request\n\n"
                "class TestLimits(unittest.TestCase):\n"
                "    def test_allow_request_bounds(self) -> None:\n"
                "        self.assertTrue(allow_request(10))\n"
                "        self.assertFalse(allow_request(11))\n",
                encoding="utf-8",
            )
            rc_surv, out_surv, _err_s = _run_cli(
                [
                    "--repo-root",
                    str(root),
                    "--mutate-diff",
                    "--base-ref",
                    "main",
                    "--min-mutation-score",
                    "1.0",
                    "--json",
                ]
            )
            self.assertEqual(rc_surv, 1)
            ms_surv = json.loads(out_surv)["mutation_summary"]
            self.assertGreaterEqual(ms_surv["survived"], 1)

        # 2. Profile B Monorepo PEP 517 `backend/src/mypkg` (`strict_src_dirs=["backend/src/mypkg"]`)
        with tempfile.TemporaryDirectory() as td2:
            root2 = Path(td2).resolve()
            (root2 / ".agents").mkdir()
            (root2 / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "monorepo-pep517",
                        "rule0": {
                            "scan_dirs": ["backend/src/mypkg"],
                            "strict_src_dirs": ["backend/src/mypkg"],
                        },
                        "test_audit": {"test_dirs": ["backend/tests"]},
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            (root2 / "backend" / "src" / "mypkg").mkdir(parents=True)
            (root2 / "backend" / "tests").mkdir(parents=True)
            (root2 / "backend" / "src" / "mypkg" / "__init__.py").write_text("", encoding="utf-8")
            (root2 / "backend" / "src" / "mypkg" / "auth.py").write_text(
                "def can_publish(role: str) -> bool:\n    return False\n",
                encoding="utf-8",
            )
            (root2 / "backend" / "tests" / "test_auth.py").write_text(
                "import unittest\n"
                "from mypkg.auth import can_publish\n\n"
                "class TestAuth(unittest.TestCase):\n"
                "    def test_can_publish(self) -> None:\n"
                "        self.assertTrue(can_publish('admin'))\n"
                "        self.assertFalse(can_publish('viewer'))\n",
                encoding="utf-8",
            )
            _init_git_repo(root2)
            _commit_all(root2, "base monorepo pep517")
            _git(root2, "checkout", "-b", "feat/admin-publish")
            (root2 / "backend" / "src" / "mypkg" / "auth.py").write_text(
                "def can_publish(role: str) -> bool:\n    return role == 'admin'\n",
                encoding="utf-8",
            )
            _commit_all(root2, "implement role == admin")

            rep2 = audit_diff_mutations(root2, base_ref="main", min_mutation_score=1.0)
            self.assertTrue(rep2["ok"], rep2["violations"])
            self.assertGreaterEqual(rep2["killed"], 1)
            self.assertEqual(rep2["survived"], 0)

    def test_pytest_bare_function_spec_targets_and_whole_files_issue_270(self) -> None:
        import sys
        from unittest import mock
        from rule0 import _guard_test_mutation as gtm
        from rule0.config import ConfigError
        from rule0.plugins import Rule0Plugin, register_builtin_plugin_factory, unregister_builtin_plugin_factory

        # Profile A: bare pytest function via plugin verification_tests + whole pytest file
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src", "scripts"], "strict_src_dirs": ["src"]},
                        "test_audit": {"test_dirs": ["tests"]},
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            (root / "src").mkdir()
            (root / "scripts").mkdir()
            (root / "tests").mkdir()
            (root / "src" / "thermal.py").write_text("def is_hot(temp: float) -> bool:\n    return False\n", encoding="utf-8")
            # Bare pytest function outside tests/ linked via SDID verification_tests
            (root / "scripts" / "test_thermal_builder.py").write_text(
                "from src.thermal import is_hot\n\n"
                "def test_thermal_threshold() -> None:\n"
                "    assert is_hot(500.0) is True\n"
                "    assert is_hot(100.0) is False\n",
                encoding="utf-8",
            )
            # Whole pytest-style file in tests/ (bare def test_* without TestCase)
            (root / "tests" / "test_other_pytest.py").write_text(
                "def test_plain_pytest_func() -> None:\n    assert 1 + 1 == 2\n",
                encoding="utf-8",
            )
            _init_git_repo(root)
            _commit_all(root, "base pytest repo")
            _git(root, "checkout", "-b", "feat/thermal-check")
            (root / "src" / "thermal.py").write_text("def is_hot(temp: float) -> bool:\n    return temp >= 400.0\n", encoding="utf-8")
            _commit_all(root, "implement thermal guard")

            class _StubPytestSpecPlugin(Rule0Plugin):
                name = "stub_pytest_spec_270"

                def on_discover_mutation_tests(self, repo_root, config, changed_files):
                    if any(str(f).endswith("src/thermal.py") for f in changed_files):
                        return ["scripts/test_thermal_builder.py::test_thermal_threshold"]
                    return []

            register_builtin_plugin_factory("stub_pytest_spec_270", lambda _r, _c: _StubPytestSpecPlugin())
            try:
                cfg = load_config(root)
                mb, _changed = collect_diff_changed_src_lines(root, base_ref="main", strict_src_dirs=("src",))

                # 1. With pytest available, bare function node ID stays `file.py::func` under `python -B -m pytest -q`
                with mock.patch.object(gtm, "_is_pytest_available", return_value=True):
                    cmd, sel_source = select_mutation_test_command(
                        root,
                        rel_posix="src/thermal.py",
                        merge_base=mb,
                        cfg=cfg,
                        test_dirs=("tests",),
                    )
                self.assertEqual(sel_source, "spec_and_convention")
                self.assertEqual(cmd[:5], [sys.executable, "-B", "-m", "pytest", "-q"])
                self.assertIn("scripts/test_thermal_builder.py::test_thermal_threshold", cmd)
                self.assertNotIn("scripts.test_thermal_builder.test_thermal_threshold", cmd)

                # 2. Whole pytest-style file matched via explicit_pattern also selects pytest
                with mock.patch.object(gtm, "_is_pytest_available", return_value=True):
                    cmd_pat, src_pat = select_mutation_test_command(
                        root,
                        rel_posix="src/thermal.py",
                        merge_base=mb,
                        cfg=cfg,
                        test_dirs=("tests",),
                        explicit_pattern="test_other_*.py",
                    )
                self.assertEqual(src_pat, "explicit_pattern")
                self.assertEqual(cmd_pat[:5], [sys.executable, "-B", "-m", "pytest", "-q"])
                self.assertIn("tests/test_other_pytest.py", cmd_pat)

                # 3. Negative: when pytest is NOT installed, fail closed loudly instead of passing bare funcs to unittest
                with mock.patch.object(gtm, "_is_pytest_available", return_value=False):
                    with self.assertRaises(RuntimeError) as cm_no_pytest:
                        select_mutation_test_command(
                            root,
                            rel_posix="src/thermal.py",
                            merge_base=mb,
                            cfg=cfg,
                            test_dirs=("tests",),
                        )
                self.assertIn("pytest", str(cm_no_pytest.exception).lower())

                # 4. Negative: explicit `test_audit.runner: "unittest"` rejects bare pytest function target fail-closed
                (root / ".agents" / "rule0.json").write_text(
                    json.dumps(
                        {
                            "schema_version": "1.0",
                            "rule0": {"scan_dirs": ["src", "scripts"], "strict_src_dirs": ["src"]},
                            "test_audit": {"test_dirs": ["tests"], "runner": "unittest"},
                        }
                    )
                    + "\n",
                    encoding="utf-8",
                )
                cfg_unit = load_config(root)
                with self.assertRaises(ValueError) as cm_unit:
                    select_mutation_test_command(
                        root,
                        rel_posix="src/thermal.py",
                        merge_base=mb,
                        cfg=cfg_unit,
                        test_dirs=("tests",),
                    )
                self.assertIn("runner='unittest'", str(cm_unit.exception))

                # 5. Negative: invalid `test_audit.runner` fails closed with ConfigError
                (root / ".agents" / "rule0.json").write_text(
                    json.dumps(
                        {
                            "schema_version": "1.0",
                            "test_audit": {"runner": "nose2"},
                        }
                    )
                    + "\n",
                    encoding="utf-8",
                )
                with self.assertRaises(ConfigError):
                    load_config(root)

                # 6. Negative: baseline exiting 0 with `Ran 0 tests` under unittest fails closed
                (root / ".agents" / "rule0.json").write_text(
                    json.dumps(
                        {
                            "schema_version": "1.0",
                            "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
                            "test_audit": {"test_dirs": ["tests"]},
                        }
                    )
                    + "\n",
                    encoding="utf-8",
                )
                cfg_clean = load_config(root)

                def _zero_test_runner(cmd_args, cwd, env, timeout_s):
                    return subprocess.CompletedProcess(
                        cmd_args,
                        0,
                        stdout="",
                        stderr="\n----------------------------------------------------------------------\nRan 0 tests in 0.000s\n\nOK\n",
                    )

                with self.assertRaises(ValueError) as cm_zero:
                    audit_diff_mutations(
                        root,
                        base_ref="main",
                        config=cfg_clean,
                        mutation_test_cmd=[sys.executable, "-B", "-m", "unittest", "tests/test_other_pytest.py"],
                        runner_fn=_zero_test_runner,
                    )
                self.assertIn("ran 0 tests", str(cm_zero.exception).lower())

                # 7. Cold-audit P1 regression: @unittest.mock.patch on TestCase method MUST stay unittest (not pytest!)
                (root / "tests" / "test_patched_unit.py").write_text(
                    "import unittest\n"
                    "from unittest import mock\n\n"
                    "class TestPatched(unittest.TestCase):\n"
                    "    @mock.patch('os.getcwd', return_value='/tmp')\n"
                    "    def test_with_patch(self, mock_cwd) -> None:\n"
                    "        self.assertEqual(mock_cwd(), '/tmp')\n",
                    encoding="utf-8",
                )
                with mock.patch.object(gtm, "_is_pytest_available", return_value=False):
                    cmd_patch, _src_patch = select_mutation_test_command(
                        root,
                        rel_posix="src/thermal.py",
                        merge_base=mb,
                        cfg=cfg_clean,
                        test_dirs=("tests",),
                        explicit_pattern="test_patched_*.py",
                    )
                self.assertEqual(cmd_patch[:4], [sys.executable, "-B", "-m", "unittest"])
                self.assertIn("tests/test_patched_unit.py", cmd_patch)

                # 8. Real end-to-end pytest execution when pytest is installed in this interpreter
                if gtm._is_pytest_available():
                    rep_pt = audit_diff_mutations(root, base_ref="main", config=cfg_clean, min_mutation_score=1.0)
                    self.assertTrue(rep_pt["ok"], rep_pt["violations"])
                    self.assertGreaterEqual(rep_pt["killed"], 1)
                    self.assertEqual(rep_pt["survived"], 0)
            finally:
                unregister_builtin_plugin_factory("stub_pytest_spec_270")


if __name__ == "__main__":
    unittest.main()
