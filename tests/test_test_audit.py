"""Unit tests for rule0.test_audit timing budgets, JUnit XML parsing, baselines, and static checks."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest

from rule0.test_audit import (
    TestTiming,
    audit_test_files_static,
    evaluate_timing_budgets,
    load_timing_baseline,
    main as test_audit_main,
    parse_junit_xml,
    run_unittest_timed,
    write_timing_baseline,
)


class TestTestAudit(unittest.TestCase):
    def test_run_unittest_timed_captures_timings_and_fails_on_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tdir = root / "tests"
            tdir.mkdir()
            (tdir / "test_sample.py").write_text(
                "import unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_ok(self):\n"
                "        self.assertEqual(1 + 1, 2)\n"
                "    def test_fail(self):\n"
                "        self.assertEqual(1, 2)\n",
                encoding="utf-8",
            )
            timings, summary = run_unittest_timed([tdir], start_root=root)
            self.assertEqual(len(timings), 2)
            self.assertFalse(summary["ok"])
            self.assertEqual(summary["failures"], 1)
            self.assertEqual(summary["errors"], 0)
            self.assertTrue(any("test_fail" in m for m in summary["failure_messages"]))

    def test_parse_junit_xml_supports_testsuites_and_fails_closed_on_bad_xml(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            xml_ok = Path(td) / "junit.xml"
            xml_ok.write_text(
                '<?xml version="1.0" encoding="utf-8"?>'
                '<testsuites time="1.5">'
                '  <testsuite name="suite_a" tests="3" failures="1" skipped="1">'
                '    <testcase classname="pkg.mod" name="test_fast" time="0.2" />'
                '    <testcase classname="pkg.mod" name="test_slow" time="1.2">'
                '      <failure message="boom">traceback</failure>'
                "    </testcase>"
                '    <testcase classname="pkg.mod" name="test_skip" time="0.1">'
                "      <skipped />"
                "    </testcase>"
                "  </testsuite>"
                "</testsuites>",
                encoding="utf-8",
            )
            timings, summary = parse_junit_xml([xml_ok])
            self.assertEqual(len(timings), 3)
            self.assertFalse(summary["ok"])
            self.assertEqual(summary["failures"], 1)
            self.assertEqual(summary["skipped"], 1)
            self.assertAlmostEqual(summary["suite_elapsed_seconds"], 1.5, places=3)

            # Malformed XML fails closed
            xml_bad = Path(td) / "bad.xml"
            xml_bad.write_text("<testsuite><testcase", encoding="utf-8")
            with self.assertRaises(ValueError):
                parse_junit_xml([xml_bad])

            # Negative time attribute fails closed
            xml_neg = Path(td) / "neg.xml"
            xml_neg.write_text('<testsuite><testcase name="t" time="-0.5" /></testsuite>', encoding="utf-8")
            with self.assertRaises(ValueError):
                parse_junit_xml([xml_neg])

    def test_evaluate_timing_budgets_caps_exemptions_and_baseline_regressions(self) -> None:
        timings = [
            TestTiming("mod.test_fast", 0.10),
            TestTiming("mod.test_slow", 1.80),
            TestTiming("mod.test_exempt", 3.00),
        ]
        report = evaluate_timing_budgets(
            timings,
            suite_elapsed_seconds=4.90,
            max_total_seconds=4.00,
            max_test_seconds=1.50,
            exempt_tests=("mod.test_exempt",),
            top_n=2,
        )
        self.assertFalse(report["ok"])
        self.assertEqual(len(report["top_slowest"]), 2)
        self.assertTrue(any("[TestTotalBudgetExceeded]" in v for v in report["violations"]))
        self.assertTrue(any("[TestCaseBudgetExceeded]" in v and "mod.test_slow" in v for v in report["violations"]))
        self.assertFalse(any("mod.test_exempt" in v for v in report["violations"]))

        with tempfile.TemporaryDirectory() as td:
            bp = Path(td) / "baseline.json"
            write_timing_baseline(
                bp,
                suite_elapsed_seconds=2.0,
                timings=[TestTiming("mod.test_slow", 1.00)],
            )
            base_doc = load_timing_baseline(bp)
            reg = evaluate_timing_budgets(
                [TestTiming("mod.test_slow", 1.60)],
                suite_elapsed_seconds=2.60,
                baseline=base_doc,
                max_regression_pct=25.0,
                min_regression_delta_seconds=0.25,
            )
            self.assertFalse(reg["ok"])
            self.assertTrue(any("[TestTotalRegression]" in v for v in reg["violations"]))
            self.assertTrue(any("[TestCaseRegression]" in v and "mod.test_slow" in v for v in reg["violations"]))

            # Corrupt baseline JSON fails closed
            bp.write_text('{"suite_elapsed_seconds": NaN, "tests": {}}', encoding="utf-8")
            with self.assertRaises(ValueError):
                load_timing_baseline(bp)

    def test_static_audit_catches_sleep_polling_subprocess_loop_and_honors_rule0_ok(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tdir = root / "tests"
            tdir.mkdir()
            (tdir / "test_bad.py").write_text(
                "import subprocess, sys, time\n"
                "def test_patterns():\n"
                "    time.sleep(0.5)\n"
                "    time.sleep(0.5)  # rule0-ok: intentional timeout test\n"
                "    ready = False\n"
                "    while not ready:\n"
                "        time.sleep(0.05)\n"
                "    for arg in ('a', 'b'):\n"
                "        subprocess.run([sys.executable, '-c', arg])\n",
                encoding="utf-8",
            )
            viols = audit_test_files_static(root, test_dirs=("tests",), max_sleep_seconds=0.2)
            self.assertTrue(any("[TestSleepCall]" in v and ":3" in v for v in viols), viols)
            self.assertFalse(any("[TestSleepCall]" in v and ":4" in v for v in viols), viols)
            self.assertTrue(any("[TestWaitPollingLoop]" in v for v in viols), viols)
            self.assertTrue(any("[TestSubprocessLoop]" in v for v in viols), viols)

            # Excessive subprocess calls per test
            many_calls = "\n".join("    subprocess.run(['echo', 'hi'])" for _ in range(4))
            (tdir / "test_many.py").write_text(
                f"import subprocess\ndef test_many_spawns():\n{many_calls}\n",
                encoding="utf-8",
            )
            viols_many = audit_test_files_static(root, test_dirs=("tests",), max_subprocesses_per_test=3)
            self.assertTrue(any("[TestExcessiveSubprocesses]" in v and "test_many_spawns" in v for v in viols_many), viols_many)

    def test_cli_help_no_args_junit_and_static_modes(self) -> None:
        buf_help = io.StringIO()
        with redirect_stdout(buf_help):
            rc_no_args = test_audit_main([])
        self.assertEqual(rc_no_args, 0)
        self.assertIn("usage:", buf_help.getvalue().lower())

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tdir = root / "tests"
            tdir.mkdir()
            (tdir / "test_sleepy.py").write_text(
                "import time\ndef test_s():\n    time.sleep(0.5)\n",
                encoding="utf-8",
            )
            xml_path = root / "results.xml"
            xml_path.write_text(
                '<testsuite name="s" time="2.0"><testcase classname="c" name="t1" time="2.0" /></testsuite>',
                encoding="utf-8",
            )
            baseline_path = root / "base.json"

            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                rc = test_audit_main(
                    [
                        "--repo-root",
                        str(root),
                        "--junit-xml",
                        str(xml_path),
                        "--check-static",
                        "--max-test-s",
                        "1.0",
                        "--write-baseline",
                        str(baseline_path),
                        "--fail-on-budget",
                        "--fail-on-static",
                        "--json",
                    ]
                )
            self.assertEqual(rc, 1)
            payload = json.loads(out_buf.getvalue())
            self.assertTrue(payload["tests_ok"])
            self.assertFalse(payload["budget"]["ok"])
            self.assertTrue(any("[TestSleepCall]" in v for v in payload["static_violations"]))
            self.assertTrue(baseline_path.is_file())

    def test_fail_closed_on_missing_test_dir_missing_baseline_failed_write_and_nested_junit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Non-existent test_dir fails closed in both unittest & static modes
            with self.assertRaises(FileNotFoundError):
                run_unittest_timed([root / "does_not_exist"], start_root=root)
            with self.assertRaises(FileNotFoundError):
                audit_test_files_static(root, test_dirs=("does_not_exist",))

            # Nested <testsuite> without root time must NOT double-count outer + inner time
            nested_xml = root / "nested.xml"
            nested_xml.write_text(
                '<testsuites><testsuite name="outer" time="5.0">'
                '<testsuite name="inner" time="5.0">'
                '<testcase classname="c" name="t1" time="5.0" />'
                "</testsuite></testsuite></testsuites>",
                encoding="utf-8",
            )
            _, nested_sum = parse_junit_xml([nested_xml])
            self.assertAlmostEqual(nested_sum["suite_elapsed_seconds"], 5.0, places=3)

            # --write-baseline MUST NOT overwrite baseline on failing test runs
            fail_xml = root / "fail.xml"
            fail_xml.write_text(
                '<testsuite name="s" time="1.0">'
                '<testcase classname="c" name="t_fail" time="1.0"><failure message="boom" /></testcase>'
                "</testsuite>",
                encoding="utf-8",
            )
            bp = root / "baseline.json"
            stderr_buf = io.StringIO()
            stdout_buf = io.StringIO()
            from contextlib import redirect_stderr

            with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
                rc_fail = test_audit_main(
                    ["--repo-root", str(root), "--junit-xml", str(fail_xml), "--write-baseline", str(bp)]
                )
            self.assertEqual(rc_fail, 1)
            self.assertFalse(bp.exists())

            # Missing configured baseline_path fails closed
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "test_audit": {"baseline_path": "missing_base.json"},
                    }
                ),
                encoding="utf-8",
            )
            ok_xml = root / "ok.xml"
            ok_xml.write_text(
                '<testsuite name="s" time="0.2"><testcase classname="c" name="t_ok" time="0.2" /></testsuite>',
                encoding="utf-8",
            )
            with self.assertRaises(FileNotFoundError):
                load_timing_baseline(root / "missing_base.json")
            miss_out = io.StringIO()
            miss_err = io.StringIO()
            with redirect_stdout(miss_out), redirect_stderr(miss_err):
                rc_miss = test_audit_main(
                    ["--repo-root", str(root), "--junit-xml", str(ok_xml), "--fail-on-budget"]
                )
            self.assertEqual(rc_miss, 1)
            self.assertIn("ERROR:", miss_err.getvalue())
            self.assertIn("missing_base.json", miss_err.getvalue())
            self.assertNotIn("Traceback", miss_err.getvalue())

    def test_static_scan_catches_aliased_subprocess_imports_and_fixtures(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tdir = root / "tests"
            tdir.mkdir()
            (tdir / "test_aliases_and_fixtures.py").write_text(
                "import subprocess as sp\n"
                "import sys\n"
                "import time\n"
                "from subprocess import run as srun\n"
                "def setUp(self):\n"
                "    time.sleep(0.5)\n"
                "@pytest.fixture\n"
                "def sleepy_fixture():\n"
                "    time.sleep(0.4)\n"
                "def test_alias_loops():\n"
                "    for _ in range(2):\n"
                "        sp.run([sys.executable, '-c', 'pass'], timeout=5)\n"
                "        srun([sys.executable, '-c', 'pass'], timeout=5)\n",
                encoding="utf-8",
            )
            viols = audit_test_files_static(root, test_dirs=("tests",))
            self.assertTrue(any("[TestSleepCall]" in v and "setUp" in v for v in viols), viols)
            self.assertTrue(any("[TestSleepCall]" in v and "sleepy_fixture" in v for v in viols), viols)
            loop_hits = [v for v in viols if "[TestSubprocessLoop]" in v]
            self.assertEqual(len(loop_hits), 2, viols)

    def test_cli_missing_test_dir_returns_clean_error_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            # Direct library call still fails closed with FileNotFoundError
            with self.assertRaises(FileNotFoundError):
                audit_test_files_static(root, test_dirs=("tests",))

            # CLI --json emits structured JSON error and exits 1
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc_json = test_audit_main(["--repo-root", str(root), "--check-static", "--json"])
            self.assertEqual(rc_json, 1)
            payload = json.loads(out_buf.getvalue())
            self.assertFalse(payload["ok"])
            self.assertIn("Test directory does not exist", payload["error"])
            self.assertEqual(err_buf.getvalue(), "")

            # CLI text mode emits clean ERROR: on stderr without Traceback
            out_buf2 = io.StringIO()
            err_buf2 = io.StringIO()
            with redirect_stdout(out_buf2), redirect_stderr(err_buf2):
                rc_txt = test_audit_main(["--repo-root", str(root), "--check-static"])
            self.assertEqual(rc_txt, 1)
            self.assertIn("ERROR: Test directory does not exist", err_buf2.getvalue())
            self.assertNotIn("Traceback", err_buf2.getvalue())

    def test_static_scan_catches_aliased_sleep_imports_and_asyncio_delay_kwarg(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tdir = root / "tests"
            tdir.mkdir()
            (tdir / "test_aliased_sleeps.py").write_text(
                "import asyncio\n"
                "import asyncio as aio\n"
                "import time as t\n"
                "from asyncio import sleep as async_sleep\n"
                "from time import sleep as s\n"
                "\n"
                "def test_sync_sleep_aliases():\n"
                "    t.sleep(1)\n"
                "    s(0.5)\n"
                "    ready = False\n"
                "    while not ready:\n"
                "        s(0.05)\n"
                "\n"
                "async def test_async_sleep_aliases_and_delay_kwarg():\n"
                "    await aio.sleep(1)\n"
                "    await asyncio.sleep(delay=0.5)\n"
                "    await aio.sleep(result='ok', delay=0.4)\n"
                "    await async_sleep(delay=0.3)\n"
                "    await asyncio.sleep(delay=0.05)\n"
                "    done = False\n"
                "    while not done:\n"
                "        await aio.sleep(delay=0.05)\n",
                encoding="utf-8",
            )
            (tdir / "test_unrelated_sleep_helpers.py").write_text(
                "class _FakeClock:\n"
                "    def sleep(self, secs: float) -> None:\n"
                "        pass\n"
                "\n"
                "def sleep(secs: float) -> None:\n"
                "    pass\n"
                "\n"
                "def test_unrelated_sleep_not_flagged():\n"
                "    clock = _FakeClock()\n"
                "    clock.sleep(5)\n"
                "    sleep(5)\n",
                encoding="utf-8",
            )
            viols = audit_test_files_static(root, test_dirs=("tests",), max_sleep_seconds=0.2)
            sleep_viols = [v for v in viols if "[TestSleepCall]" in v]
            poll_viols = [v for v in viols if "[TestWaitPollingLoop]" in v]

            self.assertTrue(any("`t.sleep(1.0)`" in v for v in sleep_viols), sleep_viols)
            self.assertTrue(any("`s(0.5)`" in v for v in sleep_viols), sleep_viols)
            self.assertTrue(any("`aio.sleep(1.0)`" in v for v in sleep_viols), sleep_viols)
            self.assertTrue(any("`asyncio.sleep(0.5)`" in v for v in sleep_viols), sleep_viols)
            self.assertTrue(any("`aio.sleep(0.4)`" in v for v in sleep_viols), sleep_viols)
            self.assertTrue(any("`async_sleep(0.3)`" in v for v in sleep_viols), sleep_viols)
            self.assertEqual(len(sleep_viols), 6, sleep_viols)
            self.assertEqual(len(poll_viols), 2, poll_viols)
            self.assertFalse(any("test_unrelated_sleep_helpers.py" in v for v in viols), viols)


if __name__ == "__main__":
    unittest.main()
