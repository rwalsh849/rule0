"""Unit tests for DEC-013 AST anti-tautology, zero-assertion, and diff assertion-weakening checks."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from rule0.test_audit import (
    audit_test_diff,
    audit_test_quality_static,
    build_parser,
    main as test_audit_main,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _git(root: Path, *args: str) -> None:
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
                "repo_name": "profile-a-demo",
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
                "repo_name": "profile-b-monorepo",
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
    # Verify CLI flags against `build_parser()` before invoking `main()`
    build_parser().parse_args(argv)
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        rc = test_audit_main(argv)
    return rc, out_buf.getvalue(), err_buf.getvalue()


class TestTestAuditQualityStatic(unittest.TestCase):
    def test_no_assertion_catches_hollow_tests_and_rejects_bare_rule0_ok_profile_a(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _write_profile_a_config(root)
            (root / "src" / "service.py").write_text(
                "def compute(x: int) -> int:\n    return x + 1\n\n"
                "def check_health() -> dict:\n    return {'ok': True}\n\n"
                "def verify_token(tok: str) -> bool:\n    return bool(tok)\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_hollow.py").write_text(
                "import unittest\n"
                "from src.service import check_health, compute, verify_token\n\n"
                "def check_noop(val):\n"
                "    return val\n\n"
                "def test_smoke_only():\n"
                "    compute(5)\n\n"
                "async def test_async_no_assert():\n"
                "    compute(9)\n\n"
                "def test_calls_hollow_same_file_helper():\n"
                "    check_noop(compute(1))\n\n"
                "def test_calls_sut_named_check_or_verify_without_assert():\n"
                "    check_health()\n"
                "    verify_token('abc')\n\n"
                "def test_uninvoked_nested_function_with_assert():\n"
                "    def _never_called():\n"
                "        assert 1 == 2\n"
                "    compute(3)\n\n"
                "class TestHollowCase(unittest.TestCase):\n"
                "    # rule0-ok\n"
                "    def test_bare_rule0_ok_without_reason_rejected(self):\n"
                "        compute(10)\n\n"
                "    def test_empty_colon_rule0_ok_rejected(self):  # rule0-ok:   \n"
                "        compute(11)\n",
                encoding="utf-8",
            )

            report = audit_test_quality_static(
                root,
                test_dirs=("tests",),
                strict_src_dirs=("src",),
                scan_dirs=("src", "scripts"),
            )
            self.assertFalse(report["ok"])
            symbols = {rec["symbol"] for rec in report["no_assertion_violations"]}
            self.assertEqual(
                symbols,
                {
                    "test_smoke_only",
                    "test_async_no_assert",
                    "test_calls_hollow_same_file_helper",
                    "test_calls_sut_named_check_or_verify_without_assert",
                    "test_uninvoked_nested_function_with_assert",
                    "TestHollowCase.test_bare_rule0_ok_without_reason_rejected",
                    "TestHollowCase.test_empty_colon_rule0_ok_rejected",
                },
            )
            bare_msgs = [
                rec["message"]
                for rec in report["no_assertion_violations"]
                if "rejected" in rec["message"]
            ]
            self.assertEqual(len(bare_msgs), 2, report["violations"])

    def test_no_assertion_resolves_helpers_and_honors_valid_rule0_ok(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _write_profile_a_config(root)
            (root / "tests" / "helpers.py").write_text(
                "def assert_valid_payload(doc: dict) -> None:\n"
                "    assert doc.get('ok') is True\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_helpers_clean.py").write_text(
                "import unittest\n"
                "import pytest\n"
                "from tests.helpers import assert_valid_payload\n\n"
                "def _verify_pair(a: int, b: int) -> None:\n"
                "    assert a == b\n\n"
                "class _BaseCase(unittest.TestCase):\n"
                "    def _assert_positive(self, value: int) -> None:\n"
                "        self.assertGreater(value, 0)\n\n"
                "class TestCleanSuite(_BaseCase):\n"
                "    def _check_recursive(self, node: dict) -> None:\n"
                "        self.assertIsInstance(node, dict)\n"
                "        for child in node.get('children', ()):\n"
                "            self._check_recursive(child)\n\n"
                "    def test_inherited_helper(self) -> None:\n"
                "        self._assert_positive(5)\n\n"
                "    def test_same_class_recursive_helper(self) -> None:\n"
                "        self._check_recursive({'children': [{}]})\n\n"
                "    def test_module_helper(self) -> None:\n"
                "        _verify_pair(2 + 2, 4)\n\n"
                "    def test_imported_helper(self) -> None:\n"
                "        assert_valid_payload({'ok': True})\n\n"
                "    def test_nested_called_helper(self) -> None:\n"
                "        def _inner(v: int) -> None:\n"
                "            self.assertEqual(v, 7)\n"
                "        _inner(7)\n\n"
                "    def test_assert_raises_context(self) -> None:\n"
                "        with self.assertRaises(ZeroDivisionError):\n"
                "            _ = 1 / 0\n\n"
                "    # rule0-ok: intentional import/startup smoke check\n"
                "    def test_exempted_smoke(self) -> None:\n"
                "        _ = 1 + 1\n\n"
                "def test_pytest_raises_context() -> None:\n"
                "    with pytest.raises(KeyError):\n"
                "        _ = {}['missing']\n\n"
                "def test_combined_noqa_rule0_ok() -> None:  # noqa: F841  # rule0-ok: intentional smoke entrypoint\n"
                "    x = 42\n",
                encoding="utf-8",
            )

            report = audit_test_quality_static(
                root,
                test_dirs=("tests",),
                strict_src_dirs=("src",),
                scan_dirs=("src", "scripts"),
            )
            self.assertTrue(report["ok"], report["violations"])
            self.assertEqual(report["no_assertion_violations"], [])
            exemptions = report["hotspots"]["rule0_ok_exemptions"]
            self.assertEqual(len(exemptions), 2)
            self.assertEqual(
                {e["symbol"] for e in exemptions},
                {"TestCleanSuite.test_exempted_smoke", "test_combined_noqa_rule0_ok"},
            )

    def test_mock_tautology_catches_direct_mock_echo_and_passes_real_seams_profile_b(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _write_profile_b_config(root)
            (root / "backend" / "payments.py").write_text(
                "def http_post(url: str, payload: dict) -> dict:\n"
                "    raise RuntimeError('network disabled')\n\n"
                "def process_order(order_id: int, gateway=None) -> dict:\n"
                "    if gateway is not None:\n"
                "        res = gateway.charge(order_id)\n"
                "        return {'order_id': order_id, 'paid': res['status'] == 'paid'}\n"
                "    raw = http_post('/charge', {'order_id': order_id})\n"
                "    return {'order_id': order_id, 'paid': bool(raw.get('ok'))}\n",
                encoding="utf-8",
            )

            # 1. Tautological mock-echo tests in `backend/tests/test_tautology.py`
            (root / "backend" / "tests" / "test_tautology.py").write_text(
                "import tempfile\n"
                "import unittest\n"
                "from pathlib import Path\n"
                "from unittest.mock import MagicMock, Mock, patch\n"
                "from backend import payments\n"
                "from backend.payments import http_post\n\n"
                "class TestPaymentTautologies(unittest.TestCase):\n"
                "    def test_local_magic_mock_echo(self) -> None:\n"
                "        with tempfile.TemporaryDirectory() as tmp:\n"
                "            _ = Path(tmp)\n"
                "            gw = MagicMock()\n"
                "            gw.charge.return_value = {'status': 'paid'}\n"
                "            out = gw.charge(99)\n"
                "            self.assertEqual(out.get('status'), 'paid')\n"
                "            gw.charge.assert_called_once_with(99)\n\n"
                "    @patch('backend.payments.http_post')\n"
                "    def test_decorator_patch_direct_echo(self, mock_post: Mock) -> None:\n"
                "        mock_post.return_value = {'ok': True}\n"
                "        resp = mock_post('/charge', {'order_id': 1})\n"
                "        self.assertTrue(resp['ok'] == True)\n"
                "        mock_post.assert_called_once()\n\n"
                "    def test_context_patch_patched_symbol_echo(self) -> None:\n"
                "        with patch('backend.payments.http_post', return_value={'ok': True}):\n"
                "            resp = http_post('/charge', {'order_id': 2})\n"
                "            self.assertEqual(resp['ok'], True)\n\n"
                "    def test_patch_object_qualified_module_call_echo(self) -> None:\n"
                "        with patch.object(payments, 'http_post', return_value={'ok': True}):\n"
                "            resp = payments.http_post('/charge', {'order_id': 3})\n"
                "            self.assertEqual(resp['ok'], True)\n\n"
                "    # rule0-ok: intentional mock contract sanity check\n"
                "    def test_exempted_mock_tautology(self) -> None:\n"
                "        m = Mock(return_value=123)\n"
                "        self.assertEqual(m(), 123)\n",
                encoding="utf-8",
            )

            # 2. Real seam tests passing/patching dependencies while invoking `process_order`
            (root / "tests" / "test_real_seams.py").write_text(
                "import unittest\n"
                "from unittest.mock import MagicMock, patch\n"
                "from backend.payments import process_order\n\n"
                "class TestRealPaymentSeams(unittest.TestCase):\n"
                "    def test_injected_gateway_exercises_process_order(self) -> None:\n"
                "        gw = MagicMock()\n"
                "        gw.charge.return_value = {'status': 'paid'}\n"
                "        receipt = process_order(42, gateway=gw)\n"
                "        self.assertEqual(receipt, {'order_id': 42, 'paid': True})\n"
                "        gw.charge.assert_called_once_with(42)\n\n"
                "    def test_patched_http_post_exercises_process_order(self) -> None:\n"
                "        with patch('backend.payments.http_post', return_value={'ok': True}) as mock_post:\n"
                "            receipt = process_order(77)\n"
                "        self.assertEqual(receipt, {'order_id': 77, 'paid': True})\n"
                "        mock_post.assert_called_once_with('/charge', {'order_id': 77})\n",
                encoding="utf-8",
            )

            rc, out, err = _run_cli(
                ["--repo-root", str(root), "--check-static", "--fail-on-static", "--json"]
            )
            self.assertEqual(rc, 1, err)
            payload = json.loads(out)
            self.assertFalse(payload["ok"])
            taut_symbols = {rec["symbol"] for rec in payload["mock_tautology_violations"]}
            self.assertEqual(
                taut_symbols,
                {
                    "TestPaymentTautologies.test_local_magic_mock_echo",
                    "TestPaymentTautologies.test_decorator_patch_direct_echo",
                    "TestPaymentTautologies.test_context_patch_patched_symbol_echo",
                    "TestPaymentTautologies.test_patch_object_qualified_module_call_echo",
                },
            )
            self.assertEqual(payload["counts_by_rule"], {"TestMockTautology": 4})
            self.assertFalse(any("test_real_seams.py" in v for v in payload["quality_violations"]))

    def test_rule0_own_test_suite_has_zero_static_quality_false_positives(self) -> None:
        rc, out, err = _run_cli(
            ["--repo-root", str(REPO_ROOT), "--check-static", "--fail-on-static", "--json"]
        )
        self.assertEqual(rc, 0, err or out)
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["static_violations"], [])
        self.assertEqual(payload["quality_violations"], [])
        self.assertEqual(payload["no_assertion_violations"], [])
        self.assertEqual(payload["mock_tautology_violations"], [])


class TestTestAuditDiffGuard(unittest.TestCase):
    def test_diff_catches_deletion_skip_count_drop_and_strength_downgrade(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _init_git_repo(root)
            _write_profile_a_config(root)
            (root / "src" / "calc.py").write_text(
                "def divide(a: int, b: int) -> float:\n"
                "    if b == 0:\n"
                "        raise ValueError('zero')\n"
                "    return a / b\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_calc.py").write_text(
                "import unittest\n"
                "from src.calc import divide\n\n"
                "class TestCalc(unittest.TestCase):\n"
                "    def test_to_be_deleted(self) -> None:\n"
                "        self.assertEqual(divide(10, 2), 5.0)\n\n"
                "    def test_to_be_skipped_decorator(self) -> None:\n"
                "        self.assertEqual(divide(6, 3), 2.0)\n\n"
                "    def test_to_be_skipped_call(self) -> None:\n"
                "        self.assertEqual(divide(8, 2), 4.0)\n\n"
                "    def test_count_reduced(self) -> None:\n"
                "        self.assertEqual(divide(9, 3), 3.0)\n"
                "        self.assertEqual(divide(12, 4), 3.0)\n\n"
                "    def test_strength_downgraded_equal_to_not_none(self) -> None:\n"
                "        self.assertEqual(divide(15, 3), 5.0)\n\n"
                "    def test_partial_strength_downgrade_same_count(self) -> None:\n"
                "        self.assertEqual(divide(4, 2), 2.0)\n"
                "        with self.assertRaises(ValueError):\n"
                "            divide(1, 0)\n\n"
                "    def test_moved_cleanly(self) -> None:\n"
                "        self.assertEqual(divide(20, 5), 4.0)\n\n"
                "    def test_extracted_to_helper_stays_clean(self) -> None:\n"
                "        self.assertEqual(divide(10, 5), 2.0)\n"
                "        self.assertEqual(divide(25, 5), 5.0)\n",
                encoding="utf-8",
            )
            _commit_all(root, "initial strong test baseline")

            # Mutate tests in a second commit: delete one, add skips, reduce count, downgrade strength,
            # plus a sneaky unrelated trivial test (must NOT mask `test_to_be_deleted`), while moving
            # `test_moved_cleanly` to a new file and extracting `test_extracted_to_helper_stays_clean` into a helper.
            (root / "tests" / "test_moved.py").write_text(
                "import unittest\n"
                "from src.calc import divide\n\n"
                "class TestCalcMoved(unittest.TestCase):\n"
                "    def test_moved_cleanly(self) -> None:\n"
                "        self.assertEqual(divide(20, 5), 4.0)\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_calc.py").write_text(
                "import unittest\n"
                "from src.calc import divide\n\n"
                "class TestCalc(unittest.TestCase):\n"
                "    def _assert_pair(self) -> None:\n"
                "        self.assertEqual(divide(10, 5), 2.0)\n"
                "        self.assertEqual(divide(25, 5), 5.0)\n\n"
                "    @unittest.skip('temporarily disabled')\n"
                "    def test_to_be_skipped_decorator(self) -> None:\n"
                "        self.assertEqual(divide(6, 3), 2.0)\n\n"
                "    def test_to_be_skipped_call(self) -> None:\n"
                "        self.skipTest('skipping in PR')\n"
                "        self.assertEqual(divide(8, 2), 4.0)\n\n"
                "    def test_count_reduced(self) -> None:\n"
                "        self.assertEqual(divide(9, 3), 3.0)\n\n"
                "    def test_strength_downgraded_equal_to_not_none(self) -> None:\n"
                "        self.assertIsNotNone(divide(15, 3))\n\n"
                "    def test_partial_strength_downgrade_same_count(self) -> None:\n"
                "        self.assertEqual(divide(4, 2), 2.0)\n"
                "        self.assertTrue(bool(divide(4, 2)))\n\n"
                "    def test_extracted_to_helper_stays_clean(self) -> None:\n"
                "        self._assert_pair()\n\n"
                "    def test_unrelated_trivial_addition(self) -> None:\n"
                "        self.assertEqual(1 + 1, 2)\n",
                encoding="utf-8",
            )
            _commit_all(root, "weaken tests")

            rc, out, err = _run_cli(
                [
                    "--repo-root",
                    str(root),
                    "--check-diff",
                    "--base-ref",
                    "HEAD~1",
                    "--fail-on-diff",
                    "--json",
                ]
            )
            self.assertEqual(rc, 1, err)
            payload = json.loads(out)
            self.assertFalse(payload["ok"])
            by_symbol = {
                (rec["symbol"], rec["subkind"]) for rec in payload["assertion_weakened_violations"]
            }
            self.assertEqual(
                by_symbol,
                {
                    ("TestCalc.test_to_be_deleted", "deleted"),
                    ("TestCalc.test_to_be_skipped_decorator", "skipped"),
                    ("TestCalc.test_to_be_skipped_call", "skipped"),
                    ("TestCalc.test_count_reduced", "count_reduced"),
                    ("TestCalc.test_strength_downgraded_equal_to_not_none", "strength_downgraded"),
                    ("TestCalc.test_partial_strength_downgrade_same_count", "strength_downgraded"),
                },
            )
            self.assertEqual(payload["counts_by_rule"], {"TestAssertionWeakened": 6})

            # Validate DEC-012 `review_receipt.schema.json` hotspot item compatibility
            receipt_schema = json.loads(
                (REPO_ROOT / "spec" / "schemas" / "review_receipt.schema.json").read_text(encoding="utf-8")
            )
            allowed_hotspot_kinds = set(
                receipt_schema["properties"]["attention_hotspots"]["items"]["properties"]["kind"]["enum"]
            )
            allowed_hotspot_keys = set(
                receipt_schema["properties"]["attention_hotspots"]["items"]["properties"].keys()
            )
            att = payload["hotspots"]["attention_hotspots"]
            self.assertGreaterEqual(len(att), 6)
            for item in att:
                self.assertTrue(set(item.keys()).issubset(allowed_hotspot_keys), item)
                self.assertIn(item["kind"], allowed_hotspot_kinds)
                self.assertTrue(isinstance(item["path"], str) and item["path"])
                self.assertTrue(isinstance(item["detail"], str) and item["detail"])

    def test_diff_honors_rule0_ok_and_allow_test_deletion_flag_profile_b(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _init_git_repo(root)
            _write_profile_b_config(root)
            (root / "backend" / "tests" / "test_api.py").write_text(
                "import unittest\n\n"
                "class TestApi(unittest.TestCase):\n"
                "    def test_obsolete_v1_route(self) -> None:\n"
                "        self.assertEqual(200, 200)\n\n"
                "    def test_downgraded_with_rationale(self) -> None:\n"
                "        self.assertEqual({'id': 1}, {'id': 1})\n\n"
                "    def test_skipped_with_rationale(self) -> None:\n"
                "        self.assertEqual('ok', 'ok')\n",
                encoding="utf-8",
            )
            _commit_all(root, "baseline profile b tests")

            (root / "backend" / "tests" / "test_api.py").write_text(
                "import unittest\n\n"
                "class TestApi(unittest.TestCase):\n"
                "    # rule0-ok: intentional relaxation while response ID is UUID\n"
                "    def test_downgraded_with_rationale(self) -> None:\n"
                "        self.assertIsNotNone({'id': 1})\n\n"
                "    @unittest.skip('backend sandbox lacks GPU')  # rule0-ok: tracked hardware gate\n"
                "    def test_skipped_with_rationale(self) -> None:\n"
                "        self.assertEqual('ok', 'ok')\n",
                encoding="utf-8",
            )
            _commit_all(root, "delete obsolete test and annotate intentional changes")

            # Without `--allow-test-deletion` (and no deletion comment), deleted test fails closed
            rc_fail, out_fail, _ = _run_cli(
                ["--repo-root", str(root), "--check-diff", "--base-ref", "HEAD~1", "--fail-on-diff", "--json"]
            )
            self.assertEqual(rc_fail, 1)
            payload_fail = json.loads(out_fail)
            self.assertEqual(len(payload_fail["assertion_weakened_violations"]), 1)
            self.assertEqual(payload_fail["assertion_weakened_violations"][0]["subkind"], "deleted")

            # With `--allow-test-deletion`, passes cleanly while STILL surfacing all 4 attention hotspots!
            rc_ok, out_ok, err_ok = _run_cli(
                [
                    "--repo-root",
                    str(root),
                    "--check-diff",
                    "--base-ref",
                    "HEAD~1",
                    "--allow-test-deletion",
                    "--fail-on-diff",
                    "--json",
                ]
            )
            self.assertEqual(rc_ok, 0, err_ok)
            payload_ok = json.loads(out_ok)
            self.assertTrue(payload_ok["ok"])
            self.assertEqual(payload_ok["diff_violations"], [])
            self.assertEqual(len(payload_ok["hotspots"]["added_rule0_ok_exemptions"]), 2)
            self.assertEqual(len(payload_ok["hotspots"]["deleted_tests"]), 1)
            self.assertTrue(payload_ok["hotspots"]["deleted_tests"][0]["exempted"])
            self.assertEqual(len(payload_ok["hotspots"]["skipped_tests"]), 1)

    def test_diff_fails_closed_on_missing_or_invalid_base_ref_and_syntax_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _init_git_repo(root)
            _write_profile_a_config(root)
            (root / "tests" / "test_ok.py").write_text(
                "def test_a():\n    assert 1 == 1\n",
                encoding="utf-8",
            )
            _commit_all(root, "init")

            # 1. Missing --base-ref with --check-diff fails closed cleanly
            rc_no_ref, _out1, err_no_ref = _run_cli(["--repo-root", str(root), "--check-diff"])
            self.assertEqual(rc_no_ref, 1)
            self.assertIn("ERROR:", err_no_ref)
            self.assertIn("--base-ref", err_no_ref)
            self.assertNotIn("Traceback", err_no_ref)

            # 2. Invalid / non-existent --base-ref fails closed cleanly in both JSON and library calls
            with self.assertRaises(ValueError):
                audit_test_diff(root, base_ref="nonexistent-branch-ref")
            with self.assertRaises(ValueError):
                audit_test_diff(root, base_ref="--option-injection")

            rc_bad_ref, out_bad_ref, err_bad_ref = _run_cli(
                ["--repo-root", str(root), "--check-diff", "--base-ref", "does-not-exist", "--json"]
            )
            self.assertEqual(rc_bad_ref, 1)
            self.assertEqual(err_bad_ref, "")
            err_doc = json.loads(out_bad_ref)
            self.assertFalse(err_doc["ok"])
            self.assertIn("Cannot resolve --base-ref", err_doc["error"])

            # 3. SyntaxError in modified working-tree test file fails closed
            (root / "tests" / "test_ok.py").write_text("def test_broken(:\n", encoding="utf-8")
            rc_syn, out_syn, _ = _run_cli(
                ["--repo-root", str(root), "--check-diff", "--base-ref", "HEAD", "--json"]
            )
            self.assertEqual(rc_syn, 1)
            syn_doc = json.loads(out_syn)
            self.assertFalse(syn_doc["ok"])
            self.assertIn("[TestAuditParseError]", syn_doc["error"])

    def test_diff_catches_pytest_skips_class_skip_bare_assert_downgrade_and_allows_true_rename(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _init_git_repo(root)
            _write_profile_a_config(root)
            (root / "src" / "auth.py").write_text(
                "def parse_token(raw: str) -> dict:\n    return {'sub': raw}\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_auth.py").write_text(
                "import unittest\n"
                "import pytest\n"
                "from src.auth import parse_token\n\n"
                "def test_bare_assert_eq() -> None:\n"
                "    tok = parse_token('u1')\n"
                "    assert tok == {'sub': 'u1'}\n\n"
                "def test_pytest_mark_xfail_added() -> None:\n"
                "    assert parse_token('u2') == {'sub': 'u2'}\n\n"
                "def test_pytest_skip_call_added() -> None:\n"
                "    assert parse_token('u3') == {'sub': 'u3'}\n\n"
                "def test_old_token_name() -> None:\n"
                "    assert parse_token('u4') == {'sub': 'u4'}\n\n"
                "class TestClassLevelSkip(unittest.TestCase):\n"
                "    def test_member(self) -> None:\n"
                "        self.assertDictEqual(parse_token('u5'), {'sub': 'u5'})\n",
                encoding="utf-8",
            )
            _commit_all(root, "baseline pytest and class tests")

            (root / "tests" / "test_auth.py").write_text(
                "import unittest\n"
                "import pytest\n"
                "from src.auth import parse_token\n\n"
                "def test_bare_assert_eq() -> None:\n"
                "    tok = parse_token('u1')\n"
                "    assert tok is not None\n\n"
                "@pytest.mark.xfail(reason='flaky')\n"
                "def test_pytest_mark_xfail_added() -> None:\n"
                "    assert parse_token('u2') == {'sub': 'u2'}\n\n"
                "def test_pytest_skip_call_added() -> None:\n"
                "    pytest.skip('skip runtime')\n"
                "    assert parse_token('u3') == {'sub': 'u3'}\n\n"
                "def test_renamed_parse_token_preserves_strength() -> None:\n"
                "    assert parse_token('u4') == {'sub': 'u4'}\n\n"
                "@unittest.skip('skipping whole class')\n"
                "class TestClassLevelSkip(unittest.TestCase):\n"
                "    def test_member(self) -> None:\n"
                "        self.assertDictEqual(parse_token('u5'), {'sub': 'u5'})\n",
                encoding="utf-8",
            )
            _commit_all(root, "exercise pytest skips, class skip, bare assert downgrade, and rename")

            report = audit_test_diff(
                root,
                base_ref="HEAD~1",
                test_dirs=("tests",),
                strict_src_dirs=("src",),
                scan_dirs=("src", "scripts"),
            )
            self.assertFalse(report["ok"])
            by_sym = {(r["symbol"], r["subkind"]) for r in report["assertion_weakened_violations"]}
            self.assertEqual(
                by_sym,
                {
                    ("test_bare_assert_eq", "strength_downgraded"),
                    ("test_pytest_mark_xfail_added", "skipped"),
                    ("test_pytest_skip_call_added", "skipped"),
                    ("TestClassLevelSkip.test_member", "skipped"),
                },
            )

    def test_pep517_src_pkg_catches_zero_assertion_verify_named_sut_and_check_diff_fails_closed_by_default(
        self,
    ) -> None:
        # 1. PEP 517 `strict_src_dirs=["src/mypkg"]`: 0-assertion test calling `from mypkg.x import verify_limit`
        #    must NOT be misclassified as an external test assertion helper!
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "pep517-quality-demo",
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
            (root / "src" / "mypkg" / "__init__.py").write_text("", encoding="utf-8")
            (root / "src" / "mypkg" / "x.py").write_text(
                "def verify_limit(val: int) -> bool:\n    return val <= 10\n\n"
                "def check_quota(val: int) -> bool:\n    return val >= 0\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_x.py").write_text(
                "from mypkg.x import check_quota, verify_limit\n\n"
                "def test_hollow_pep517_verify_call() -> None:\n"
                "    verify_limit(5)\n"
                "    check_quota(5)\n",
                encoding="utf-8",
            )

            q_rep = audit_test_quality_static(
                root,
                test_dirs=("tests",),
                strict_src_dirs=("src/mypkg",),
                scan_dirs=("src/mypkg",),
            )
            self.assertFalse(q_rep["ok"])
            self.assertEqual(len(q_rep["no_assertion_violations"]), 1)
            self.assertEqual(q_rep["no_assertion_violations"][0]["symbol"], "test_hollow_pep517_verify_call")

        # 2. `test_audit.py --check-diff --base-ref <ref>` fails closed (exit 1, ok=false) BY DEFAULT
        #    without `--fail-on-diff`, while keeping `--fail-on-diff` and `--report-only`/`--no-fail-on-diff`.
        with tempfile.TemporaryDirectory() as td2:
            root2 = Path(td2).resolve()
            _init_git_repo(root2)
            _write_profile_a_config(root2)
            (root2 / "tests" / "test_gate.py").write_text(
                "import unittest\n\n"
                "class TestGate(unittest.TestCase):\n"
                "    def test_exact_status(self) -> None:\n"
                "        self.assertEqual('ready', 'ready')\n",
                encoding="utf-8",
            )
            _commit_all(root2, "baseline test")

            (root2 / "tests" / "test_gate.py").write_text(
                "import unittest\n\n"
                "class TestGate(unittest.TestCase):\n"
                "    def test_exact_status(self) -> None:\n"
                "        self.assertIsNotNone('ready')\n",
                encoding="utf-8",
            )
            _commit_all(root2, "downgrade exact assertion to non-None")

            # Default `--check-diff` (no `--fail-on-diff` flag) MUST exit 1 with `"ok": false`
            rc_def, out_def, err_def = _run_cli(
                ["--repo-root", str(root2), "--check-diff", "--base-ref", "HEAD~1", "--json"]
            )
            self.assertEqual(rc_def, 1, err_def)
            doc_def = json.loads(out_def)
            self.assertFalse(doc_def["ok"])
            self.assertEqual(doc_def["counts_by_rule"], {"TestAssertionWeakened": 1})

            # Explicit `--report-only` and `--no-fail-on-diff` allow non-blocking reporting when requested
            for opt_flag in ("--report-only", "--no-fail-on-diff"):
                rc_rep, out_rep, err_rep = _run_cli(
                    ["--repo-root", str(root2), "--check-diff", "--base-ref", "HEAD~1", opt_flag, "--json"]
                )
                self.assertEqual(rc_rep, 0, err_rep)
                doc_rep = json.loads(out_rep)
                self.assertTrue(doc_rep["ok"])
                self.assertEqual(doc_rep["counts_by_rule"], {"TestAssertionWeakened": 1})


if __name__ == "__main__":
    unittest.main()
