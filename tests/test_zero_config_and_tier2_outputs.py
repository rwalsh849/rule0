"""Dual-profile tests for zero-config onboarding (#397) and review-pack workflow outputs (#399)."""

from __future__ import annotations

import contextlib
import io
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest

from rule0._cli_verify import run_verify
from rule0.guard import audit_diff_rule0_invariants
from rule0.review_pack import build_review_receipt, render_review_receipt_markdown
from rule0.test_audit import main as _run_test_audit_main

REPO_ROOT = Path(__file__).resolve().parent.parent
REVIEW_PACK_WF = REPO_ROOT / "enforcement" / "github-actions" / "rule0-review-pack.yml"


def _init_git(root: Path) -> None:
    subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True, timeout=15.0)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "t@e.com"], check=True, capture_output=True, timeout=15.0)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "T"], check=True, capture_output=True, timeout=15.0)


def _commit_all(root: Path, msg: str) -> None:
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True, timeout=15.0)
    subprocess.run(["git", "-C", str(root), "commit", "-m", msg], check=True, capture_output=True, timeout=15.0)


class TestZeroConfigOnboardingWedge(unittest.TestCase):
    def test_profile_a_and_b_zero_config_diff_and_verify_without_manifest(self) -> None:
        # Profile A: flat Python package (`mypkg/`) with NO `.agents/rule0.json` and NO `src/`
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git(root)
            (root / "mypkg").mkdir()
            (root / "tests").mkdir()
            (root / "mypkg/app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
            (root / "tests/test_app.py").write_text("def test_add():\n    assert 1 + 1 == 2\n", encoding="utf-8")
            _commit_all(root, "initial")

            # Clean single-commit repo still reports diff=skipped & ok=True
            clean_res = run_verify(root, use_cache=False)
            self.assertTrue(clean_res["ok"], clean_res)
            self.assertEqual(clean_res["diff"]["status"], "skipped")

            # Introduce an unannotated broad except in `mypkg/app.py` + weaken test assertion
            (root / "mypkg/app.py").write_text(
                "def add(a, b):\n    try:\n        return a + b\n    except Exception:\n        return 0\n",
                encoding="utf-8",
            )
            (root / "tests/test_app.py").write_text("def test_add():\n    pass\n", encoding="utf-8")

            diff_viols = audit_diff_rule0_invariants(root, base_ref="main", use_cache=False)
            self.assertTrue(any("[Diff BroadExcept]" in v and "mypkg/app.py" in v for v in diff_viols), diff_viols)

            ta_buf = io.StringIO()
            with contextlib.redirect_stdout(ta_buf):
                ta_rc = _run_test_audit_main(["--repo-root", str(root), "--check-diff", "--base-ref", "main"])
            self.assertEqual(ta_rc, 1, ta_buf.getvalue())
            self.assertIn("test_app.py", ta_buf.getvalue())

            # `rule0 verify --repo-root .` catches dirty changes even on a single-branch local repo with no config
            dirty_res = run_verify(root, use_cache=False)
            self.assertFalse(dirty_res["ok"])
            self.assertTrue(any("mypkg/app.py" in v for v in dirty_res["diff"]["violations"]), dirty_res)

        # Profile B: monorepo (`backend/app.py`) with NO `.agents/rule0.json`, plus nested tests, symlinks, and staged mode
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside_tmp:
            root = Path(tmp)
            outside = Path(outside_tmp)
            (outside / "ext.py").write_text("def bad():\n    try:\n        return 1\n    except Exception:\n        return 0\n", encoding="utf-8")
            _init_git(root)
            (root / "backend/tests").mkdir(parents=True)
            (root / "scripts").mkdir(parents=True)
            (root / "scripts/deploy.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            (root / "backend/api.py").write_text("def ping():\n    return 'ok'\n", encoding="utf-8")
            (root / "backend/tests/test_api.py").write_text("def test_ping():\n    assert 1 == 1\n", encoding="utf-8")
            _commit_all(root, "initial")

            # Nested test helpers & conftest.py must NOT be misclassified as strict_src
            (root / "backend/tests/conftest.py").write_text("SAMPLE = '/Users/fake/fixture'\n", encoding="utf-8")
            (root / "backend/tests/helpers.py").write_text("def h():\n    try:\n        return 1\n    except Exception:\n        return 0\n", encoding="utf-8")
            # Symlink pointing outside repo must be skipped cleanly
            (root / "backend/link_ext.py").symlink_to(outside / "ext.py")
            self.assertEqual(audit_diff_rule0_invariants(root, base_ref="main", use_cache=False), [])

            # Even with top-level `scripts/` present (no `src/`), zero-config diff STILL audits `backend/api.py`
            (root / "backend/api.py").write_text("def ping(mode='auto'):\n    return mode\n", encoding="utf-8")
            diff_viols = audit_diff_rule0_invariants(root, base_ref="main", use_cache=False)
            self.assertTrue(any("[Diff AutoDefault]" in v and "backend/api.py" in v for v in diff_viols), diff_viols)
            subprocess.run(["git", "-C", str(root), "add", "backend/api.py"], check=True, capture_output=True, timeout=15.0)
            staged_viols = audit_diff_rule0_invariants(root, staged=True, use_cache=False)
            self.assertTrue(any("[Diff AutoDefault]" in v and "backend/api.py" in v for v in staged_viols), staged_viols)

            # Zero-config `test-audit --check-diff` auto-discovers `backend/tests/` and catches weakened assertions
            (root / "backend/tests/test_api.py").write_text("def test_ping():\n    pass\n", encoding="utf-8")
            ta_b = io.StringIO()
            with contextlib.redirect_stdout(ta_b):
                rc_b = _run_test_audit_main(["--repo-root", str(root), "--check-diff", "--base-ref", "main"])
            self.assertEqual(rc_b, 1, ta_b.getvalue())
            self.assertIn("backend/tests/test_api.py", ta_b.getvalue())

        # Zero-config repo with NO test directories at all does not crash on `test-audit --check-diff`
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git(root)
            (root / "app.py").write_text("def x():\n    return 1\n", encoding="utf-8")
            _commit_all(root, "initial")
            (root / "app.py").write_text("def x():\n    return 2\n", encoding="utf-8")
            ta_empty = io.StringIO()
            with contextlib.redirect_stdout(ta_empty):
                rc_empty = _run_test_audit_main(["--repo-root", str(root), "--check-diff", "--base-ref", "main"])
            self.assertEqual(rc_empty, 0, ta_empty.getvalue())

        # Unborn HEAD (0 commits) with dirty files still runs cleanly without crashing on HEAD
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git(root)
            (root / "app.py").write_text("def x():\n    return 1\n", encoding="utf-8")
            unborn_res = run_verify(root, use_cache=False)
            self.assertTrue(unborn_res["ok"], unborn_res)
            self.assertEqual(unborn_res["diff"]["status"], "skipped")


class TestReviewPackWorkflowOutputs(unittest.TestCase):
    def test_workflow_declares_and_extracts_risk_tier_and_receipt_sha256(self) -> None:
        wf_text = REVIEW_PACK_WF.read_text(encoding="utf-8")
        # 1. Declares workflow_call outputs + job outputs + step id
        self.assertIn("outputs:\n      risk_tier:", wf_text)
        self.assertIn("value: ${{ jobs.review-pack.outputs.risk_tier }}", wf_text)
        self.assertIn("value: ${{ jobs.review-pack.outputs.receipt_sha256 }}", wf_text)
        self.assertIn("risk_tier: ${{ steps.review-pack.outputs.risk_tier }}", wf_text)
        self.assertIn("receipt_sha256: ${{ steps.review-pack.outputs.receipt_sha256 }}", wf_text)
        self.assertIn("id: review-pack", wf_text)

        # 2. Extract and run the exact embedded Python $GITHUB_OUTPUT extractor on a live receipt
        m = re.search(
            r'LIVE_RECEIPT="\$LIVE_RECEIPT" python3 - <<\'PY\' >> "\$GITHUB_OUTPUT" \|\| OUTPUT_RC=\$\?\n(.*?)\n[ \t]*PY\b',
            wf_text,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(m, "Failed to locate GITHUB_OUTPUT extractor script in rule0-review-pack.yml")
        script = textwrap.dedent(m.group(1))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git(root)
            (root / "src").mkdir()
            (root / "src/mod.py").write_text("def f():\n    return 1\n", encoding="utf-8")
            _commit_all(root, "base")
            (root / "src/mod.py").write_text(
                "def f():\n    try:\n        return 1\n    except Exception:  # rule0-ok: intentional tier2 trigger\n        return 0\n",
                encoding="utf-8",
            )
            _commit_all(root, "tier2 change")

            receipt = build_review_receipt(root, base_ref="HEAD~1")
            self.assertEqual(receipt["risk_tier"], 2)
            md = render_review_receipt_markdown(receipt)
            # Test UTF-8 BOM + bare CR normalization + earlier END marker resilience
            receipt_file = root / "live_pr_receipt.md"
            receipt_file.write_bytes(("\ufeff<!-- rule0-review-receipt:end -->\r" + md.replace("\n", "\r")).encode("utf-8"))

            env = dict(os.environ)
            env["LIVE_RECEIPT"] = str(receipt_file)
            proc = subprocess.run(
                [sys.executable, "-c", script],
                env=env,
                capture_output=True,
                text=True,
                check=True,
                timeout=15.0,
            )
            lines = dict(ln.split("=", 1) for ln in proc.stdout.strip().splitlines() if "=" in ln)
            self.assertEqual(lines.get("risk_tier"), "2")
            self.assertEqual(lines.get("receipt_sha256"), receipt["receipt_sha256"])

            # Fail closed (SystemExit(1) + zero stdout) on corrupt JSON, non-finite NaN, or missing markers
            compiled_script = compile(script, "rule0-review-pack.yml", "exec")
            prev_live = os.environ.get("LIVE_RECEIPT")
            try:
                os.environ["LIVE_RECEIPT"] = str(receipt_file)
                for bad_md in (
                    "no markers here\n",
                    '<!-- rule0-review-receipt:begin -->\n```json\n{"risk_tier": NaN}\n```\n<!-- rule0-review-receipt:end -->\n',
                    '<!-- rule0-review-receipt:begin -->\n```json\n{"risk_tier": 99, "receipt_sha256": "bad"}\n```\n<!-- rule0-review-receipt:end -->\n',
                ):
                    receipt_file.write_text(bad_md, encoding="utf-8")
                    out_buf = io.StringIO()
                    err_buf = io.StringIO()
                    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                        with self.assertRaises(SystemExit) as ctx_exit:
                            exec(compiled_script, {"__name__": "__main__"})
                    self.assertEqual(ctx_exit.exception.code, 1, bad_md)
                    self.assertEqual(out_buf.getvalue().strip(), "", bad_md)
                    self.assertIn("[ReviewPackOutputError]", err_buf.getvalue())
            finally:
                if prev_live is None:
                    os.environ.pop("LIVE_RECEIPT", None)
                else:
                    os.environ["LIVE_RECEIPT"] = prev_live


if __name__ == "__main__":
    unittest.main()
