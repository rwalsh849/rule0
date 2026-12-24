"""Unit tests for IP-Safe Engineering Assurance Brief & Rule0Plugin.on_assurance_brief (`DEC-022`, `#231`)."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from typing import Any, Dict, Optional, Sequence

from rule0._cli_assurance import (
    audit_engineering_brief_for_leaks,
    build_engineering_assurance_brief,
)
from rule0.cli import main as cli_main
from rule0.config import ProjectConfig
from rule0.plugins import (
    Rule0Plugin,
    register_builtin_plugin_factory,
    unregister_builtin_plugin_factory,
)


def _git_init_and_commit(root: Path) -> None:
    subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "Test User"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "commit", "-m", "chore: init"], check=True, capture_output=True)


def _write_clean_repo(root: Path, *, monorepo: bool = False) -> None:
    src_dir = "backend/src" if monorepo else "src"
    test_dir = "backend/tests" if monorepo else "tests"
    (root / ".agents").mkdir(parents=True, exist_ok=True)
    (root / ".agents" / "rule0.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "repo_name": "secret-app",
                "rule0": {
                    "scan_dirs": [src_dir],
                    "strict_src_dirs": [src_dir],
                    "locked_clean_paths": [src_dir],
                },
                "test_audit": {"test_dirs": [test_dir]},
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (root / src_dir).mkdir(parents=True, exist_ok=True)
    (root / src_dir / "proprietary_billing_core.py").write_text(
        "def compute_invoice(amount: float) -> float:\n    return amount * 1.0\n",
        encoding="utf-8",
    )
    (root / test_dir).mkdir(parents=True, exist_ok=True)
    (root / test_dir / "test_billing.py").write_text(
        "import unittest\n\nclass TestBilling(unittest.TestCase):\n    def test_ok(self) -> None:\n        self.assertTrue(True)\n",
        encoding="utf-8",
    )


class _DummyAssurancePlugin(Rule0Plugin):
    name = "dummy_assurance"

    def on_assurance_brief(
        self,
        repo_root: Path,
        config: ProjectConfig,
        *,
        redaction_level: str = "public",
        allow_dirty: bool = False,
        forbid_terms: Sequence[str] = (),
    ) -> Optional[Dict[str, Any]]:
        _ = (repo_root, config, allow_dirty, forbid_terms)
        return {
            "ok": True,
            "errors": [],
            "brief": {
                "redaction_level": redaction_level,
                "cryptographic_binding": {"spec_tree_sha256": "a" * 64},
                "requirements_count": 12,
            },
            "markdown": "## Requirements Assurance (Plugin)\n\n- Capabilities: `12`\n",
        }


class TestEngineeringAssuranceBrief(unittest.TestCase):
    def test_standalone_and_plugin_composed_assurance_brief_dual_profile(self) -> None:
        for monorepo in (False, True):
            with self.subTest(monorepo=monorepo), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                _write_clean_repo(root, monorepo=monorepo)
                _git_init_and_commit(root)

                # 1. Standalone lean rule0 assurance brief emits aggregate posture with ZERO file paths
                res = build_engineering_assurance_brief(root, redaction_level="public")
                self.assertTrue(res["ok"], res["errors"])
                self.assertTrue(res["brief"]["certified"])
                self.assertTrue(res["brief"]["engineering_guardrails"]["guard_clean"])
                self.assertEqual(res["brief"]["engineering_guardrails"]["scanned_module_count"], 1)
                self.assertEqual(res["brief"]["test_hygiene"]["test_file_count"], 1)
                combined = res["json_text"] + "\n" + res["markdown"]
                self.assertNotIn("proprietary_billing_core.py", combined)
                self.assertNotIn(str(root), combined)

                # 2. Composed with a Rule0Plugin.on_assurance_brief() provider merges sections & binding cleanly
                register_builtin_plugin_factory("dummy_assurance", lambda _r, _c=None: _DummyAssurancePlugin())
                self.addCleanup(unregister_builtin_plugin_factory, "dummy_assurance")

                out_md = root / "brief.md"
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli_main(
                        [
                            "assurance-brief",
                            "--repo-root",
                            str(root),
                            "--redaction-level",
                            "partner",
                            "--output",
                            str(out_md),
                        ]
                    )
                self.assertEqual(rc, 0, buf.getvalue())
                self.assertTrue(out_md.is_file())
                md_text = out_md.read_text(encoding="utf-8")
                self.assertIn("Requirements Assurance (Plugin)", md_text)
                self.assertIn("a" * 64, md_text)
                self.assertNotIn("proprietary_billing_core.py", md_text)
                unregister_builtin_plugin_factory("dummy_assurance")

                # 3. Standalone CLI --format json outputs parseable JSON without plugin section
                out_json = io.StringIO()
                with redirect_stdout(out_json):
                    rc_json = cli_main(["assurance-brief", "--repo-root", str(root), "--format", "json", "--allow-dirty"])
                self.assertEqual(rc_json, 0, out_json.getvalue())
                parsed_json = json.loads(out_json.getvalue())
                self.assertTrue(parsed_json["engineering_guardrails"]["guard_clean"])
                self.assertNotIn("plugins", parsed_json)

    def test_assurance_leak_guard_and_dirty_tree_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            _write_clean_repo(root, monorepo=False)
            _git_init_and_commit(root)

            # 1. Dirty tree fails closed by default
            (root / "untracked.txt").write_text("dirty\n", encoding="utf-8")
            res_dirty = build_engineering_assurance_brief(root, allow_dirty=False)
            self.assertFalse(res_dirty["ok"])
            self.assertTrue(any("[AssuranceDirtyTree]" in e for e in res_dirty["errors"]), res_dirty["errors"])

            # 2. --forbid-terms-file fails closed and writes NOTHING to --output
            terms_file = root / "forbid.txt"
            terms_file.write_text("Engineering Assurance Brief\n", encoding="utf-8")
            blocked_out = root / "blocked.md"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "assurance-brief",
                        "--repo-root",
                        str(root),
                        "--allow-dirty",
                        "--forbid-terms-file",
                        str(terms_file),
                        "--output",
                        str(blocked_out),
                    ]
                )
            self.assertEqual(rc, 1, buf.getvalue())
            self.assertIn("[AssuranceLeakGuard]", buf.getvalue())
            self.assertFalse(blocked_out.exists())

            # 3. Direct leak guard rejects leaked source paths
            leaks = audit_engineering_brief_for_leaks(
                ["Accidental mention of src/proprietary_billing_core.py"],
                repo_root=root,
                scanned_relpaths=["src/proprietary_billing_core.py"],
            )
            self.assertEqual(len(leaks), 1)
            self.assertIn("[AssuranceLeakGuard]", leaks[0])


if __name__ == "__main__":
    unittest.main()
