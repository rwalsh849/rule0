"""Dual-profile tests for opt-in `test_audit.code_diff_test_policy` (`off` | `advise` | `enforce`)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from rule0 import guard, review_pack
from rule0.config import ConfigError, load_config


def _git(repo: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test Bot",
        "GIT_AUTHOR_EMAIL": "bot@example.com",
        "GIT_COMMITTER_NAME": "Test Bot",
        "GIT_COMMITTER_EMAIL": "bot@example.com",
    }
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
    )
    return proc.stdout


def _init_repo(repo: Path) -> None:
    _git(repo, "init", "-b", "main")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "initial")


class TestCodeDiffTestPolicyDualProfile(unittest.TestCase):
    def test_profile_a_advise_vs_enforce_probes_docs_exemptions_and_review_pack(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / "probes").mkdir()
            (root / "docs").mkdir()
            (root / "tests").mkdir()
            (root / "src" / "core.py").write_text("def calc(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
            (root / "probes" / "bench.py").write_text("def run_bench() -> int:\n    return 1\n", encoding="utf-8")
            (root / "tests" / "test_core.py").write_text(
                "import unittest\nfrom src.core import calc\n\n"
                "class TestCore(unittest.TestCase):\n"
                "    def test_calc(self) -> None:\n"
                "        self.assertEqual(calc(1), 2)\n",
                encoding="utf-8",
            )
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src", "probes"], "strict_src_dirs": ["src"]},
                        "test_audit": {"test_dirs": ["tests"], "code_diff_test_policy": "off"},
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            _init_repo(root)
            _git(root, "checkout", "-b", "feat/probe-work")

            # Modify probes/bench.py without touching tests/
            (root / "probes" / "bench.py").write_text("def run_bench() -> int:\n    return 2\n", encoding="utf-8")
            _git(root, "add", "probes/bench.py")
            _git(root, "commit", "-q", "-m", "perf: update probe bench")

            # 1. Default `off`: passes both guard --check-diff and review-pack Tier 0
            cfg_off = load_config(root)
            self.assertEqual(guard.audit_diff_rule0_invariants(root, base_ref="main", config=cfg_off), [])
            rp_off = review_pack.build_review_receipt(root, base_ref="main", config=cfg_off, allow_dirty=True)
            self.assertEqual(rp_off["risk_tier"], 0)

            # 2. Option 1 (`advise`): passes guard --check-diff, routes review-pack to Tier 1 with hotspot
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src", "probes"], "strict_src_dirs": ["src"]},
                        "test_audit": {"test_dirs": ["tests"], "code_diff_test_policy": "advise"},
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            cfg_adv = load_config(root)
            self.assertEqual(guard.audit_diff_rule0_invariants(root, base_ref="main", config=cfg_adv), [])
            rp_adv = review_pack.build_review_receipt(root, base_ref="main", config=cfg_adv, allow_dirty=True)
            self.assertTrue(rp_adv["pillar_testing"]["ok"])
            self.assertEqual(rp_adv["risk_tier"], 1)
            hs_kinds = {h["kind"] for h in rp_adv["attention_hotspots"]}
            self.assertIn("untested_code_diff", hs_kinds)

            # 3. Option 2 (`enforce`): fails closed in guard --check-diff AND review-pack Pillar 2 (Tier 2)
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src", "probes"], "strict_src_dirs": ["src"]},
                        "test_audit": {"test_dirs": ["tests"], "code_diff_test_policy": "enforce"},
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            cfg_enf = load_config(root)
            viols = guard.audit_diff_rule0_invariants(root, base_ref="main", config=cfg_enf)
            self.assertTrue(any("[Diff MissingTests]" in v and "probes/bench.py" in v for v in viols), viols)
            rp_enf = review_pack.build_review_receipt(root, base_ref="main", config=cfg_enf, allow_dirty=True)
            self.assertFalse(rp_enf["pillar_testing"]["ok"])
            self.assertEqual(rp_enf["risk_tier"], 2)

            # 4. Exempt glob escape hatch allows exempted file cleanly
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src", "probes"], "strict_src_dirs": ["src"]},
                        "test_audit": {
                            "test_dirs": ["tests"],
                            "code_diff_test_policy": "enforce",
                            "code_diff_test_exempt_globs": ["probes/*.py"],
                        },
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            cfg_ex = load_config(root)
            self.assertEqual(guard.audit_diff_rule0_invariants(root, base_ref="main", config=cfg_ex), [])

            # 5. Adding a fast smoke test satisfies `enforce` with zero exemptions
            (root / "tests" / "test_bench.py").write_text(
                "import unittest\nfrom probes.bench import run_bench\n\n"
                "class TestBench(unittest.TestCase):\n"
                "    def test_smoke(self) -> None:\n"
                "        self.assertEqual(run_bench(), 2)\n",
                encoding="utf-8",
            )
            self.assertEqual(guard.audit_diff_rule0_invariants(root, base_ref="main", config=cfg_enf), [])

    def test_profile_b_monorepo_polyglot_docs_rule0_ok_and_invalid_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / "backend").mkdir()
            (root / "frontend").mkdir()
            (root / "docs").mkdir()
            (root / "backend" / "api.py").write_text("def ok() -> bool:\n    return True\n", encoding="utf-8")
            (root / "frontend" / "view.ts").write_text("export const x = 1;\n", encoding="utf-8")
            (root / "docs" / "guide.md").write_text("# Guide\n", encoding="utf-8")
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["backend", "frontend"], "strict_src_dirs": ["backend"]},
                        "test_audit": {
                            "test_dirs": ["backend/tests", "frontend/__tests__"],
                            "code_diff_test_policy": "enforce",
                        },
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            _init_repo(root)
            _git(root, "checkout", "-b", "feat/ui-change")

            # Docs-only change passes under `enforce`
            (root / "docs" / "guide.md").write_text("# Updated Guide\n", encoding="utf-8")
            cfg = load_config(root)
            self.assertEqual(guard.audit_diff_rule0_invariants(root, base_ref="main", config=cfg), [])

            # Untested TypeScript file fails closed under `enforce`
            (root / "frontend" / "view.ts").write_text("export const x = 2;\n", encoding="utf-8")
            viols = guard.audit_diff_rule0_invariants(root, base_ref="main", config=cfg)
            self.assertTrue(any("[Diff MissingTests]" in v and "frontend/view.ts" in v for v in viols), viols)

            # Cold-audit P1 regression: string-literal spoof MUST NOT bypass `enforce`
            (root / "frontend" / "view.ts").write_text('export const msg = "// rule0-ok: spoofed";\n', encoding="utf-8")
            viols_spoof = guard.audit_diff_rule0_invariants(root, base_ref="main", config=cfg)
            self.assertTrue(any("[Diff MissingTests]" in v for v in viols_spoof), viols_spoof)

            # Cold-audit P1 regression: --staged MUST inspect staged blob, not unstaged working-tree comment
            _git(root, "add", "frontend/view.ts")
            (root / "frontend" / "view.ts").write_text("// rule0-ok: unstaged bypass\nexport const x = 2;\n", encoding="utf-8")
            viols_staged = guard.audit_diff_rule0_invariants(root, staged=True, config=cfg)
            self.assertTrue(any("[Diff MissingTests]" in v for v in viols_staged), viols_staged)
            _git(root, "reset", "HEAD", "--", "frontend/view.ts")

            # Inline `// rule0-ok: <reason>` escape hatch for pure constant/formatting refactor clears guard
            (root / "frontend" / "view.ts").write_text("export const x = 2; // rule0-ok: constant bump only\n", encoding="utf-8")
            self.assertEqual(guard.audit_diff_rule0_invariants(root, base_ref="main", config=cfg), [])

            # Negative: invalid policy string fails closed with ConfigError
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "test_audit": {"code_diff_test_policy": "strict"},
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError):
                load_config(root)


if __name__ == "__main__":
    unittest.main()
