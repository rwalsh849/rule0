"""Dual-profile regression tests for #374, #375, and #376."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from rule0._cli_verify import run_verify
from rule0._guard_assets import is_pre_edit_context_enforced
from rule0.cli import main as cli_main
from rule0.config import load_config
from rule0.guard import main as guard_main


def _init_profile_git_repo(root: Path, *, profile: str) -> Path:
    """Create a minimal Profile A (`src/`+`scripts/`) or Profile B (`backend/`+`frontend/`) Git repo."""
    if profile == "profile_a":
        src_rel = "src/calc.py"
        cfg_data = {
            "schema_version": "1.0",
            "rule0": {
                "scan_dirs": ["src", "scripts"],
                "strict_src_dirs": ["src"],
                "check_magic_numbers_in_diff": True,
            },
            "test_audit": {"test_dirs": ["tests"]},
        }
        (root / "scripts").mkdir(parents=True, exist_ok=True)
        (root / "scripts" / "helper.py").write_text("VALUE = 1\n", encoding="utf-8")
    else:
        src_rel = "backend/app/calc.py"
        cfg_data = {
            "schema_version": "1.0",
            "rule0": {
                "scan_dirs": ["backend/app", "frontend"],
                "strict_src_dirs": ["backend/app"],
                "check_magic_numbers_in_diff": True,
            },
            "test_audit": {"test_dirs": ["tests"]},
        }
        (root / "backend" / "app").mkdir(parents=True, exist_ok=True)
        (root / "backend" / "__init__.py").write_text("", encoding="utf-8")
        (root / "backend" / "app" / "__init__.py").write_text("", encoding="utf-8")
        (root / "frontend").mkdir(parents=True, exist_ok=True)
        (root / "frontend" / "index.ts").write_text("export const ok = true;\n", encoding="utf-8")

    (root / ".agents").mkdir(parents=True, exist_ok=True)
    (root / ".agents" / "rule0.json").write_text(json.dumps(cfg_data, indent=2) + "\n", encoding="utf-8")
    src_path = root / src_rel
    src_path.parent.mkdir(parents=True, exist_ok=True)
    if profile == "profile_a":
        (root / "src" / "__init__.py").write_text("", encoding="utf-8")
    src_path.write_text(
        "def is_positive(x: int) -> bool:\n    return x > 0\n",
        encoding="utf-8",
    )
    (root / "tests").mkdir(parents=True, exist_ok=True)
    imp = "from src.calc import is_positive" if profile == "profile_a" else "from backend.app.calc import is_positive"
    (root / "tests" / "test_calc.py").write_text(
        "import unittest\n"
        f"{imp}\n\n"
        "class TestCalc(unittest.TestCase):\n"
        "    def test_positive_and_zero(self) -> None:\n"
        "        self.assertTrue(is_positive(1))\n"
        "        self.assertFalse(is_positive(0))\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=root, check=True)
    subprocess.run(["git", "add", "."], cwd=root, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "initial"], cwd=root, check=True)
    return src_path


class TestDefaultDiffPreEditAndVerifyMutate(unittest.TestCase):
    def test_guard_check_auto_audits_dirty_diff_and_respects_no_check_diff_dual_profile(self) -> None:
        """#374: `rule0 guard --check` catches diff magic numbers on dirty Git trees unless `--no-check-diff`."""
        for profile in ("profile_a", "profile_b"):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                src_path = _init_profile_git_repo(root, profile=profile)

                # Clean repo passes --check cleanly
                out_clean = io.StringIO()
                with contextlib.redirect_stdout(out_clean):
                    rc_clean = guard_main(["--repo-root", str(root), "--check", "--no-cache"])
                self.assertEqual(rc_clean, 0)
                self.assertIn("OK: 0 Rule 0 structural violations", out_clean.getvalue())

                # Introduce a diff-only magic number without passing --check-diff
                src_path.write_text(
                    "def is_positive(x: int) -> bool:\n"
                    "    if x > 42:\n"
                    "        return True\n"
                    "    return x > 0\n",
                    encoding="utf-8",
                )
                out_dirty = io.StringIO()
                with contextlib.redirect_stdout(out_dirty):
                    rc_dirty = guard_main(["--repo-root", str(root), "--check", "--no-cache"])
                self.assertEqual(rc_dirty, 1)
                self.assertIn("DIFF VIOLATION:", out_dirty.getvalue())
                self.assertIn("MagicNumber", out_dirty.getvalue())

                # Explicit --no-check-diff opts out to structural-only sweep
                out_optout = io.StringIO()
                with contextlib.redirect_stdout(out_optout):
                    rc_optout = guard_main(["--repo-root", str(root), "--check", "--no-check-diff", "--no-cache"])
                self.assertEqual(rc_optout, 0)
                self.assertNotIn("DIFF VIOLATION:", out_optout.getvalue())

                # Mutual exclusion fail-closed
                err_mut = io.StringIO()
                with contextlib.redirect_stderr(err_mut):
                    rc_mut = guard_main(["--repo-root", str(root), "--check-diff", "--no-check-diff"])
                self.assertEqual(rc_mut, 2)

                # Untracked new Python file with magic number MUST also trigger auto diff check (P1 cold audit)
                subprocess.run(["git", "checkout", "--", str(src_path)], cwd=root, check=True)
                untracked_py = src_path.parent / "new_untracked.py"
                untracked_py.write_text("def f(x: int) -> bool:\n    return x > 999\n", encoding="utf-8")
                out_untr = io.StringIO()
                with contextlib.redirect_stdout(out_untr):
                    rc_untr = guard_main(["--repo-root", str(root), "--check", "--no-cache"])
                self.assertEqual(rc_untr, 1)
                self.assertIn("MagicNumber", out_untr.getvalue())
                untracked_py.unlink()

    def test_pre_edit_context_hook_auto_enabled_when_system_graph_exists_dual_profile(self) -> None:
        """#375: `is_pre_edit_context_enforced` + `rule0 init/sync` default ON when `spec/architecture/system_graph.json` exists."""
        for profile in ("profile_a", "profile_b"):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                _init_profile_git_repo(root, profile=profile)

                # Without spec/architecture/system_graph.json -> False in default hybrid/iterative mode
                cfg_no_spec = load_config(root, require_config=True)
                self.assertFalse(is_pre_edit_context_enforced(cfg_no_spec, repo_root=root))

                # Add spec/architecture/system_graph.json -> defaults True even without workflow_mode=spec_first
                (root / "spec" / "architecture").mkdir(parents=True, exist_ok=True)
                (root / "spec" / "architecture" / "system_graph.json").write_text('{"nodes": []}\n', encoding="utf-8")
                self.assertTrue(is_pre_edit_context_enforced(cfg_no_spec, repo_root=root))

                # `rule0 init --harness claude,antigravity` wires PreToolUse pre-edit matchers automatically
                rc_init = cli_main(
                    [
                        "init",
                        "--repo-root",
                        str(root),
                        "--level",
                        "2",
                        "--harness",
                        "claude,antigravity",
                        "--force",
                        "--skip-hooks",
                    ]
                )
                self.assertEqual(rc_init, 0)
                claude_settings = json.loads((root / ".claude" / "settings.json").read_text(encoding="utf-8"))
                claude_matchers = [e.get("matcher") for e in claude_settings["hooks"]["PreToolUse"]]
                self.assertIn("Edit|Write|MultiEdit|NotebookEdit", claude_matchers)

                agy_hooks = json.loads((root / ".agents" / "hooks.json").read_text(encoding="utf-8"))
                agy_matchers = [e.get("matcher") for e in agy_hooks["rule0-anti-hack-guard"]["PreToolUse"]]
                self.assertIn("edit_file", agy_matchers)

                # Explicit enforce_pre_edit_context: false still opts out cleanly
                cfg_raw = json.loads((root / ".agents" / "rule0.json").read_text(encoding="utf-8"))
                cfg_raw["spec"] = {"enforce_pre_edit_context": False}
                (root / ".agents" / "rule0.json").write_text(json.dumps(cfg_raw, indent=2) + "\n", encoding="utf-8")
                self.assertFalse(is_pre_edit_context_enforced(load_config(root, require_config=True), repo_root=root))

                # Escaping spec_dir (`..` or absolute path) must fail closed to False (P1 cold audit)
                cfg_raw["spec"] = {"spec_dir": "../outside"}
                (root / ".agents" / "rule0.json").write_text(json.dumps(cfg_raw, indent=2) + "\n", encoding="utf-8")
                self.assertFalse(is_pre_edit_context_enforced(load_config(root, require_config=True), repo_root=root))

    def test_verify_mutate_diff_kills_and_fails_closed_dual_profile(self) -> None:
        """#376: `rule0 verify --mutate-diff` enforces diff-scoped mutation kill rate and fails closed on survivors."""
        for profile in ("profile_a", "profile_b"):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                src_path = _init_profile_git_repo(root, profile=profile)
                imp = (
                    "from src.calc import is_positive, is_adult"
                    if profile == "profile_a"
                    else "from backend.app.calc import is_positive, is_adult"
                )

                # Add a new guarded function with a boundary check; start with a WEAK test so a mutant survives
                src_path.write_text(
                    "MIN_ADULT_AGE = 18\n\n"
                    "def is_positive(x: int) -> bool:\n"
                    "    return x > 0\n\n"
                    "def is_adult(age: int) -> bool:\n"
                    "    if age >= MIN_ADULT_AGE:\n"
                    "        return True\n"
                    "    return False\n",
                    encoding="utf-8",
                )
                (root / "tests" / "test_calc.py").write_text(
                    "import unittest\n"
                    f"{imp}\n\n"
                    "class TestCalc(unittest.TestCase):\n"
                    "    def test_positive_and_zero(self) -> None:\n"
                    "        self.assertTrue(is_positive(1))\n"
                    "        self.assertFalse(is_positive(0))\n\n"
                    "    def test_adult_weak(self) -> None:\n"
                    "        self.assertTrue(is_adult(25))\n",
                    encoding="utf-8",
                )
                # Weak boundary test allows `>=` -> `>` mutant to survive -> fails closed at min_mutation_score=1.0
                res_fail = run_verify(
                    root,
                    base_ref="HEAD",
                    mutate_diff=True,
                    min_mutation_score=1.0,
                    use_cache=False,
                )
                self.assertFalse(res_fail["ok"])
                self.assertTrue(any("TestMutationScoreBelowThreshold" in v for v in res_fail["violations"]))
                self.assertIn("mut-fail(", res_fail["summary"])

                # Strengthen test at boundary (age == 18) -> kills all mutants -> VERIFY [OK]
                (root / "tests" / "test_calc.py").write_text(
                    "import unittest\n"
                    f"{imp}\n\n"
                    "class TestCalc(unittest.TestCase):\n"
                    "    def test_positive_and_zero(self) -> None:\n"
                    "        self.assertTrue(is_positive(1))\n"
                    "        self.assertFalse(is_positive(0))\n\n"
                    "    def test_adult_boundary(self) -> None:\n"
                    "        self.assertTrue(is_adult(18))\n"
                    "        self.assertFalse(is_adult(17))\n",
                    encoding="utf-8",
                )
                out_cli = io.StringIO()
                with contextlib.redirect_stdout(out_cli):
                    rc_ok = cli_main(
                        [
                            "verify",
                            "--repo-root",
                            str(root),
                            "--base-ref",
                            "HEAD",
                            "--mutate-diff",
                            "--min-mutation-score",
                            "1.0",
                            "--no-cache",
                            "--json",
                        ]
                    )
                self.assertEqual(rc_ok, 0)
                payload = json.loads(out_cli.getvalue())
                self.assertTrue(payload["ok"])
                self.assertGreater(payload["tests"]["mutation"]["killed"], 0)
                self.assertEqual(payload["tests"]["mutation"]["survived"], 0)

                # Fail-closed CLI validation: --staged + --mutate-diff and modifier flags without --mutate-diff (P1/P2 cold audit)
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(
                        cli_main(["verify", "--repo-root", str(root), "--staged", "--mutate-diff"]),
                        2,
                    )
                    self.assertEqual(
                        cli_main(["verify", "--repo-root", str(root), "--min-mutation-score", "0.8"]),
                        2,
                    )
                    self.assertEqual(
                        cli_main(["verify", "--repo-root", str(root), "--max-mutants", "5"]),
                        2,
                    )
                res_staged_mut = run_verify(root, staged=True, mutate_diff=True, use_cache=False)
                self.assertFalse(res_staged_mut["ok"])
                self.assertTrue(any("TestMutationError" in v for v in res_staged_mut["violations"]))


if __name__ == "__main__":
    unittest.main()
