"""Unit tests for the unified `rule0` CLI, Option A init/sync materialization, and drift warnings."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

from rule0 import __version__
from rule0 import cli
from rule0 import guard
from rule0._guard_assets import check_materialized_asset_version_drift
from rule0.config import load_config

REPO_ROOT = Path(__file__).resolve().parent.parent


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(cwd), *args],
        check=True,
        capture_output=True,
        text=True,
        timeout=15.0,
    )


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue()


def _run_guard(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = guard.main(argv)
    return rc, out.getvalue(), err.getvalue()


class TestUnifiedCliDispatch(unittest.TestCase):
    def test_help_and_version_and_direct_script_execution(self) -> None:
        proc_help = subprocess.run(
            [sys.executable, str(REPO_ROOT / "rule0" / "cli.py"), "--help"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15.0,
        )
        self.assertEqual(proc_help.returncode, 0, proc_help.stderr)
        for sub in (
            "init",
            "sync",
            "guard",
            "check",
            "spec",
            "test-audit",
            "ledger",
            "split-audit",
            "queue",
            "train",
            "worktree",
            "bootstrap",
        ):
            self.assertIn(sub, proc_help.stdout)

        proc_ver = subprocess.run(
            [sys.executable, str(REPO_ROOT / "rule0" / "cli.py"), "--version"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15.0,
        )
        self.assertEqual(proc_ver.returncode, 0, proc_ver.stderr)
        self.assertEqual(proc_ver.stdout.strip(), f"rule0 {__version__}")

    def test_every_subcommand_help_exits_zero(self) -> None:
        subcommands = (
            "init",
            "sync",
            "guard",
            "check",
            "spec",
            "test-audit",
            "ledger",
            "split-audit",
            "queue",
            "train",
            "worktree",
            "bootstrap",
        )
        for sub in subcommands:
            out = io.StringIO()
            err = io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                with self.assertRaises(SystemExit) as cm:
                    cli.main([sub, "--help"])
            self.assertEqual(cm.exception.code, 0, f"{sub} --help failed: {err.getvalue()}")
            self.assertIn("usage:", out.getvalue().lower(), f"{sub} --help missing usage")

    def test_no_args_prints_help_and_returns_zero(self) -> None:
        rc, stdout, _stderr = _run_cli([])
        self.assertEqual(rc, 0)
        self.assertIn("usage: rule0", stdout)

    def test_check_alias_defaults_to_guard_check_and_dispatches_other_subcommands(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "src").mkdir()
            (root / "src" / "clean.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
            (root / "tests").mkdir()
            (root / "tests" / "test_clean.py").write_text("import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(1 + 1, 2)\n", encoding="utf-8")
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "dispatch-demo",
                        "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
                    }
                ),
                encoding="utf-8",
            )

            rc_check, out_check, err_check = _run_cli(["check", "--repo-root", str(root)])
            self.assertEqual(rc_check, 0, err_check)
            self.assertIn("OK: 0 Rule 0 structural violations", out_check)

            rc_guard, out_guard, err_guard = _run_cli(["guard", "--repo-root", str(root), "--baseline-report", "--json"])
            self.assertEqual(rc_guard, 0, err_guard)
            payload = json.loads(out_guard)
            self.assertEqual(payload["clean_file_count"], 1)

            rc_ta, out_ta, err_ta = _run_cli(["test-audit", "--repo-root", str(root), "--check-static"])
            self.assertEqual(rc_ta, 0, err_ta)
            self.assertIn("OK:", out_ta)

            ledger_path = root / "experiments" / "ledger.jsonl"
            ledger_path.parent.mkdir(parents=True)
            ledger_path.write_text(
                json.dumps(
                    {"run_id": "r1", "status": "baseline", "metrics": {"precision": 0.9, "recall": 0.9, "f1": 0.9}}
                )
                + "\n",
                encoding="utf-8",
            )
            rc_led, out_led, err_led = _run_cli(["ledger", "--ledger", str(ledger_path), "--verify"])
            self.assertEqual(rc_led, 0, err_led)
            self.assertTrue(json.loads(out_led)["ok"])

            rc_spec, out_spec, err_spec = _run_cli(["spec", "--repo-root", str(REPO_ROOT), "--check"])
            self.assertEqual(rc_spec, 0, err_spec)
            self.assertIn("OK:", out_spec)


class TestInitSyncAndAssetMaterialization(unittest.TestCase):
    def test_init_levels_1_2_3_materialize_exact_assets_and_valid_config(self) -> None:
        expected_l1_standards = {"RULE0.md"}
        expected_l1_skills = {"rule0-diff-audit"}
        expected_l2_standards = {
            "RULE0.md",
            "SDID.md",
            "EXPERIMENT_LEDGER.md",
            "ML_HILL_CLIMBING.md",
            "EVAL_AND_OUTPUT_AUDIT.md",
        }
        expected_l2_skills = {"rule0-diff-audit", "spec-distill-and-audit", "looking-for-trouble"}
        all_standards = {p.name for p in (REPO_ROOT / "standards").glob("*.md") if p.is_file()}
        all_skills = {p.name for p in (REPO_ROOT / "skills").iterdir() if p.is_dir() and not p.name.startswith(".")}

        for level, exp_std, exp_sk in (
            (1, expected_l1_standards, expected_l1_skills),
            (2, expected_l2_standards, expected_l2_skills),
            (3, all_standards, all_skills),
        ):
            with self.subTest(level=level), tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                _git(root, "init", "-b", "main")
                (root / "src").mkdir()
                (root / "scripts").mkdir()
                (root / "src" / "app.py").write_text("def ok() -> int:\n    return 1\n", encoding="utf-8")

                rc, stdout, stderr = _run_cli(["init", "--repo-root", str(root), "--level", str(level), "--json"])
                self.assertEqual(rc, 0, stderr)
                summary = json.loads(stdout)
                self.assertEqual(summary["level"], level)
                self.assertEqual(summary["version"], __version__)
                self.assertEqual(set(summary["installed_hooks"]), {"pre-commit", "pre-push"})

                cfg = load_config(root, require_config=True)
                self.assertEqual(cfg.repo_name, root.name)
                self.assertEqual(list(cfg.rule0.scan_dirs), ["src", "scripts"])
                self.assertEqual(list(cfg.rule0.strict_src_dirs), ["src"])

                assets_dir = root / ".agents" / "rule0"
                self.assertEqual((assets_dir / "VERSION").read_text(encoding="utf-8").strip(), __version__)
                manifest = json.loads((assets_dir / "MANIFEST.json").read_text(encoding="utf-8"))
                self.assertEqual(manifest["version"], __version__)
                self.assertEqual(manifest["level"], level)
                self.assertTrue(manifest["files"])

                actual_std = {p.name for p in (assets_dir / "standards").glob("*.md")}
                actual_sk = {p.name for p in (assets_dir / "skills").iterdir() if p.is_dir()}
                self.assertEqual(actual_std, exp_std)
                self.assertEqual(actual_sk, exp_sk)

                for hook_name in ("pre-commit", "pre-push"):
                    hp = root / ".git" / "hooks" / hook_name
                    self.assertTrue(hp.is_file())
                    self.assertIn(cli.MANAGED_HOOK_MARKER, hp.read_text(encoding="utf-8"))
                    if os.name != "nt":
                        self.assertTrue(bool(hp.stat().st_mode & stat.S_IXUSR))

    def test_init_refuses_overwrite_without_force_and_supports_brownfield_ratchets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "src" / "clean").mkdir(parents=True)
            (root / "src" / "legacy").mkdir(parents=True)
            (root / "src" / "clean" / "ok.py").write_text("def ok() -> int:\n    return 1\n", encoding="utf-8")
            (root / "src" / "legacy" / "bad.py").write_text(
                "def f():\n    try:\n        return 1\n    except Exception:\n        return 0\n",
                encoding="utf-8",
            )

            rc1, _out1, err1 = _run_cli(["init", "--repo-root", str(root), "--level", "1", "--skip-hooks"])
            self.assertEqual(rc1, 0, err1)
            cfg_data = json.loads((root / ".agents" / "rule0.json").read_text(encoding="utf-8"))
            self.assertEqual(cfg_data["rule0"]["ratchet_caps"], {"broad_except": 1})
            self.assertIn("src/clean", cfg_data["rule0"]["locked_clean_paths"])

            # Immediately passes structural guard using the generated one-way ratchet.
            rc_chk, _out_chk, err_chk = _run_cli(["check", "--repo-root", str(root)])
            self.assertEqual(rc_chk, 0, err_chk)

            # Second init without --force fails closed.
            rc2, _out2, err2 = _run_cli(["init", "--repo-root", str(root), "--level", "2", "--skip-hooks"])
            self.assertEqual(rc2, 1)
            self.assertIn("already exists", err2)
            self.assertEqual(
                json.loads((root / ".agents" / "rule0" / "MANIFEST.json").read_text(encoding="utf-8"))["level"],
                1,
            )

            # With --force, overwrites cleanly and updates to Level 2.
            rc3, _out3, err3 = _run_cli(["init", "--repo-root", str(root), "--level", "2", "--force", "--skip-hooks"])
            self.assertEqual(rc3, 0, err3)
            self.assertEqual(
                json.loads((root / ".agents" / "rule0" / "MANIFEST.json").read_text(encoding="utf-8"))["level"],
                2,
            )

    def test_init_dual_profile_b_monorepo_layout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "backend" / "app").mkdir(parents=True)
            (root / "backend" / "pipeline").mkdir(parents=True)
            (root / "frontend" / "src").mkdir(parents=True)
            (root / "scripts").mkdir()
            (root / "backend" / "app" / "api.py").write_text("def ping() -> str:\n    return 'ok'\n", encoding="utf-8")
            (root / "backend" / "pipeline" / "job.py").write_text("def run() -> int:\n    return 0\n", encoding="utf-8")

            rc, _out, err = _run_cli(["init", "--repo-root", str(root), "--level", "3", "--skip-hooks"])
            self.assertEqual(rc, 0, err)
            cfg = load_config(root, require_config=True)
            self.assertEqual(list(cfg.rule0.scan_dirs), ["backend/app", "backend/pipeline", "scripts"])
            self.assertEqual(list(cfg.rule0.strict_src_dirs), ["backend/app"])
            self.assertEqual(cfg.train.base_branch, "integrate/train")

    def test_init_flat_layout_discovers_packages_alongside_scripts_and_captures_ratchets(self) -> None:
        # 1. Flat package + scripts/ + root setup.py: discovers both dirs, keeps myapp strict, captures ratchets.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "myapp").mkdir()
            (root / "scripts").mkdir()
            (root / "tests").mkdir()
            (root / "setup.py").write_text("from setuptools import setup\nsetup()\n", encoding="utf-8")
            (root / "myapp" / "core.py").write_text(
                "def risky() -> int:\n    try:\n        return 1\n    except Exception:\n        return 0\n",
                encoding="utf-8",
            )
            (root / "scripts" / "tool.py").write_text("def main() -> int:\n    return 0\n", encoding="utf-8")
            (root / "tests" / "test_core.py").write_text("x = 1\n", encoding="utf-8")

            rc, _out, err = _run_cli(["init", "--repo-root", str(root), "--level", "1", "--skip-hooks"])
            self.assertEqual(rc, 0, err)
            cfg = load_config(root, require_config=True)
            self.assertEqual(list(cfg.rule0.scan_dirs), ["myapp", "scripts"])
            self.assertEqual(list(cfg.rule0.strict_src_dirs), ["myapp"])
            self.assertEqual(cfg.rule0.ratchet_caps, {"broad_except": 1})

            rc_chk, _out_chk, err_chk = _run_cli(["check", "--repo-root", str(root)])
            self.assertEqual(rc_chk, 0, err_chk)

        # 2. Package sorting after "scripts" (zpkg/) still selects zpkg as strict_src_dirs.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "zpkg").mkdir()
            (root / "scripts").mkdir()
            (root / "zpkg" / "core.py").write_text("def ok() -> int:\n    return 1\n", encoding="utf-8")
            (root / "scripts" / "tool.py").write_text("def run() -> int:\n    return 0\n", encoding="utf-8")

            rc, _out, err = _run_cli(["init", "--repo-root", str(root), "--level", "1", "--skip-hooks"])
            self.assertEqual(rc, 0, err)
            cfg = load_config(root, require_config=True)
            self.assertEqual(list(cfg.rule0.scan_dirs), ["scripts", "zpkg"])
            self.assertEqual(list(cfg.rule0.strict_src_dirs), ["zpkg"])

        # 3. Multi-package flat repo includes all top-level packages in strict_src_dirs.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "alpha").mkdir()
            (root / "beta").mkdir()
            (root / "scripts").mkdir()
            (root / "alpha" / "a.py").write_text("def a() -> int:\n    return 1\n", encoding="utf-8")
            (root / "beta" / "b.py").write_text("def b() -> int:\n    return 2\n", encoding="utf-8")
            (root / "scripts" / "tool.py").write_text("def run() -> int:\n    return 0\n", encoding="utf-8")

            rc, _out, err = _run_cli(["init", "--repo-root", str(root), "--level", "1", "--skip-hooks"])
            self.assertEqual(rc, 0, err)
            cfg = load_config(root, require_config=True)
            self.assertEqual(list(cfg.rule0.scan_dirs), ["alpha", "beta", "scripts"])
            self.assertEqual(list(cfg.rule0.strict_src_dirs), ["alpha", "beta"])

    def test_managed_hooks_resolve_venv_and_user_local_bin_under_minimal_path(self) -> None:
        rendered = cli._render_managed_hook("pre-commit")
        for expected_probe in (
            "command -v rule0",
            "$REPO_ROOT/.venv/bin/rule0",
            "$REPO_ROOT/.local_env/venv/bin/rule0",
            "$REPO_ROOT/backend/.venv/bin/rule0",
            "${HOME:+$HOME/.local/bin/rule0}",
            "/opt/homebrew/bin/rule0",
            "/usr/local/bin/rule0",
            "$REPO_ROOT/.venv/bin/python",
        ):
            self.assertIn(expected_probe, rendered)

        if os.name == "nt":
            return

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _git(root, "init", "-b", "main")
            written = cli._write_managed_hooks(root / ".git" / "hooks", only_existing_managed=False)
            self.assertEqual(written, ["pre-commit", "pre-push"])

            pre_commit = root / ".git" / "hooks" / "pre-commit"
            pre_push = root / ".git" / "hooks" / "pre-push"

            # 1. Mock executable at .venv/bin/rule0 works under minimal PATH with HOME unset.
            venv_rule0 = root / ".venv" / "bin" / "rule0"
            venv_rule0.parent.mkdir(parents=True)
            venv_rule0.write_text("#!/bin/sh\necho \"venv-mock:$*\"\n", encoding="utf-8")
            venv_rule0.chmod(0o755)

            proc_venv = subprocess.run(
                [str(pre_commit)],
                cwd=root,
                env={"PATH": "/usr/bin:/bin"},
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
            self.assertEqual(proc_venv.returncode, 0, proc_venv.stderr)
            self.assertIn("venv-mock:guard --repo-root", proc_venv.stdout)
            self.assertIn("--staged", proc_venv.stdout)

            # 2. Removing .venv/bin/rule0 falls through to $HOME/.local/bin/rule0 under minimal PATH.
            venv_rule0.unlink()
            fake_home = root / "fake_home"
            home_rule0 = fake_home / ".local" / "bin" / "rule0"
            home_rule0.parent.mkdir(parents=True)
            home_rule0.write_text("#!/bin/sh\necho \"local-bin-mock:$*\"\n", encoding="utf-8")
            home_rule0.chmod(0o755)

            proc_home = subprocess.run(
                [str(pre_push)],
                cwd=root,
                env={"PATH": "/usr/bin:/bin", "HOME": str(fake_home)},
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
            self.assertEqual(proc_home.returncode, 0, proc_home.stderr)
            self.assertIn("local-bin-mock:guard --repo-root", proc_home.stdout)
            self.assertIn("--no-cache", proc_home.stdout)

    def test_init_refuses_to_clobber_custom_hooks_and_preserves_submodule_hooks(self) -> None:
        # 1. Existing non-rule0 .git/hooks/pre-commit fails closed without writing partial config.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _git(root, "init", "-b", "main")
            custom_hook = root / ".git" / "hooks" / "pre-commit"
            custom_hook.write_text("#!/bin/sh\necho custom-hook\n", encoding="utf-8")

            rc, _out, err = _run_cli(["init", "--repo-root", str(root), "--level", "1"])
            self.assertEqual(rc, 1)
            self.assertIn("Refusing to clobber", err)
            self.assertEqual(custom_hook.read_text(encoding="utf-8"), "#!/bin/sh\necho custom-hook\n")
            self.assertFalse((root / ".agents" / "rule0.json").exists())

            # --skip-hooks succeeds and leaves the custom hook untouched.
            rc_skip, _out_skip, err_skip = _run_cli(["init", "--repo-root", str(root), "--level", "1", "--skip-hooks"])
            self.assertEqual(rc_skip, 0, err_skip)
            self.assertEqual(custom_hook.read_text(encoding="utf-8"), "#!/bin/sh\necho custom-hook\n")

        # 2. Existing .rule0/ submodule core.hooksPath is preserved cleanly.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _git(root, "init", "-b", "main")
            _git(root, "config", "--local", "core.hooksPath", ".rule0/enforcement/git-hooks")

            rc, out, err = _run_cli(["init", "--repo-root", str(root), "--level", "1"])
            self.assertEqual(rc, 0, err)
            self.assertIn("Preserved existing submodule core.hooksPath", out)
            cfg_hooks = _git(root, "config", "--local", "--get", "core.hooksPath").stdout.strip()
            self.assertEqual(cfg_hooks, ".rule0/enforcement/git-hooks")

        # 3. Third-party core.hooksPath (e.g., .husky) fails closed unless --skip-hooks.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _git(root, "init", "-b", "main")
            _git(root, "config", "--local", "core.hooksPath", ".husky")

            rc, _out, err = _run_cli(["init", "--repo-root", str(root), "--level", "1"])
            self.assertEqual(rc, 1)
            self.assertIn("core.hooksPath", err)

    def test_sync_refreshes_stale_assets_and_handles_level_changes_and_corrupt_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _git(root, "init", "-b", "main")
            (root / "src").mkdir()
            (root / "src" / "ok.py").write_text("x = 1\n", encoding="utf-8")

            rc_init, _out_init, err_init = _run_cli(["init", "--repo-root", str(root), "--level", "2"])
            self.assertEqual(rc_init, 0, err_init)

            # Simulate stale version, mutated doc, and outdated managed hook.
            version_file = root / ".agents" / "rule0" / "VERSION"
            version_file.write_text("0.17.0\n", encoding="utf-8")
            std_file = root / ".agents" / "rule0" / "standards" / "RULE0.md"
            std_file.write_text("stale content\n", encoding="utf-8")
            hook_file = root / ".git" / "hooks" / "pre-commit"
            hook_file.write_text(f"#!/usr/bin/env sh\n{cli.MANAGED_HOOK_MARKER} v0\necho old\n", encoding="utf-8")

            # guard --check emits a clear version-drift warning to stderr.
            rc_chk, _out_chk, err_chk = _run_guard(["--repo-root", str(root), "--check"])
            self.assertEqual(rc_chk, 0)
            self.assertIn("[Rule0AssetVersionDrift]", err_chk)
            self.assertIn("0.17.0", err_chk)
            self.assertIn("rule0 sync", err_chk)

            # rule0 sync refreshes VERSION, docs, and managed hook.
            rc_sync, _out_sync, err_sync = _run_cli(["sync", "--repo-root", str(root)])
            self.assertEqual(rc_sync, 0, err_sync)
            self.assertEqual(version_file.read_text(encoding="utf-8").strip(), __version__)
            self.assertNotEqual(std_file.read_text(encoding="utf-8"), "stale content\n")
            self.assertIn("rule0 guard", hook_file.read_text(encoding="utf-8"))

            # Drift warning is cleared after sync.
            rc_chk2, _out_chk2, err_chk2 = _run_guard(["--repo-root", str(root), "--check"])
            self.assertEqual(rc_chk2, 0)
            self.assertEqual(err_chk2, "")

            # Downgrading to Level 1 via sync --level 1 removes Level 2 assets cleanly.
            rc_down, _out_down, err_down = _run_cli(["sync", "--repo-root", str(root), "--level", "1"])
            self.assertEqual(rc_down, 0, err_down)
            self.assertFalse((root / ".agents" / "rule0" / "standards" / "SDID.md").exists())
            self.assertTrue((root / ".agents" / "rule0" / "standards" / "RULE0.md").is_file())

            # Corrupt MANIFEST.json fails closed.
            manifest_path = root / ".agents" / "rule0" / "MANIFEST.json"
            manifest_path.write_text("{corrupt json", encoding="utf-8")
            rc_bad, _out_bad, err_bad = _run_cli(["sync", "--repo-root", str(root)])
            self.assertEqual(rc_bad, 1)
            self.assertIn("MANIFEST.json", err_bad)

            # Invalid level in MANIFEST.json fails closed.
            manifest_path.write_text(json.dumps({"level": 99, "version": __version__}), encoding="utf-8")
            rc_bad_lvl, _out_bl, err_bl = _run_cli(["sync", "--repo-root", str(root)])
            self.assertEqual(rc_bad_lvl, 1)
            self.assertIn("invalid 'level'", err_bl)

            # Missing MANIFEST.json without --level fails closed.
            manifest_path.unlink()
            rc_missing, _out_m, err_m = _run_cli(["sync", "--repo-root", str(root)])
            self.assertEqual(rc_missing, 1)
            self.assertIn("Missing .agents/rule0/MANIFEST.json", err_m)

    def test_drift_helper_handles_absent_empty_and_manifest_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            # No materialized assets (e.g., submodule repo) -> no warning.
            self.assertIsNone(check_materialized_asset_version_drift(root))

            assets_dir = root / ".agents" / "rule0"
            assets_dir.mkdir(parents=True)
            (assets_dir / "VERSION").write_text("   \n", encoding="utf-8")
            warn_empty = check_materialized_asset_version_drift(root)
            self.assertIsNotNone(warn_empty)
            self.assertIn("is empty", warn_empty or "")

            (assets_dir / "VERSION").unlink()
            (assets_dir / "MANIFEST.json").write_text(json.dumps({"version": "0.1.0", "level": 1}), encoding="utf-8")
            warn_manifest = check_materialized_asset_version_drift(root)
            self.assertIsNotNone(warn_manifest)
            self.assertIn("0.1.0", warn_manifest or "")

            (assets_dir / "MANIFEST.json").write_text("{not-json", encoding="utf-8")
            warn_corrupt = check_materialized_asset_version_drift(root)
            self.assertIsNotNone(warn_corrupt)
            self.assertIn("unreadable", warn_corrupt or "")


class TestPackagingAndResourceResolution(unittest.TestCase):
    def test_pyproject_metadata_and_scripts(self) -> None:
        data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        project = data["project"]
        self.assertEqual(project["name"], "rule0")
        self.assertEqual(project["version"], __version__)
        self.assertEqual(project["dependencies"], [])
        self.assertEqual(project["license"], {"text": "Apache-2.0"})
        self.assertTrue(project["authors"])
        self.assertTrue(project["keywords"])
        self.assertTrue(project["classifiers"])
        self.assertIn("Repository", project["urls"])
        self.assertIn("Issues", project["urls"])

        scripts = project["scripts"]
        self.assertEqual(scripts["rule0"], "rule0.cli:main")
        for legacy in (
            "rule0-guard",
            "rule0-spec",
            "rule0-ledger",
            "rule0-split-audit",
            "rule0-queue",
            "rule0-train",
            "rule0-worktree",
            "rule0-bootstrap",
            "rule0-test-audit",
        ):
            self.assertIn(legacy, scripts)

    def test_resolve_bundled_assets_prefers_packaged_dir_and_fails_closed_when_absent(self) -> None:
        # Source checkout fallback works cleanly.
        resolved = cli.resolve_bundled_assets_root()
        self.assertEqual(resolved, REPO_ROOT)

        # Simulate packaged wheel `_bundled_assets` via patched importlib.resources.files.
        with tempfile.TemporaryDirectory() as td:
            fake_pkg = Path(td).resolve()
            bundled = fake_pkg / "_bundled_assets"
            for rel in ("standards", "skills", "enforcement/git-hooks", "examples"):
                (bundled / rel).mkdir(parents=True)
            with patch.object(cli.importlib.resources, "files", return_value=fake_pkg):
                self.assertEqual(cli.resolve_bundled_assets_root(), bundled)

        # Fail closed when neither packaged nor source checkout has required directories.
        with tempfile.TemporaryDirectory() as td:
            empty_dir = Path(td).resolve()
            fake_cli_file = empty_dir / "rule0" / "cli.py"
            fake_cli_file.parent.mkdir(parents=True)
            with (
                patch.object(cli.importlib.resources, "files", return_value=empty_dir / "rule0"),
                patch.object(cli, "__file__", str(fake_cli_file)),
            ):
                with self.assertRaises(FileNotFoundError) as cm:
                    cli.resolve_bundled_assets_root()
                self.assertIn("standards", str(cm.exception))

    def test_setup_py_asset_enumeration_and_fail_closed(self) -> None:
        # Parse setup.py asset enumeration helper without requiring setuptools installed in runtime env.
        setup_src = (REPO_ROOT / "setup.py").read_text(encoding="utf-8")
        self.assertIn("_bundled_assets", setup_src)
        self.assertIn("enforcement/git-hooks", setup_src)
        manifest_in = (REPO_ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        for required_dir in ("standards", "skills", "enforcement/git-hooks", "examples"):
            self.assertIn(f"recursive-include {required_dir}", manifest_in)
        if importlib.util.find_spec("setuptools") is not None:
            spec = importlib.util.spec_from_file_location("rule0_setup_mod", REPO_ROOT / "setup.py")
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            rels = {p.as_posix() for p in mod._iter_asset_files(REPO_ROOT)}
            self.assertIn("standards/RULE0.md", rels)
            self.assertIn("skills/rule0-diff-audit/SKILL.md", rels)
            self.assertIn("enforcement/git-hooks/pre-commit", rels)
            self.assertIn("examples/minimal/rule0.json", rels)
            with tempfile.TemporaryDirectory() as td:
                with self.assertRaises(FileNotFoundError):
                    mod._iter_asset_files(Path(td))


if __name__ == "__main__":
    unittest.main()
