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
            "verify",
            "upgrade-notes",
            "guard",
            "check",
            "test-audit",
            "review-pack",
            "pr-receipt",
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
            "verify",
            "upgrade-notes",
            "guard",
            "check",
            "test-audit",
            "review-pack",
            "pr-receipt",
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

            # Extracted SDID/ledger subcommands fail closed (exit 2) with explicit migration guidance to rwalsh849/rule0-sdid
            for moved in ("spec", "ledger", "split-audit"):
                rc_m, _out_m, err_m = _run_cli([moved, "--help"])
                self.assertEqual(rc_m, 2)
                self.assertIn("https://github.com/rwalsh849/rule0-sdid", err_m)
                self.assertIn(f"sdid {moved}", err_m)
                self.assertIn("CHANGELOG.md", err_m)


class TestInitSyncAndAssetMaterialization(unittest.TestCase):
    def test_init_levels_1_2_3_materialize_exact_assets_and_valid_config(self) -> None:
        expected_l1_standards = {"RULE0.md"}
        expected_l1_skills = {"rule0-diff-audit"}
        expected_l2_standards = {
            "RULE0.md",
            "LOOKING_FOR_TROUBLE.md",
            "GITHUB_WORKFLOW.md",
            "RELEASE_AND_DEPLOY.md",
        }
        expected_l2_skills = {
            "rule0-diff-audit",
            "looking-for-trouble",
            "process-drift-audit",
            "session-shutdown-check",
        }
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
            self.assertIn("--check-diff", proc_home.stdout)
            self.assertNotIn("--no-cache", proc_home.stdout)

    def test_managed_hooks_v3_resolve_primary_repo_venv_via_git_common_dir_in_linked_worktree(self) -> None:
        for hook_name in ("pre-commit", "pre-push"):
            rendered = cli._render_managed_hook(hook_name)
            self.assertIn(f"{cli.MANAGED_HOOK_MARKER} v6", rendered)
            expected_source = "pre_commit" if hook_name == "pre-commit" else "pre_push"
            self.assertIn(
                f'export RULE0_FRICTION_SOURCE="${{RULE0_FRICTION_SOURCE:-{expected_source}}}"',
                rendered,
            )
            self.assertIn("--git-common-dir", rendered)
            self.assertIn("COMMON_ROOT", rendered)
            idx_local = rendered.index('"$REPO_ROOT/.venv/bin/rule0"')
            idx_common = rendered.index('"${COMMON_ROOT:+$COMMON_ROOT/.venv/bin/rule0}"')
            idx_home = rendered.index('"${HOME:+$HOME/.local/bin/rule0}"')
            self.assertLess(idx_local, idx_common)
            self.assertLess(idx_common, idx_home)
            idx_py_local = rendered.index('"$REPO_ROOT/.venv/bin/python"')
            idx_py_common = rendered.index('"${COMMON_ROOT:+$COMMON_ROOT/.venv/bin/python}"')
            self.assertLess(idx_py_local, idx_py_common)

        if os.name == "nt":
            return

        with tempfile.TemporaryDirectory() as td:
            base = Path(td).resolve()
            # Include spaces in both primary repo and linked worktree paths
            primary = base / "primary repo"
            wt_dir = base / "linked worktrees" / "feat branch"
            primary.mkdir(parents=True)
            wt_dir.parent.mkdir(parents=True)

            _git(primary, "init", "-b", "main")
            _git(primary, "config", "user.email", "test@example.com")
            _git(primary, "config", "user.name", "Test User")
            (primary / "README.md").write_text("# primary\n", encoding="utf-8")
            _git(primary, "add", "README.md")
            _git(primary, "commit", "-m", "chore: init")
            _git(primary, "worktree", "add", "-b", "feat/wt", str(wt_dir))

            hooks_dir = primary / ".git" / "hooks"
            written = cli._write_managed_hooks(hooks_dir, only_existing_managed=False)
            self.assertEqual(written, ["pre-commit", "pre-push"])
            pre_commit = hooks_dir / "pre-commit"
            pre_push = hooks_dir / "pre-push"

            # Syntax-check both hooks with POSIX sh -n
            for hp in (pre_commit, pre_push):
                syn = subprocess.run(["sh", "-n", str(hp)], capture_output=True, text=True, check=False)
                self.assertEqual(syn.returncode, 0, syn.stderr)

            # 1. Primary repo backend/.venv/bin/rule0 is resolved from linked worktree under minimal PATH
            prim_rule0 = primary / "backend" / ".venv" / "bin" / "rule0"
            prim_rule0.parent.mkdir(parents=True)
            prim_rule0.write_text('#!/bin/sh\nprintf "primary-rule0:%s\\n" "$*"\n', encoding="utf-8")
            prim_rule0.chmod(0o755)

            proc_pc = subprocess.run(
                [str(pre_commit)],
                cwd=wt_dir,
                env={"PATH": "/usr/bin:/bin"},
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
            self.assertEqual(proc_pc.returncode, 0, proc_pc.stderr)
            self.assertIn(f"primary-rule0:guard --repo-root {wt_dir}", proc_pc.stdout)
            self.assertIn("--staged", proc_pc.stdout)

            proc_pp = subprocess.run(
                [str(pre_push)],
                cwd=wt_dir,
                env={"PATH": "/usr/bin:/bin"},
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
            self.assertEqual(proc_pp.returncode, 0, proc_pp.stderr)
            self.assertIn(f"primary-rule0:guard --repo-root {wt_dir}", proc_pp.stdout)
            self.assertIn("--check-diff", proc_pp.stdout)
            self.assertNotIn("--no-cache", proc_pp.stdout)

            # 2. Worktree-local .venv/bin/rule0 takes precedence over primary repo stub
            wt_rule0 = wt_dir / ".venv" / "bin" / "rule0"
            wt_rule0.parent.mkdir(parents=True)
            wt_rule0.write_text('#!/bin/sh\nprintf "wt-local-rule0:%s\\n" "$*"\n', encoding="utf-8")
            wt_rule0.chmod(0o755)

            proc_wt = subprocess.run(
                [str(pre_commit)],
                cwd=wt_dir,
                env={"PATH": "/usr/bin:/bin"},
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
            self.assertEqual(proc_wt.returncode, 0, proc_wt.stderr)
            self.assertIn(f"wt-local-rule0:guard --repo-root {wt_dir}", proc_wt.stdout)

            # 3. Removing both rule0 stubs falls back to primary backend/.venv/bin/python -m rule0.cli guard ...
            wt_rule0.unlink()
            prim_rule0.unlink()
            prim_py = primary / "backend" / ".venv" / "bin" / "python"
            prim_py.write_text('#!/bin/sh\nprintf "primary-python:%s\\n" "$*"\n', encoding="utf-8")
            prim_py.chmod(0o755)

            proc_py = subprocess.run(
                [str(pre_commit)],
                cwd=wt_dir,
                env={"PATH": "/usr/bin:/bin"},
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
            self.assertEqual(proc_py.returncode, 0, proc_py.stderr)
            self.assertIn(f"primary-python:-m rule0.cli guard --repo-root {wt_dir}", proc_py.stdout)

            # 4. rule0 sync upgrades an existing v2/v3/v4/v5 managed hook to v6 cleanly
            rc_init, _o, err_init = _run_cli(["init", "--repo-root", str(primary), "--level", "1", "--harness", "none"])
            self.assertEqual(rc_init, 0, err_init)
            pre_commit.write_text(f"#!/usr/bin/env sh\n{cli.MANAGED_HOOK_MARKER} v2\necho legacy-v2\n", encoding="utf-8")
            rc_sync, _os, err_sync = _run_cli(["sync", "--repo-root", str(primary)])
            self.assertEqual(rc_sync, 0, err_sync)
            refreshed = pre_commit.read_text(encoding="utf-8")
            self.assertIn(f"{cli.MANAGED_HOOK_MARKER} v6", refreshed)
            self.assertIn("--git-common-dir", refreshed)
            self.assertIn("RULE0_FRICTION_SOURCE", refreshed)
            pre_push_text = (primary / ".git" / "hooks" / "pre-push").read_text(encoding="utf-8")
            self.assertIn(f"{cli.MANAGED_HOOK_MARKER} v6", pre_push_text)
            self.assertIn("--check-issue-claim", pre_push_text)
            self.assertNotIn("--no-cache", pre_push_text)
            self.assertIn("RULE0_FRICTION_SOURCE", pre_push_text)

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


class TestMultiHarnessInitAndSync(unittest.TestCase):
    def _make_minimal_repo(self, root: Path) -> None:
        (root / "src").mkdir(exist_ok=True)
        (root / "src" / "app.py").write_text("def ok() -> int:\n    return 1\n", encoding="utf-8")

    def test_init_individual_harnesses_claude_cursor_codex_antigravity(self) -> None:
        # 1. claude
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self._make_minimal_repo(root)
            rc, out, err = _run_cli(
                ["init", "--repo-root", str(root), "--level", "1", "--harness", "claude", "--skip-hooks", "--json"]
            )
            self.assertEqual(rc, 0, err)
            summary = json.loads(out)
            self.assertEqual(summary["harnesses"], ["claude"])
            self.assertEqual(summary["harness_files"], [".claude/settings.json"])
            settings = json.loads((root / ".claude" / "settings.json").read_text(encoding="utf-8"))
            self.assertIn("PreToolUse", settings["hooks"])
            self.assertIn("Stop", settings["hooks"])
            self.assertEqual(settings["hooks"]["PreToolUse"][0]["matcher"], "Bash")
            self.assertEqual(
                settings["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
                "rule0 guard --repo-root .",
            )
            self.assertEqual(
                settings["hooks"]["Stop"][0]["hooks"][0]["command"],
                "rule0 guard --repo-root .",
            )
            manifest = json.loads((root / ".agents" / "rule0" / "MANIFEST.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["harnesses"], ["claude"])

        # 2. cursor
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self._make_minimal_repo(root)
            rc, out, err = _run_cli(
                ["init", "--repo-root", str(root), "--level", "1", "--harness", "cursor", "--skip-hooks", "--json"]
            )
            self.assertEqual(rc, 0, err)
            summary = json.loads(out)
            self.assertEqual(summary["harnesses"], ["cursor"])
            self.assertEqual(summary["harness_files"], [".cursor/rules/rule0.mdc"])
            mdc_text = (root / ".cursor" / "rules" / "rule0.mdc").read_text(encoding="utf-8")
            self.assertIn(cli.MANAGED_ADAPTER_MARKER, mdc_text)
            self.assertIn(".agents/rule0/standards/RULE0.md", mdc_text)
            self.assertIn("rule0 guard --check", mdc_text)

        # 3. codex
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self._make_minimal_repo(root)
            rc, out, err = _run_cli(
                ["init", "--repo-root", str(root), "--level", "1", "--harness", "codex", "--skip-hooks", "--json"]
            )
            self.assertEqual(rc, 0, err)
            summary = json.loads(out)
            self.assertEqual(summary["harnesses"], ["codex"])
            self.assertEqual(summary["harness_files"], ["AGENTS.md"])
            agents_text = (root / "AGENTS.md").read_text(encoding="utf-8")
            self.assertIn(cli.MANAGED_ADAPTER_MARKER, agents_text)
            self.assertIn(".agents/rule0/standards/RULE0.md", agents_text)
            self.assertIn("rule0 guard --repo-root . --check --check-diff", agents_text)

        # 4. antigravity
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self._make_minimal_repo(root)
            rc, out, err = _run_cli(
                ["init", "--repo-root", str(root), "--level", "1", "--harness", "antigravity", "--skip-hooks", "--json"]
            )
            self.assertEqual(rc, 0, err)
            summary = json.loads(out)
            self.assertEqual(summary["harnesses"], ["antigravity"])
            self.assertEqual(
                summary["harness_files"],
                [".agents/hooks.json", ".agents/skills.json", ".agents/rules/rule0.md"],
            )
            ag_text = (root / ".agents" / "rules" / "rule0.md").read_text(encoding="utf-8")
            self.assertTrue(ag_text.startswith("---\ntrigger: always_on\n"))
            self.assertIn(cli.MANAGED_ADAPTER_MARKER, ag_text)
            self.assertIn(".agents/rule0/standards/RULE0.md", ag_text)
            self.assertIn(".agents/skills.json", ag_text)
            ag_skills = json.loads((root / ".agents" / "skills.json").read_text(encoding="utf-8"))
            self.assertEqual(ag_skills, {"entries": [{"path": ".agents/rule0/skills"}]})
            ag_hooks = json.loads((root / ".agents" / "hooks.json").read_text(encoding="utf-8"))
            self.assertIn("rule0-anti-hack-guard", ag_hooks)
            self.assertEqual(
                [e["matcher"] for e in ag_hooks["rule0-anti-hack-guard"]["PreToolUse"]],
                ["run_command"],
            )
            self.assertTrue((root / ".agents" / "rule0" / "standards" / "RULE0.md").is_file())

    def test_harness_auto_detection_and_repeatable_comma_parsing(self) -> None:
        # Empty repo defaults to ["codex"]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self._make_minimal_repo(root)
            rc, out, err = _run_cli(
                ["init", "--repo-root", str(root), "--level", "1", "--harness", "auto", "--skip-hooks", "--json"]
            )
            self.assertEqual(rc, 0, err)
            summary = json.loads(out)
            self.assertEqual(summary["harnesses"], ["codex"])
            self.assertTrue((root / "AGENTS.md").is_file())

        # Multiple markers detected accurately (.claude/, .cursor/, .gemini/)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self._make_minimal_repo(root)
            (root / ".claude").mkdir()
            (root / ".cursor").mkdir()
            (root / ".gemini").mkdir()
            rc, out, err = _run_cli(
                ["init", "--repo-root", str(root), "--level", "1", "--harness", "auto", "--skip-hooks", "--json"]
            )
            self.assertEqual(rc, 0, err)
            summary = json.loads(out)
            self.assertEqual(summary["harnesses"], ["claude", "cursor", "antigravity"])
            self.assertTrue((root / ".claude" / "settings.json").is_file())
            self.assertTrue((root / ".cursor" / "rules" / "rule0.mdc").is_file())
            self.assertTrue((root / ".agents" / "rules" / "rule0.md").is_file())
            self.assertFalse((root / "AGENTS.md").exists())

        # Pre-existing .agents/ detects antigravity; CODEX.md detects codex
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self._make_minimal_repo(root)
            (root / ".agents").mkdir()
            (root / "CODEX.md").write_text("# Codex notes\n", encoding="utf-8")
            rc, out, err = _run_cli(
                ["init", "--repo-root", str(root), "--level", "1", "--harness", "auto", "--skip-hooks", "--json"]
            )
            self.assertEqual(rc, 0, err)
            summary = json.loads(out)
            self.assertEqual(summary["harnesses"], ["codex", "antigravity"])

        # Comma-separated + repeatable flags and invalid values fail closed
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self._make_minimal_repo(root)
            rc_bad, _out_bad, err_bad = _run_cli(
                ["init", "--repo-root", str(root), "--level", "1", "--harness", "vscode", "--skip-hooks"]
            )
            self.assertEqual(rc_bad, 1)
            self.assertIn("Unsupported --harness", err_bad)

            rc_mix, _out_mix, err_mix = _run_cli(
                ["init", "--repo-root", str(root), "--level", "1", "--harness", "none,claude", "--skip-hooks"]
            )
            self.assertEqual(rc_mix, 1)
            self.assertIn("Cannot combine", err_mix)

            rc_empty, _out_empty, err_empty = _run_cli(
                ["init", "--repo-root", str(root), "--level", "1", "--harness", "claude,", "--skip-hooks"]
            )
            self.assertEqual(rc_empty, 1)
            self.assertIn("Empty value", err_empty)

            rc_ok, out_ok, err_ok = _run_cli(
                [
                    "init",
                    "--repo-root",
                    str(root),
                    "--level",
                    "1",
                    "--harness",
                    "cursor,claude",
                    "--harness",
                    "antigravity",
                    "--skip-hooks",
                    "--json",
                ]
            )
            self.assertEqual(rc_ok, 0, err_ok)
            self.assertEqual(json.loads(out_ok)["harnesses"], ["claude", "cursor", "antigravity"])

    def test_claude_settings_json_merge_preserves_existing_keys_and_fails_closed_on_corrupt_json(self) -> None:
        # 1. Valid existing settings.json preserves all unrelated keys & hooks, and is idempotent on sync.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self._make_minimal_repo(root)
            claude_settings = root / ".claude" / "settings.json"
            claude_settings.parent.mkdir(parents=True)
            claude_settings.write_text(
                json.dumps(
                    {
                        "permissions": {"allow": ["Read"]},
                        "env": {"FOO": "bar"},
                        "hooks": {
                            "Notification": [{"hooks": [{"type": "command", "command": "echo notify"}]}],
                            "PreToolUse": [
                                {"matcher": "Edit", "hooks": [{"type": "command", "command": "echo custom-pre"}]}
                            ],
                            "Stop": [{"hooks": [{"type": "command", "command": "echo custom-stop"}]}],
                        },
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

            rc, _out, err = _run_cli(
                ["init", "--repo-root", str(root), "--level", "1", "--harness", "claude", "--skip-hooks"]
            )
            self.assertEqual(rc, 0, err)
            merged = json.loads(claude_settings.read_text(encoding="utf-8"))
            self.assertEqual(merged["permissions"], {"allow": ["Read"]})
            self.assertEqual(merged["env"], {"FOO": "bar"})
            self.assertEqual(len(merged["hooks"]["Notification"]), 1)
            self.assertEqual(len(merged["hooks"]["PreToolUse"]), 2)
            self.assertEqual(merged["hooks"]["PreToolUse"][0]["matcher"], "Edit")
            self.assertEqual(
                merged["hooks"]["PreToolUse"][1]["hooks"][0]["command"],
                "rule0 guard --repo-root .",
            )
            self.assertEqual(len(merged["hooks"]["Stop"]), 2)
            self.assertEqual(merged["hooks"]["Stop"][0]["hooks"][0]["command"], "echo custom-stop")
            self.assertEqual(
                merged["hooks"]["Stop"][1]["hooks"][0]["command"],
                "rule0 guard --repo-root .",
            )

            # Re-running rule0 sync does NOT duplicate rule0 hooks and preserves custom entries.
            rc_sync, _out_s, err_s = _run_cli(["sync", "--repo-root", str(root), "--skip-hooks"])
            self.assertEqual(rc_sync, 0, err_s)
            merged2 = json.loads(claude_settings.read_text(encoding="utf-8"))
            self.assertEqual(len(merged2["hooks"]["PreToolUse"]), 2)
            self.assertEqual(len(merged2["hooks"]["Stop"]), 2)

            # Legacy `"rule0 guard --repo-root . --check --check-diff"` (including duplicates & mixed sibling hooks)
            # is upgraded cleanly in-place by `rule0 sync` to `"rule0 guard --repo-root ."` without duplication!
            claude_settings.write_text(
                json.dumps(
                    {
                        "permissions": {"allow": ["Read"]},
                        "hooks": {
                            "PreToolUse": [
                                {"matcher": "Edit", "hooks": [{"type": "command", "command": "echo custom-pre"}]},
                                {
                                    "matcher": "Bash",
                                    "hooks": [
                                        {
                                            "type": "command",
                                            "command": "rule0 guard --repo-root . --check --check-diff",
                                        }
                                    ],
                                },
                                {
                                    "matcher": "Bash",
                                    "hooks": [{"type": "command", "command": "rule0-guard --repo-root . --check"}],
                                },
                            ],
                            "Stop": [
                                {
                                    "hooks": [
                                        {"type": "command", "command": "echo sibling-stop"},
                                        {
                                            "type": "command",
                                            "command": "rule0 guard --repo-root . --check --check-diff",
                                        },
                                    ]
                                }
                            ],
                        },
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            rc_up, _out_up, err_up = _run_cli(["sync", "--repo-root", str(root), "--skip-hooks"])
            self.assertEqual(rc_up, 0, err_up)
            upgraded = json.loads(claude_settings.read_text(encoding="utf-8"))
            self.assertEqual(len(upgraded["hooks"]["PreToolUse"]), 2)
            self.assertEqual(upgraded["hooks"]["PreToolUse"][0]["matcher"], "Edit")
            self.assertEqual(
                upgraded["hooks"]["PreToolUse"][1],
                {
                    "matcher": "Bash",
                    "hooks": [{"type": "command", "command": "rule0 guard --repo-root ."}],
                },
            )
            self.assertEqual(len(upgraded["hooks"]["Stop"]), 2)
            self.assertEqual(upgraded["hooks"]["Stop"][0]["hooks"][0]["command"], "echo sibling-stop")
            self.assertEqual(
                upgraded["hooks"]["Stop"][1],
                {"hooks": [{"type": "command", "command": "rule0 guard --repo-root ."}]},
            )

            # End-to-end CLI seam: invoking `rule0 guard --repo-root <root>` over stdin executes Claude hook mode!
            _git(root, "init", "-b", "integrate/train")
            _git(root, "config", "user.email", "test@example.com")
            _git(root, "config", "user.name", "Test")
            _git(root, "add", "-A")
            _git(root, "commit", "-m", "init")
            stdin_buf = io.StringIO(
                json.dumps(
                    {
                        "hook_event_name": "PreToolUse",
                        "cwd": str(root),
                        "tool_name": "Bash",
                        "tool_input": {"command": "gh pr merge --squash"},
                    }
                )
            )
            with patch.object(sys, "stdin", stdin_buf):
                rc_hook, out_hook, err_hook = _run_cli(["guard", "--repo-root", str(root)])
            self.assertEqual(rc_hook, 0, err_hook)
            hook_resp = json.loads(out_hook)
            self.assertEqual(hook_resp["hookSpecificOutput"]["permissionDecision"], "deny")
            self.assertIn("[PR Integration Gate]", hook_resp["hookSpecificOutput"]["permissionDecisionReason"])

        # 2. Corrupt JSON fails closed without writing partial .agents/rule0.json or mutating settings.json.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self._make_minimal_repo(root)
            claude_settings = root / ".claude" / "settings.json"
            claude_settings.parent.mkdir(parents=True)
            claude_settings.write_text("{broken json", encoding="utf-8")

            rc, _out, err = _run_cli(
                ["init", "--repo-root", str(root), "--level", "1", "--harness", "claude", "--skip-hooks"]
            )
            self.assertEqual(rc, 1)
            self.assertIn("Invalid JSON", err)
            self.assertEqual(claude_settings.read_text(encoding="utf-8"), "{broken json")
            self.assertFalse((root / ".agents" / "rule0.json").exists())

        # 3. Malformed hooks shape (non-list PreToolUse) also fails closed.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self._make_minimal_repo(root)
            claude_settings = root / ".claude" / "settings.json"
            claude_settings.parent.mkdir(parents=True)
            claude_settings.write_text(json.dumps({"hooks": {"PreToolUse": "not-a-list"}}), encoding="utf-8")

            rc, _out, err = _run_cli(
                ["init", "--repo-root", str(root), "--level", "1", "--harness", "claude", "--skip-hooks"]
            )
            self.assertEqual(rc, 1)
            self.assertIn("hooks.PreToolUse", err)
            self.assertFalse((root / ".agents" / "rule0.json").exists())

    def test_non_clobbering_refusal_without_force_and_overwrite_with_force(self) -> None:
        cases = (
            ("codex", "AGENTS.md", "# Custom User AGENTS\n"),
            ("cursor", ".cursor/rules/rule0.mdc", "# Custom Cursor Rule\n"),
            ("antigravity", ".agents/rules/rule0.md", "# Custom Antigravity Rule\n"),
        )
        for harness, relpath, custom_content in cases:
            with self.subTest(harness=harness), tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                self._make_minimal_repo(root)
                target = root / relpath
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(custom_content, encoding="utf-8")

                rc_fail, _out_f, err_f = _run_cli(
                    ["init", "--repo-root", str(root), "--level", "1", "--harness", harness, "--skip-hooks"]
                )
                self.assertEqual(rc_fail, 1)
                self.assertIn("Refusing to clobber", err_f)
                self.assertIn(relpath, err_f)
                self.assertEqual(target.read_text(encoding="utf-8"), custom_content)
                self.assertFalse((root / ".agents" / "rule0.json").exists())

                # With --force, overwrites cleanly with managed adapter content.
                rc_force, _out_ok, err_ok = _run_cli(
                    [
                        "init",
                        "--repo-root",
                        str(root),
                        "--level",
                        "1",
                        "--harness",
                        harness,
                        "--force",
                        "--skip-hooks",
                    ]
                )
                self.assertEqual(rc_force, 0, err_ok)
                self.assertIn(cli.MANAGED_ADAPTER_MARKER, target.read_text(encoding="utf-8"))

        # --harness auto also refuses to clobber pre-existing non-rule0 AGENTS.md without --force.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self._make_minimal_repo(root)
            (root / "AGENTS.md").write_text("# Hand-written guide\n", encoding="utf-8")
            rc_auto, _out_a, err_a = _run_cli(
                ["init", "--repo-root", str(root), "--level", "1", "--harness", "auto", "--skip-hooks"]
            )
            self.assertEqual(rc_auto, 1)
            self.assertIn("AGENTS.md", err_a)
            self.assertEqual((root / "AGENTS.md").read_text(encoding="utf-8"), "# Hand-written guide\n")

    def test_sync_refreshes_recorded_harnesses_and_preserves_user_edited_non_managed_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self._make_minimal_repo(root)
            rc_init, _out_i, err_i = _run_cli(
                [
                    "init",
                    "--repo-root",
                    str(root),
                    "--level",
                    "1",
                    "--harness",
                    "claude,cursor,codex,antigravity",
                    "--skip-hooks",
                ]
            )
            self.assertEqual(rc_init, 0, err_i)

            # Mutate managed files (preserving marker) and replace cursor file with user-authored non-managed content.
            (root / "AGENTS.md").write_text(f"<!-- {cli.MANAGED_ADAPTER_MARKER} v0 -->\nstale\n", encoding="utf-8")
            (root / ".agents" / "rules" / "rule0.md").write_text(
                f"<!-- {cli.MANAGED_ADAPTER_MARKER} v0 -->\nstale\n", encoding="utf-8"
            )
            (root / ".cursor" / "rules" / "rule0.mdc").write_text("# User custom cursor rule\n", encoding="utf-8")

            # Upgrade to Level 2 via sync without specifying --harness: uses recorded harnesses from MANIFEST.json.
            rc_sync, out_s, err_s = _run_cli(
                ["sync", "--repo-root", str(root), "--level", "2", "--skip-hooks", "--json"]
            )
            self.assertEqual(rc_sync, 0, err_s)
            summary = json.loads(out_s)
            self.assertEqual(summary["harnesses"], ["claude", "cursor", "codex", "antigravity"])
            self.assertIn(".claude/settings.json", summary["harness_files"])
            self.assertIn(".agents/skills.json", summary["harness_files"])
            self.assertIn("AGENTS.md", summary["harness_files"])
            self.assertIn(".agents/rules/rule0.md", summary["harness_files"])
            self.assertNotIn(".cursor/rules/rule0.mdc", summary["harness_files"])
            self.assertTrue(any(".cursor/rules/rule0.mdc" in n for n in summary["harness_notes"]))

            # Managed files were refreshed with Level 2 audit & ssc pointers; user-edited cursor file stayed intact.
            self.assertIn("looking-for-trouble", (root / "AGENTS.md").read_text(encoding="utf-8"))
            self.assertIn("(`ssc`)", (root / "AGENTS.md").read_text(encoding="utf-8"))
            ag_rule_l2 = (root / ".agents" / "rules" / "rule0.md").read_text(encoding="utf-8")
            self.assertIn("LOOKING_FOR_TROUBLE.md", ag_rule_l2)
            self.assertIn("session-shutdown-check/SKILL.md", ag_rule_l2)
            self.assertIn("(`ssc`)", ag_rule_l2)
            self.assertEqual(
                (root / ".cursor" / "rules" / "rule0.mdc").read_text(encoding="utf-8"),
                "# User custom cursor rule\n",
            )

            # Invalid harnesses field in MANIFEST.json fails closed.
            manifest_path = root / ".agents" / "rule0" / "MANIFEST.json"
            manifest_path.write_text(
                json.dumps({"version": __version__, "level": 2, "harnesses": ["unknown"]}),
                encoding="utf-8",
            )
            rc_bad, _out_b, err_b = _run_cli(["sync", "--repo-root", str(root), "--skip-hooks"])
            self.assertEqual(rc_bad, 1)
            self.assertIn("invalid 'harnesses'", err_b)

        # Repo initialized with --harness none should not falsely detect antigravity on subsequent sync --harness auto.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self._make_minimal_repo(root)
            rc_i, _out_i, err_i = _run_cli(["init", "--repo-root", str(root), "--level", "1", "--skip-hooks"])
            self.assertEqual(rc_i, 0, err_i)
            rc_s, out_s, err_s = _run_cli(
                ["sync", "--repo-root", str(root), "--harness", "auto", "--skip-hooks", "--json"]
            )
            self.assertEqual(rc_s, 0, err_s)
            self.assertEqual(json.loads(out_s)["harnesses"], ["codex"])

    def test_antigravity_rule_md_frontmatter_and_ssc_pointer_levels(self) -> None:
        from rule0._cli_harnesses import render_antigravity_rule_md, render_codex_agents_md

        l1 = render_antigravity_rule_md(1)
        self.assertTrue(l1.startswith("---\ntrigger: always_on\n"))
        self.assertIn("description:", l1)
        self.assertIn(cli.MANAGED_ADAPTER_MARKER, l1)
        self.assertIn(".agents/skills.json", l1)
        self.assertIn(".agents/rule0/skills/rule0-diff-audit/SKILL.md", l1)
        self.assertNotIn("session-shutdown-check/SKILL.md", l1)

        l2 = render_antigravity_rule_md(2)
        self.assertTrue(l2.startswith("---\ntrigger: always_on\n"))
        self.assertIn(".agents/rule0/skills/session-shutdown-check/SKILL.md", l2)
        self.assertIn("(`ssc`)", l2)
        self.assertIn("| Pre-close shutdown check (`ssc`) | `.agents/rule0/skills/session-shutdown-check/SKILL.md` |", l2)
        self.assertIn(".agents/rule0/skills/looking-for-trouble/SKILL.md", l2)

        l3 = render_antigravity_rule_md(3)
        self.assertIn(".agents/rule0/skills/session-shutdown-check/SKILL.md", l3)
        self.assertIn(".agents/rule0/skills/upgrade-rule0/SKILL.md", l3)
        self.assertIn("rule0-poweruser", l3)

        codex_l2 = render_codex_agents_md("demo", 2)
        self.assertIn("| Pre-close shutdown check (`ssc`) | `.agents/rule0/skills/session-shutdown-check/SKILL.md` |", codex_l2)

    def test_antigravity_skills_json_merge_idempotency_and_fail_closed_validation(self) -> None:
        from rule0._cli_harnesses import merge_antigravity_skills_json
        from rule0._guard_assets import (
            normalize_skills_json_path,
            parse_and_validate_antigravity_skills_json,
        )

        # Path normalization unit checks (no duplicate entries on trailing slashes / leading ./ / Windows slashes)
        self.assertEqual(normalize_skills_json_path("./.agents/rule0/skills/"), ".agents/rule0/skills")
        self.assertEqual(normalize_skills_json_path(".agents//rule0/./skills/"), ".agents/rule0/skills")
        self.assertEqual(normalize_skills_json_path(".\\.agents\\rule0\\skills\\"), ".agents/rule0/skills")
        self.assertEqual(normalize_skills_json_path("~/personal-skills/"), "~/personal-skills")
        self.assertEqual(normalize_skills_json_path("/shared/skills/"), "/shared/skills")
        self.assertEqual(normalize_skills_json_path("   "), "")

        # Merging preserves inherits, user entries (including exclude/include_only), and extra keys,
        # and deduplicates normalized .agents/rule0/skills paths without clobbering filters.
        existing_with_norm_dup = {
            "inherits": [{"path": "/shared/skills.json", "include_only": ["team-lint"]}],
            "entries": [
                {"path": "tools/agents/skills", "exclude": ["wip-skill"]},
                {"path": "./.agents/rule0/skills/", "exclude": ["upgrade-rule0"]},
            ],
            "custom_meta": {"owner": "platform"},
        }
        merged_dup = merge_antigravity_skills_json(existing_with_norm_dup)
        self.assertEqual(merged_dup, existing_with_norm_dup)

        # Profile B monorepo end-to-end: existing .agents/skills.json with inherits & user entry -> init -> sync
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "backend" / "app").mkdir(parents=True)
            (root / "backend" / "app" / "main.py").write_text("def ok() -> int:\n    return 1\n", encoding="utf-8")
            (root / "frontend").mkdir()
            skills_json = root / ".agents" / "skills.json"
            skills_json.parent.mkdir(parents=True)
            initial_doc = {
                "inherits": [{"path": "../shared/skills.json", "include_only": ["shared-one"]}],
                "entries": [{"path": "tools/custom/skills", "exclude": ["draft"]}],
                "team": "core",
            }
            skills_json.write_text(json.dumps(initial_doc, indent=2) + "\n", encoding="utf-8")

            rc_i, out_i, err_i = _run_cli(
                ["init", "--repo-root", str(root), "--level", "2", "--harness", "antigravity", "--skip-hooks", "--json"]
            )
            self.assertEqual(rc_i, 0, err_i)
            self.assertIn(".agents/skills.json", json.loads(out_i)["harness_files"])
            after_init = json.loads(skills_json.read_text(encoding="utf-8"))
            self.assertEqual(after_init["inherits"], initial_doc["inherits"])
            self.assertEqual(after_init["team"], "core")
            self.assertEqual(
                after_init["entries"],
                [
                    {"path": "tools/custom/skills", "exclude": ["draft"]},
                    {"path": ".agents/rule0/skills"},
                ],
            )

            # Re-running rule0 sync is strictly idempotent (zero duplicate entries)
            rc_s, _out_s, err_s = _run_cli(["sync", "--repo-root", str(root), "--skip-hooks"])
            self.assertEqual(rc_s, 0, err_s)
            after_sync = json.loads(skills_json.read_text(encoding="utf-8"))
            self.assertEqual(after_sync, after_init)

            # `rule0 sync --dry-run` on a valid repo does not mutate .agents/skills.json (even if removed)
            skills_json.unlink()
            rc_dry_ok, _out_dry_ok, err_dry_ok = _run_cli(
                ["sync", "--repo-root", str(root), "--skip-hooks", "--dry-run"]
            )
            self.assertEqual(rc_dry_ok, 0, err_dry_ok)
            self.assertFalse(skills_json.exists())

            # `rule0 sync` and `rule0 sync --dry-run` fail closed on corrupt .agents/skills.json without clobbering
            skills_json.write_text("{corrupt sync json", encoding="utf-8")
            version_path = root / ".agents" / "rule0" / "VERSION"
            version_path.write_text("0.0.1\n", encoding="utf-8")
            for extra_flags in ([], ["--dry-run"]):
                rc_sync_bad, _out_sb, err_sb = _run_cli(
                    ["sync", "--repo-root", str(root), "--skip-hooks", *extra_flags]
                )
                self.assertEqual(rc_sync_bad, 1)
                self.assertIn("Invalid JSON in .agents/skills.json", err_sb)
                self.assertEqual(skills_json.read_text(encoding="utf-8"), "{corrupt sync json")
                self.assertEqual(version_path.read_text(encoding="utf-8"), "0.0.1\n")

        # Fail-closed on corrupt / malformed / non-finite .agents/skills.json (never clobbers user file)
        bad_payloads = [
            ("{broken json", "Invalid JSON"),
            ('{"entries": [], "bad": NaN}', "non-finite JSON constant"),
            ('{"entries": [], "bad": Infinity}', "non-finite JSON constant"),
            ('{"entries": [], "bad": -Infinity}', "non-finite JSON constant"),
            ("[]", "JSON object"),
            (json.dumps({"entries": "not-a-list"}), "'entries'"),
            (json.dumps({"entries": ["not-an-obj"]}), "'entries[0]'"),
            (json.dumps({"entries": [{"path": "   "}]}), "'entries[0].path'"),
            (json.dumps({"entries": [{"path": "x", "exclude": "bad"}]}), "'entries[0].exclude'"),
            (json.dumps({"entries": [{"path": "x", "include_only": [123]}]}), "'entries[0].include_only'"),
            (json.dumps({"inherits": {}}), "'inherits'"),
        ]
        for raw_text, expected_needle in bad_payloads:
            with self.subTest(expected_needle=expected_needle), tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                self._make_minimal_repo(root)
                skills_json = root / ".agents" / "skills.json"
                skills_json.parent.mkdir(parents=True)
                skills_json.write_text(raw_text, encoding="utf-8")

                parsed, parse_err = parse_and_validate_antigravity_skills_json(skills_json)
                self.assertIsNone(parsed)
                self.assertIsNotNone(parse_err)
                self.assertIn(expected_needle, parse_err or "")

                rc_bad, _out_bad, err_bad = _run_cli(
                    ["init", "--repo-root", str(root), "--level", "1", "--harness", "antigravity", "--skip-hooks"]
                )
                self.assertEqual(rc_bad, 1)
                self.assertIn(".agents/skills.json", err_bad)
                self.assertEqual(skills_json.read_text(encoding="utf-8"), raw_text)
                self.assertFalse((root / ".agents" / "rule0.json").exists())

        # Both broken symlinks and valid symlinks at .agents/skills.json are refused fail-closed without clobbering
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self._make_minimal_repo(root)
            skills_json = root / ".agents" / "skills.json"
            skills_json.parent.mkdir(parents=True)
            skills_json.symlink_to(root / "nonexistent_target.json")
            rc_sym, _out_sym, err_sym = _run_cli(
                ["init", "--repo-root", str(root), "--level", "1", "--harness", "antigravity", "--skip-hooks"]
            )
            self.assertEqual(rc_sym, 1)
            self.assertIn("refusing symlink", err_sym)
            self.assertTrue(skills_json.is_symlink())

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self._make_minimal_repo(root)
            real_target = root / "shared_skills.json"
            real_target.write_text(json.dumps({"entries": [{"path": ".agents/rule0/skills"}]}) + "\n", encoding="utf-8")
            skills_json = root / ".agents" / "skills.json"
            skills_json.parent.mkdir(parents=True)
            skills_json.symlink_to(real_target)
            rc_valid_sym, _out_vs, err_vs = _run_cli(
                ["init", "--repo-root", str(root), "--level", "1", "--harness", "antigravity", "--skip-hooks"]
            )
            self.assertEqual(rc_valid_sym, 1)
            self.assertIn("refusing symlink", err_vs)
            self.assertTrue(skills_json.is_symlink())
            self.assertEqual(
                json.loads(real_target.read_text(encoding="utf-8")),
                {"entries": [{"path": ".agents/rule0/skills"}]},
            )

        # Directory at .agents/skills.json also fails closed cleanly
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self._make_minimal_repo(root)
            skills_dir_as_file = root / ".agents" / "skills.json"
            skills_dir_as_file.mkdir(parents=True)
            rc_dir, _out_dir, err_dir = _run_cli(
                ["init", "--repo-root", str(root), "--level", "1", "--harness", "antigravity", "--skip-hooks"]
            )
            self.assertEqual(rc_dir, 1)
            self.assertIn("Failed reading .agents/skills.json", err_dir)
            self.assertTrue(skills_dir_as_file.is_dir())

    def test_guard_audits_antigravity_skills_json_and_skips_non_antigravity_repos(self) -> None:
        from rule0 import guard

        # 1. Antigravity-enabled repo passes cleanly after init, fails closed if skills.json is missing/corrupt/unwired,
        #    and recovers cleanly via `rule0 sync`.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self._make_minimal_repo(root)
            rc_i, _out_i, err_i = _run_cli(
                ["init", "--repo-root", str(root), "--level", "2", "--harness", "antigravity", "--skip-hooks"]
            )
            self.assertEqual(rc_i, 0, err_i)
            self.assertEqual(guard.audit_repo_rule0_invariants(root, use_cache=False), [])

            skills_json = root / ".agents" / "skills.json"

            # Missing .agents/skills.json -> fail closed with remediation pointing to rule0 sync
            skills_json.unlink()
            viols_missing = guard.audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(any("[AntigravitySkillsConfig]" in v and "rule0 sync" in v for v in viols_missing), viols_missing)

            # Malformed JSON -> fail closed with direct fix remediation (not "or run rule0 sync")
            skills_json.write_text("{corrupt", encoding="utf-8")
            viols_corrupt = guard.audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(
                any(
                    "[AntigravitySkillsConfig]" in v
                    and "Invalid JSON" in v
                    and "Fix .agents/skills.json (then re-run 'rule0 sync --repo-root .' if needed)." in v
                    for v in viols_corrupt
                ),
                viols_corrupt,
            )

            # Non-finite JSON constant (NaN) -> fail closed
            skills_json.write_text('{"entries": [{"path": ".agents/rule0/skills"}], "bad": NaN}', encoding="utf-8")
            viols_nan = guard.audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(
                any("[AntigravitySkillsConfig]" in v and "non-finite JSON constant" in v for v in viols_nan),
                viols_nan,
            )

            # Valid symlink at .agents/skills.json -> fail closed (refuses symlink)
            real_target = root / "external_skills.json"
            real_target.write_text(json.dumps({"entries": [{"path": ".agents/rule0/skills"}]}), encoding="utf-8")
            skills_json.unlink()
            skills_json.symlink_to(real_target)
            viols_symlink = guard.audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(
                any("[AntigravitySkillsConfig]" in v and "refusing symlink" in v for v in viols_symlink),
                viols_symlink,
            )
            skills_json.unlink()
            real_target.unlink()

            # Directory at .agents/skills.json -> fail closed
            skills_json.mkdir()
            viols_dir = guard.audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(
                any("[AntigravitySkillsConfig]" in v and "Failed reading .agents/skills.json" in v for v in viols_dir),
                viols_dir,
            )
            skills_json.rmdir()

            # Valid JSON missing .agents/rule0/skills entry -> fail closed
            skills_json.write_text(json.dumps({"entries": [{"path": "tools/skills"}]}), encoding="utf-8")
            viols_unwired = guard.audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(
                any("[AntigravitySkillsConfig]" in v and ".agents/rule0/skills" in v and "rule0 sync" in v for v in viols_unwired),
                viols_unwired,
            )

            # Normalized variant "./.agents/rule0/skills/" passes cleanly
            skills_json.write_text(json.dumps({"entries": [{"path": "./.agents/rule0/skills/"}]}), encoding="utf-8")
            self.assertEqual(guard.audit_repo_rule0_invariants(root, use_cache=False), [])

            # Repair missing file via `rule0 sync` restores clean pass
            skills_json.unlink()
            rc_s, _out_s, err_s = _run_cli(["sync", "--repo-root", str(root), "--skip-hooks"])
            self.assertEqual(rc_s, 0, err_s)
            self.assertEqual(guard.audit_repo_rule0_invariants(root, use_cache=False), [])

        # 2. Hand-wired Antigravity repo (.agents/rules/rule0.md + .agents/rule0/skills without MANIFEST.json)
        #    fails closed with explicit `--level 2 --harness antigravity` remediation
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self._make_minimal_repo(root)
            (root / ".agents" / "rule0" / "skills" / "rule0-diff-audit").mkdir(parents=True)
            (root / ".agents" / "rules").mkdir(parents=True)
            (root / ".agents" / "rules" / "rule0.md").write_text("# Rules\n", encoding="utf-8")
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "repo_name": "demo", "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]}}),
                encoding="utf-8",
            )
            viols_hand = guard.audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(
                any(
                    "[AntigravitySkillsConfig]" in v
                    and "rule0 sync --repo-root . --level 2 --harness antigravity" in v
                    for v in viols_hand
                ),
                viols_hand,
            )

        # 2b. Repo with MANIFEST.json lacking 'antigravity' + hand-added .agents/rules/rule0.md
        #     fails closed with explicit `--harness antigravity` remediation
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self._make_minimal_repo(root)
            rc_i, _out_i, err_i = _run_cli(
                ["init", "--repo-root", str(root), "--level", "2", "--harness", "codex", "--skip-hooks"]
            )
            self.assertEqual(rc_i, 0, err_i)
            (root / ".agents" / "rules").mkdir(parents=True)
            (root / ".agents" / "rules" / "rule0.md").write_text("# Custom rules\n", encoding="utf-8")
            viols_no_manifest_agy = guard.audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(
                any(
                    "[AntigravitySkillsConfig]" in v
                    and "rule0 sync --repo-root . --harness antigravity" in v
                    for v in viols_no_manifest_agy
                ),
                viols_no_manifest_agy,
            )

        # 3. Non-Antigravity repos (codex, claude, cursor, none) and submodule-only repos MUST NOT false-positive
        for non_agy_harness in ("codex", "claude", "cursor", "none"):
            with self.subTest(harness=non_agy_harness), tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                self._make_minimal_repo(root)
                rc_i, _out_i, err_i = _run_cli(
                    ["init", "--repo-root", str(root), "--level", "2", "--harness", non_agy_harness, "--skip-hooks"]
                )
                self.assertEqual(rc_i, 0, err_i)
                self.assertFalse((root / ".agents" / "skills.json").exists())
                self.assertEqual(guard.audit_repo_rule0_invariants(root, use_cache=False), [])

        # Submodule-only consumer (.rule0/skills + .agents/hooks.json, NO .agents/rule0/skills) passes cleanly
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self._make_minimal_repo(root)
            (root / ".rule0" / "skills" / "rule0-diff-audit").mkdir(parents=True)
            (root / ".agents").mkdir(parents=True)
            (root / ".agents" / "hooks.json").write_text("{}\n", encoding="utf-8")
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "repo_name": "submod", "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]}}),
                encoding="utf-8",
            )
            self.assertEqual(guard.audit_repo_rule0_invariants(root, use_cache=False), [])


class TestPackagingAndResourceResolution(unittest.TestCase):
    def test_pyproject_metadata_and_scripts(self) -> None:
        data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertIn("setuptools>=77", data["build-system"]["requires"])
        project = data["project"]
        self.assertEqual(project["name"], "rule0")
        self.assertEqual(project["version"], __version__)
        self.assertEqual(project["dependencies"], [])
        self.assertEqual(project["license"], "Apache-2.0")
        self.assertEqual(project["license-files"], ["LICENSE", "NOTICE"])
        self.assertTrue(project["authors"])
        self.assertTrue(project["keywords"])
        self.assertTrue(project["classifiers"])
        self.assertFalse(any(c.startswith("License ::") for c in project["classifiers"]))
        self.assertIn("Repository", project["urls"])
        self.assertIn("Issues", project["urls"])

        scripts = project["scripts"]
        self.assertEqual(scripts["rule0"], "rule0.cli:main")
        for legacy in (
            "rule0-guard",
            "rule0-review-pack",
            "rule0-test-audit",
            "rule0-scorecard",
        ):
            self.assertIn(legacy, scripts)
        for removed in (
            "rule0-spec",
            "rule0-ledger",
            "rule0-split-audit",
            "rule0-queue",
            "rule0-train",
            "rule0-worktree",
            "rule0-bootstrap",
        ):
            self.assertNotIn(removed, scripts)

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
        self.assertIn("CHANGELOG.md", setup_src)
        self.assertNotIn("adapters/antigravity/quota_audit.py", setup_src)
        manifest_in = (REPO_ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        self.assertIn("CHANGELOG.md", manifest_in)
        self.assertNotIn("adapters/antigravity/quota_audit.py", manifest_in)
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
            self.assertIn("enforcement/github-actions/rule0-issue-lifecycle.yml", rels)
            self.assertIn("examples/minimal/rule0.json", rels)
            self.assertIn("CHANGELOG.md", rels)
            self.assertNotIn("adapters/antigravity/quota_audit.py", rels)
            with tempfile.TemporaryDirectory() as td:
                with self.assertRaises(FileNotFoundError):
                    mod._iter_asset_files(Path(td))
                # Missing required asset file fails closed even when directories exist.
                partial = Path(td) / "partial"
                for d in ("standards", "skills", "enforcement/git-hooks", "examples"):
                    (partial / d).mkdir(parents=True)
                with self.assertRaises(FileNotFoundError):
                    mod._iter_asset_files(partial)

    def test_extracted_poweruser_subcommands_fail_closed_with_migration_hint(self) -> None:
        for moved in ("queue", "train", "worktree", "bootstrap", "quota-audit"):
            rc, _out, err = _run_cli([moved, "--help"])
            self.assertEqual(rc, 2)
            self.assertIn("rule0-poweruser", err)
            self.assertIn("https://github.com/rwalsh849/rule0-poweruser", err)
            self.assertIn(f"poweruser {moved}", err)

    def test_session_shutdown_check_skill_uses_poweruser_quota_audit(self) -> None:
        ssc_skill = (REPO_ROOT / "skills" / "session-shutdown-check" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("poweruser quota-audit --hours 5", ssc_skill)
        self.assertNotIn("<rule0>/adapters/antigravity/quota_audit.py", ssc_skill)

    def test_session_shutdown_check_skill_surfaces_close_blockers_and_verdict_criteria(self) -> None:
        ssc_skill = (REPO_ROOT / "skills" / "session-shutdown-check" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("## Verdict Criteria", ssc_skill)
        self.assertIn("### Close Blockers (Why Not Safe Yet)", ssc_skill)
        self.assertIn("Action needed before closing", ssc_skill)
        self.assertIn("blocking_for: none", ssc_skill)
        self.assertIn("NEVER", ssc_skill)
        self.assertLess(
            ssc_skill.index("### Close Blockers (Why Not Safe Yet)"),
            ssc_skill.index("### 1. Chat & Ephemeral Context"),
        )

    def test_session_shutdown_check_skill_audits_all_worktrees_and_handoff_path(self) -> None:
        """Issue #324: ssc audits all linked worktrees, surfaces non-main primary checkout, and logs worktree path."""
        ssc_skill = (REPO_ROOT / "skills" / "session-shutdown-check" / "SKILL.md").read_text(encoding="utf-8")
        # Read-only-first and fail-closed contract remains intact
        self.assertIn("Strictly Read-Only First", ssc_skill)
        self.assertIn("UNVERIFIED / AT RISK", ssc_skill)
        # Per-worktree porcelain inspection and upstream ahead-count audit
        self.assertIn("git worktree list --porcelain", ssc_skill)
        self.assertIn('git -C "$wt" status --short --branch', ssc_skill)
        self.assertIn("@{u}..HEAD", ssc_skill)
        self.assertIn("any linked Git worktree", ssc_skill)
        # Read-only poweruser worktree cross-check when > 1 worktree exists (#341)
        self.assertIn("poweruser worktree --primary-repo .", ssc_skill)
        self.assertNotIn("poweruser worktree --repo-root", ssc_skill)
        self.assertNotIn("--apply", ssc_skill)
        # Explicit worktree path and non-main primary checkout hygiene in handoff prompt
        self.assertIn("Active Worktree Path:", ssc_skill)
        self.assertIn("git checkout main && git pull", ssc_skill)
        self.assertLess(
            ssc_skill.index("git worktree list --porcelain"),
            ssc_skill.index("Active Worktree Path:"),
        )

    def test_sync_install_hooks_preserves_rule0_json_and_supports_dry_run(self) -> None:
        """Issue #361: `rule0 sync --install-hooks` installs missing managed hooks without touching `.agents/rule0.json`."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _git(root, "init", "-b", "main")
            cfg_path = root / ".agents" / "rule0.json"
            cfg_path.parent.mkdir(parents=True, exist_ok=True)
            original_cfg = (
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "custom-repo",
                        "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
                    },
                    indent=2,
                )
                + "\n"
            )
            cfg_path.write_text(original_cfg, encoding="utf-8")

            hooks_dir = root / ".git" / "hooks"
            pre_commit = hooks_dir / "pre-commit"
            pre_push = hooks_dir / "pre-push"

            # 1. --dry-run --install-hooks performs zero disk writes and previews installed_hooks
            rc_dry, out_dry, err_dry = _run_cli(
                ["sync", "--repo-root", str(root), "--level", "1", "--install-hooks", "--dry-run", "--json"]
            )
            self.assertEqual(rc_dry, 0, err_dry)
            dry_payload = json.loads(out_dry)
            self.assertTrue(dry_payload["dry_run"])
            self.assertEqual(dry_payload["installed_hooks"], ["pre-commit", "pre-push"])
            self.assertEqual(dry_payload["refreshed_hooks"], [])
            self.assertFalse(pre_commit.exists())
            self.assertFalse(pre_push.exists())
            self.assertFalse((root / ".agents" / "rule0").exists())
            self.assertEqual(cfg_path.read_text(encoding="utf-8"), original_cfg)

            # 2. Real sync --install-hooks installs both managed hooks and leaves .agents/rule0.json untouched
            rc_inst, out_inst, err_inst = _run_cli(
                ["sync", "--repo-root", str(root), "--level", "1", "--install-hooks", "--json"]
            )
            self.assertEqual(rc_inst, 0, err_inst)
            inst_payload = json.loads(out_inst)
            self.assertEqual(inst_payload["installed_hooks"], ["pre-commit", "pre-push"])
            self.assertEqual(inst_payload["refreshed_hooks"], [])
            self.assertTrue(pre_commit.is_file())
            self.assertTrue(pre_push.is_file())
            self.assertIn(cli.MANAGED_HOOK_MARKER, pre_commit.read_text(encoding="utf-8"))
            self.assertIn(cli.MANAGED_HOOK_MARKER, pre_push.read_text(encoding="utf-8"))
            self.assertEqual(cfg_path.read_text(encoding="utf-8"), original_cfg)

            # 3. Re-running sync --install-hooks classifies already-managed hooks as refreshed_hooks
            rc_re, out_re, err_re = _run_cli(
                ["sync", "--repo-root", str(root), "--install-hooks", "--json"]
            )
            self.assertEqual(rc_re, 0, err_re)
            re_payload = json.loads(out_re)
            self.assertEqual(re_payload["installed_hooks"], [])
            self.assertEqual(re_payload["refreshed_hooks"], ["pre-commit", "pre-push"])
            self.assertEqual(cfg_path.read_text(encoding="utf-8"), original_cfg)

    def test_sync_install_hooks_fails_closed_on_custom_hooks_and_skip_hooks_conflict(self) -> None:
        """Issue #361: fail-closed refusal on non-rule0 custom hooks / core.hooksPath and --skip-hooks conflict."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _git(root, "init", "-b", "main")
            cfg_path = root / ".agents" / "rule0.json"
            cfg_path.parent.mkdir(parents=True, exist_ok=True)
            cfg_path.write_text(json.dumps({"schema_version": "1.0"}) + "\n", encoding="utf-8")

            # 1. Mutual exclusion with --skip-hooks fails closed with exit 2 and zero disk writes
            rc_mut, _out_mut, err_mut = _run_cli(
                ["sync", "--repo-root", str(root), "--level", "1", "--install-hooks", "--skip-hooks"]
            )
            self.assertEqual(rc_mut, 2)
            self.assertIn("mutually exclusive", err_mut)
            self.assertFalse((root / ".agents" / "rule0").exists())

            # 2. Existing non-rule0 custom hook fails closed before writing any assets or hooks
            custom_hook = root / ".git" / "hooks" / "pre-commit"
            custom_hook.write_text("#!/bin/sh\necho user-custom-hook\n", encoding="utf-8")
            rc_custom, _out_c, err_c = _run_cli(
                ["sync", "--repo-root", str(root), "--level", "1", "--install-hooks"]
            )
            self.assertEqual(rc_custom, 1)
            self.assertIn("Refusing to clobber", err_c)
            self.assertEqual(custom_hook.read_text(encoding="utf-8"), "#!/bin/sh\necho user-custom-hook\n")
            self.assertFalse((root / ".git" / "hooks" / "pre-push").exists())
            self.assertFalse((root / ".agents" / "rule0").exists())

            # 3. Third-party core.hooksPath fails closed under --install-hooks
            custom_hook.unlink()
            _git(root, "config", "--local", "core.hooksPath", ".husky")
            rc_hp, _out_hp, err_hp = _run_cli(
                ["sync", "--repo-root", str(root), "--level", "1", "--install-hooks"]
            )
            self.assertEqual(rc_hp, 1)
            self.assertIn("core.hooksPath", err_hp)
            self.assertFalse((root / ".agents" / "rule0").exists())


if __name__ == "__main__":
    unittest.main()
