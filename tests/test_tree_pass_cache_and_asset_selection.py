"""Dual-profile unit tests for `#344` (`HEAD^{tree}` guard pass cache), `#345` (non-Python asset
reverse-reference test selection & `rule0 select-tests`), and `#346` (`adopt-rule0` branch hygiene)."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import rule0
from rule0 import cli, guard
from rule0._guard_pass_cache import (
    MAX_PASS_CACHE_ENTRIES,
    record_guard_pass_cache,
    resolve_clean_head_tree_sha,
    resolve_guard_pass_cache_path,
)
from rule0._guard_test_selection import select_affected_test_files
from rule0.config import load_config

REPO_ROOT = Path(__file__).resolve().parents[1]


def _git_env() -> dict[str, str]:
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "Rule0 Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Rule0 Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        }
    )
    return env


def _git(root: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        capture_output=True,
        text=True,
        env=_git_env(),
        timeout=15.0,
    )
    return proc.stdout.strip()


def _run_guard_cli(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = guard.main(argv)
    return rc, out.getvalue(), err.getvalue()


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue()


class TestGuardTreePassCache(unittest.TestCase):
    """Profile A & B tests for fail-closed `HEAD^{tree}` pass cache (`#344`)."""

    def _init_profile_a_repo(self, root: Path, *, with_extra_checks: bool = True) -> None:
        (root / ".agents").mkdir(parents=True)
        (root / "src").mkdir(parents=True)
        (root / "scripts").mkdir(parents=True)
        cfg_data: dict[str, object] = {
            "schema_version": "1.0",
            "rule0": {
                "scan_dirs": ["src", "scripts"],
                "strict_src_dirs": ["src"],
                "enforce_dependabot_gate": False,
            },
        }
        if with_extra_checks:
            cfg_data["rule0"]["extra_checks_module"] = "scripts/extra_checks.py"  # type: ignore[index]
            (root / "scripts" / "extra_checks.py").write_text(
                "from pathlib import Path\n\n"
                "def audit_repo(repo_root: Path, config):\n"
                "    marker = repo_root / '.git' / 'extra_calls.log'\n"
                "    with marker.open('a', encoding='utf-8') as fh:\n"
                "        fh.write('called\\n')\n"
                "    return []\n",
                encoding="utf-8",
            )
        (root / ".agents" / "rule0.json").write_text(json.dumps(cfg_data, indent=2), encoding="utf-8")
        (root / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
        _git(root, "init", "-b", "main")
        _git(root, "add", "-A")
        _git(root, "commit", "-m", "chore: baseline")

    def test_profile_a_cache_hit_dirty_bypass_invalidation_no_cache_and_corrupt_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self._init_profile_a_repo(root, with_extra_checks=True)
            calls_log = root / ".git" / "extra_calls.log"
            tree_sha = _git(root, "rev-parse", "HEAD^{tree}")

            # 1. Cold first run executes full scan (extra_checks runs once) and stamps clean HEAD^{tree}
            rc1, out1, err1 = _run_guard_cli(["--repo-root", str(root), "--check"])
            self.assertEqual(rc1, 0, err1)
            self.assertNotIn("[Rule 0 Cache HIT:", out1)
            self.assertEqual(len(calls_log.read_text(encoding="utf-8").splitlines()), 1)

            # 2. Second identical run hits cache (<1s), skips extra_checks, and logs [Rule 0 Cache HIT: tree=<short>]
            rc2, out2, err2 = _run_guard_cli(["--repo-root", str(root), "--check"])
            self.assertEqual(rc2, 0, err2)
            self.assertIn(f"[Rule 0 Cache HIT: tree={tree_sha[:12]}]", out2)
            self.assertEqual(len(calls_log.read_text(encoding="utf-8").splitlines()), 1)

            # 3. --no-cache forces a full scan even when cache entry exists
            rc3, out3, err3 = _run_guard_cli(["--repo-root", str(root), "--check", "--no-cache"])
            self.assertEqual(rc3, 0, err3)
            self.assertNotIn("[Rule 0 Cache HIT:", out3)
            self.assertEqual(len(calls_log.read_text(encoding="utf-8").splitlines()), 2)

            # 4. Dirty tracked edit bypasses tree-SHA pass cache
            (root / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 0\n", encoding="utf-8")
            rc4, out4, _ = _run_guard_cli(["--repo-root", str(root), "--check"])
            self.assertEqual(rc4, 0)
            self.assertNotIn("[Rule 0 Cache HIT:", out4)
            self.assertEqual(len(calls_log.read_text(encoding="utf-8").splitlines()), 3)
            _git(root, "checkout", "--", "src/app.py")

            # 5. Untracked file in scan_dirs NEVER hits the tree-SHA pass cache
            untracked = root / "src" / "untracked_bad.py"
            untracked.write_text("try:\n    x = 1\nexcept Exception:\n    pass\n", encoding="utf-8")
            rc5, out5, _ = _run_guard_cli(["--repo-root", str(root), "--check"])
            self.assertEqual(rc5, 1)
            self.assertNotIn("[Rule 0 Cache HIT:", out5)
            self.assertIn("BroadExcept", out5)
            untracked.unlink()
            self.assertEqual(len(calls_log.read_text(encoding="utf-8").splitlines()), 4)

            # 6. Clean again -> hits cache for original tree_sha
            rc6, out6, _ = _run_guard_cli(["--repo-root", str(root), "--check"])
            self.assertEqual(rc6, 0)
            self.assertIn(f"[Rule 0 Cache HIT: tree={tree_sha[:12]}]", out6)
            self.assertEqual(len(calls_log.read_text(encoding="utf-8").splitlines()), 4)

            # 7. Version change invalidates cache
            with mock.patch.object(rule0, "__version__", "9.9.9-test"):
                rc7, out7, _ = _run_guard_cli(["--repo-root", str(root), "--check"])
            self.assertEqual(rc7, 0)
            self.assertNotIn("[Rule 0 Cache HIT:", out7)
            self.assertEqual(len(calls_log.read_text(encoding="utf-8").splitlines()), 5)

            # 8. Config change invalidates cache (committed so HEAD^{tree} changes, plus config_sha256)
            cfg_path = root / ".agents" / "rule0.json"
            cfg_obj = json.loads(cfg_path.read_text(encoding="utf-8"))
            cfg_obj["rule0"]["check_subprocess_timeout"] = True
            cfg_path.write_text(json.dumps(cfg_obj, indent=2), encoding="utf-8")
            _git(root, "add", ".agents/rule0.json")
            _git(root, "commit", "-m", "chore: enable subprocess timeout")
            rc8, out8, _ = _run_guard_cli(["--repo-root", str(root), "--check"])
            self.assertEqual(rc8, 0)
            self.assertNotIn("[Rule 0 Cache HIT:", out8)
            self.assertEqual(len(calls_log.read_text(encoding="utf-8").splitlines()), 6)

            # 9. extra_checks_module change invalidates cache
            (root / "scripts" / "extra_checks.py").write_text(
                "from pathlib import Path\n\n"
                "def audit_repo(repo_root: Path, config):\n"
                "    marker = repo_root / '.git' / 'extra_calls.log'\n"
                "    with marker.open('a', encoding='utf-8') as fh:\n"
                "        fh.write('called-v2\\n')\n"
                "    return []\n",
                encoding="utf-8",
            )
            _git(root, "add", "scripts/extra_checks.py")
            _git(root, "commit", "-m", "chore: bump extra checks")
            rc9, out9, _ = _run_guard_cli(["--repo-root", str(root), "--check"])
            self.assertEqual(rc9, 0)
            self.assertNotIn("[Rule 0 Cache HIT:", out9)
            self.assertEqual(len(calls_log.read_text(encoding="utf-8").splitlines()), 7)

            # 10. Corrupt cache JSON fails closed by running full scan and warning cleanly
            cache_path = resolve_guard_pass_cache_path(root)
            self.assertIsNotNone(cache_path)
            assert cache_path is not None
            cache_path.write_text("{corrupt-json", encoding="utf-8")
            rc10, out10, err10 = _run_guard_cli(["--repo-root", str(root), "--check"])
            self.assertEqual(rc10, 0)
            self.assertNotIn("[Rule 0 Cache HIT:", out10)
            self.assertIn("WARNING:", err10)
            self.assertEqual(len(calls_log.read_text(encoding="utf-8").splitlines()), 8)

    def test_profile_b_monorepo_worktree_pre_commit_stamps_pre_push_and_lru_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td).resolve()
            primary = base / "monorepo"
            wt_dir = base / "wt-feat"
            primary.mkdir()
            (primary / ".agents").mkdir(parents=True)
            (primary / "backend").mkdir(parents=True)
            (primary / "frontend").mkdir(parents=True)
            (primary / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["backend"],
                            "strict_src_dirs": ["backend"],
                            "enforce_dependabot_gate": False,
                        },
                    }
                ),
                encoding="utf-8",
            )
            (primary / "backend" / "svc.py").write_text("def ok() -> int:\n    return 1\n", encoding="utf-8")
            _git(primary, "init", "-b", "main")
            _git(primary, "add", "-A")
            _git(primary, "commit", "-m", "chore: baseline")
            _git(primary, "worktree", "add", "-b", "feat/worktree-cache", str(wt_dir))

            # Stage a clean edit in linked worktree and simulate pre-commit (`--check --check-diff --staged`)
            (wt_dir / "backend" / "svc.py").write_text("def ok() -> int:\n    return 2\n", encoding="utf-8")
            _git(wt_dir, "add", "backend/svc.py")
            rc_pc, out_pc, err_pc = _run_guard_cli(
                ["--repo-root", str(wt_dir), "--check", "--check-diff", "--staged"]
            )
            self.assertEqual(rc_pc, 0, err_pc)
            self.assertNotIn("[Rule 0 Cache HIT:", out_pc)

            # Commit without modifying disk -> HEAD^{tree} matches the stamped staged tree!
            _git(wt_dir, "commit", "-m", "feat: return 2")
            committed_tree = _git(wt_dir, "rev-parse", "HEAD^{tree}")

            # Subsequent pre-push / guard --check on clean committed tree gets an immediate cache HIT!
            rc_pp, out_pp, err_pp = _run_guard_cli(
                ["--repo-root", str(wt_dir), "--check", "--check-diff", "--base-ref", "main"]
            )
            self.assertEqual(rc_pp, 0, err_pp)
            self.assertIn(f"[Rule 0 Cache HIT: tree={committed_tree[:12]}]", out_pp)

            # Second `--check-diff --base-ref main` hits BOTH structural and diff pass cache!
            rc_pp2, out_pp2, err_pp2 = _run_guard_cli(
                ["--repo-root", str(wt_dir), "--check", "--check-diff", "--base-ref", "main"]
            )
            self.assertEqual(rc_pp2, 0, err_pp2)
            self.assertEqual(out_pp2.count(f"[Rule 0 Cache HIT: tree={committed_tree[:12]}]"), 2)

            # Changing GITHUB_WORKSPACE invalidates diff pass cache while keeping structural tree cache valid
            with mock.patch.dict(os.environ, {"GITHUB_WORKSPACE": str(wt_dir)}):
                rc_ws, out_ws, err_ws = _run_guard_cli(
                    ["--repo-root", str(wt_dir), "--check", "--check-diff", "--base-ref", "main"]
                )
            self.assertEqual(rc_ws, 0, err_ws)
            self.assertEqual(out_ws.count(f"[Rule 0 Cache HIT: tree={committed_tree[:12]}]"), 1)

            # Amending commit message (identical HEAD^{tree}, new HEAD commit SHA) invalidates check_diff
            # while structural `--check` still hits the tree-SHA pass cache!
            _git(wt_dir, "commit", "--amend", "-m", "feat: return 2 (amended msg)")
            self.assertEqual(_git(wt_dir, "rev-parse", "HEAD^{tree}"), committed_tree)
            rc_amend, out_amend, err_amend = _run_guard_cli(
                ["--repo-root", str(wt_dir), "--check", "--check-diff", "--base-ref", "main"]
            )
            self.assertEqual(rc_amend, 0, err_amend)
            self.assertEqual(out_amend.count(f"[Rule 0 Cache HIT: tree={committed_tree[:12]}]"), 1)

            # LRU size cap keeps cache bounded to MAX_PASS_CACHE_ENTRIES (32)
            cfg = load_config(wt_dir)
            for idx in range(MAX_PASS_CACHE_ENTRIES + 8):
                fake_tree = f"{idx:040x}"
                record_guard_pass_cache(wt_dir, cfg, tree_sha=fake_tree, check_mode="check")
            cache_path = resolve_guard_pass_cache_path(wt_dir)
            assert cache_path is not None
            doc = json.loads(cache_path.read_text(encoding="utf-8"))
            self.assertLessEqual(len(doc["entries"]), MAX_PASS_CACHE_ENTRIES)
            self.assertEqual(resolve_clean_head_tree_sha(wt_dir, cfg), committed_tree)


class TestNonPythonAssetReverseRefSelection(unittest.TestCase):
    """Dual-profile tests for non-Python config/infra asset test selection & `rule0 select-tests` (`#345`)."""

    def _init_repo(self, root: Path) -> None:
        (root / ".agents").mkdir(parents=True)
        (root / "src" / "app").mkdir(parents=True)
        (root / "deploy" / "nginx").mkdir(parents=True)
        (root / "deploy" / "cloudfront").mkdir(parents=True)
        (root / "deploy" / "systemd").mkdir(parents=True)
        (root / "services" / "billing").mkdir(parents=True)
        (root / "services" / "auth").mkdir(parents=True)
        (root / "tests").mkdir(parents=True)
        (root / ".agents" / "rule0.json").write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
                    "test_audit": {"test_dirs": ["tests"]},
                }
            ),
            encoding="utf-8",
        )
        (root / "src" / "app" / "__init__.py").write_text("", encoding="utf-8")
        (root / "deploy" / "nginx" / "site.conf").write_text("server { listen 80; }\n", encoding="utf-8")
        (root / "deploy" / "cloudfront" / "policies_prod.json").write_text('{"ttl": 60}\n', encoding="utf-8")
        (root / "deploy" / "systemd" / "worker.service").write_text("[Unit]\nDescription=Worker\n", encoding="utf-8")
        (root / "services" / "billing" / "config.json").write_text('{"currency": "USD"}\n', encoding="utf-8")
        (root / "services" / "auth" / "config.json").write_text('{"issuer": "auth"}\n', encoding="utf-8")
        (root / "README.md").write_text("# Demo\n", encoding="utf-8")
        (root / "package.json").write_text('{"name": "demo"}\n', encoding="utf-8")

        # Test 1: multiline Path `/` join referencing deploy/nginx/site.conf
        (root / "tests" / "test_cutover_zero_5xx.py").write_text(
            "from pathlib import Path\n"
            "import unittest\n\n"
            "REPO_ROOT = Path(__file__).resolve().parents[1]\n"
            "NGINX_CONF = (\n"
            "    REPO_ROOT\n"
            '    / "deploy"\n'
            '    / "nginx"\n'
            '    / "site.conf"\n'
            ")\n\n"
            "class TestCutover(unittest.TestCase):\n"
            "    def test_nginx(self) -> None:\n"
            "        self.assertTrue(NGINX_CONF.is_file())\n",
            encoding="utf-8",
        )
        # Test 2: distinctive basename string literal + os.path.join
        (root / "tests" / "test_cdn_policies.py").write_text(
            "import os\nimport unittest\n\n"
            "class TestCdn(unittest.TestCase):\n"
            "    def test_policy_name(self) -> None:\n"
            '        name = "policies_prod.json"\n'
            '        svc = os.path.join("deploy", "systemd", "worker.service")\n'
            "        self.assertTrue(bool(name and svc))\n",
            encoding="utf-8",
        )
        # Test 3: parent-qualified generic config.json for services/billing/config.json ONLY
        (root / "tests" / "test_billing_config.py").write_text(
            "from pathlib import Path\nimport unittest\n\n"
            "REPO_ROOT = Path(__file__).resolve().parents[1]\n"
            'BILLING_DIR = REPO_ROOT / "services" / "billing"\n\n'
            "class TestBillingConfig(unittest.TestCase):\n"
            "    def test_cfg(self) -> None:\n"
            '        p = BILLING_DIR / "config.json"\n'
            "        self.assertTrue(p.is_file())\n",
            encoding="utf-8",
        )
        # Test 4: temp-dir test mentioning bare generic filenames (README.md, package.json, config.json)
        (root / "tests" / "test_generic_tempdir.py").write_text(
            "from pathlib import Path\nimport tempfile\nimport unittest\n\n"
            "class TestGenericTemp(unittest.TestCase):\n"
            "    def test_temp_files(self) -> None:\n"
            "        with tempfile.TemporaryDirectory() as td:\n"
            '            (Path(td) / "README.md").write_text("hi", encoding="utf-8")\n'
            '            (Path(td) / "package.json").write_text("{}", encoding="utf-8")\n'
            '            (Path(td) / "config.json").write_text("{}", encoding="utf-8")\n'
            "            self.assertTrue(True)\n",
            encoding="utf-8",
        )
        # Test 5: explicitly root-anchored package.json test
        (root / "tests" / "test_root_package.py").write_text(
            "from pathlib import Path\nimport unittest\n\n"
            "REPO_ROOT = Path(__file__).resolve().parents[1]\n\n"
            "class TestRootPkg(unittest.TestCase):\n"
            "    def test_pkg(self) -> None:\n"
            '        self.assertTrue((REPO_ROOT / "package.json").is_file())\n',
            encoding="utf-8",
        )

        _git(root, "init", "-b", "main")
        _git(root, "add", "-A")
        _git(root, "commit", "-m", "chore: baseline")
        _git(root, "checkout", "-b", "feat/config-edits")

    def test_positive_multiline_path_join_and_literal_asset_selection_plus_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self._init_repo(root)

            # 1. Editing deploy/nginx/site.conf selects test_cutover_zero_5xx.py with asset_path_ref provenance
            (root / "deploy" / "nginx" / "site.conf").write_text("server { listen 443; }\n", encoding="utf-8")
            sel = select_affected_test_files(root, base_ref="main")
            self.assertFalse(sel["fallback_full_suite"])
            self.assertEqual(sel["selected_test_files"], ["tests/test_cutover_zero_5xx.py"])
            self.assertEqual(
                sel["selection_reasons"]["tests/test_cutover_zero_5xx.py"],
                ["asset_path_ref:deploy/nginx/site.conf"],
            )

            # 2. CLI `rule0 select-tests` (--json, --paths-only, and text mode) exposes the exact selection
            rc_json, out_json, err_json = _run_cli(
                ["select-tests", "--repo-root", str(root), "--base-ref", "main", "--json"]
            )
            self.assertEqual(rc_json, 0, err_json)
            parsed = json.loads(out_json)
            self.assertEqual(parsed["selected_test_files"], ["tests/test_cutover_zero_5xx.py"])
            self.assertEqual(
                parsed["selection_reasons"]["tests/test_cutover_zero_5xx.py"],
                ["asset_path_ref:deploy/nginx/site.conf"],
            )

            rc_paths, out_paths, _ = _run_cli(
                ["select-tests", "--repo-root", str(root), "--base-ref", "main", "--paths-only"]
            )
            self.assertEqual(rc_paths, 0)
            self.assertEqual(out_paths.strip().splitlines(), ["tests/test_cutover_zero_5xx.py"])

            rc_txt, out_txt, _ = _run_cli(["select-tests", "--repo-root", str(root), "--base-ref", "main"])
            self.assertEqual(rc_txt, 0)
            self.assertIn("asset_path_ref:deploy/nginx/site.conf", out_txt)

            # 3. Distinctive basename literal (policies_prod.json) and os.path.join (worker.service) select test_cdn_policies.py
            _git(root, "checkout", "--", "deploy/nginx/site.conf")
            (root / "deploy" / "cloudfront" / "policies_prod.json").write_text('{"ttl": 120}\n', encoding="utf-8")
            sel_cdn = select_affected_test_files(root, base_ref="main")
            self.assertEqual(sel_cdn["selected_test_files"], ["tests/test_cdn_policies.py"])
            self.assertEqual(
                sel_cdn["selection_reasons"]["tests/test_cdn_policies.py"],
                ["asset_path_ref:deploy/cloudfront/policies_prod.json"],
            )

            _git(root, "checkout", "--", "deploy/cloudfront/policies_prod.json")
            (root / "deploy" / "systemd" / "worker.service").write_text("[Unit]\nDescription=Worker v2\n", encoding="utf-8")
            sel_svc = select_affected_test_files(root, base_ref="main")
            self.assertEqual(sel_svc["selected_test_files"], ["tests/test_cdn_policies.py"])

    def test_negative_generic_basenames_require_parent_context_and_do_not_over_trigger(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self._init_repo(root)

            # 1. Editing services/auth/config.json must NOT select test_generic_tempdir.py OR test_billing_config.py
            (root / "services" / "auth" / "config.json").write_text('{"issuer": "auth-v2"}\n', encoding="utf-8")
            sel_auth = select_affected_test_files(root, base_ref="main")
            self.assertEqual(sel_auth["selected_test_files"], [])
            _git(root, "checkout", "--", "services/auth/config.json")

            # 2. Editing services/billing/config.json selects ONLY test_billing_config.py (via BILLING_DIR / "config.json"), NOT test_generic_tempdir.py
            (root / "services" / "billing" / "config.json").write_text('{"currency": "EUR"}\n', encoding="utf-8")
            sel_bill = select_affected_test_files(root, base_ref="main")
            self.assertEqual(sel_bill["selected_test_files"], ["tests/test_billing_config.py"])
            self.assertEqual(
                sel_bill["selection_reasons"]["tests/test_billing_config.py"],
                ["asset_path_ref:services/billing/config.json"],
            )
            _git(root, "checkout", "--", "services/billing/config.json")

            # 3. Editing root README.md must NOT trigger test_generic_tempdir.py
            (root / "README.md").write_text("# Demo v2\n", encoding="utf-8")
            sel_readme = select_affected_test_files(root, base_ref="main")
            self.assertEqual(sel_readme["selected_test_files"], [])
            _git(root, "checkout", "--", "README.md")

            # 4. Editing root package.json selects ONLY root-anchored test_root_package.py, NOT test_generic_tempdir.py
            (root / "package.json").write_text('{"name": "demo", "version": "2.0.0"}\n', encoding="utf-8")
            sel_pkg = select_affected_test_files(root, base_ref="main")
            self.assertEqual(sel_pkg["selected_test_files"], ["tests/test_root_package.py"])
            self.assertEqual(
                sel_pkg["selection_reasons"]["tests/test_root_package.py"],
                ["asset_path_ref:package.json"],
            )

    def test_html_and_css_assets_positive_and_negative_generic_selection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self._init_repo(root)
            (root / "static" / "admin").mkdir(parents=True)
            (root / "static" / "public").mkdir(parents=True)
            (root / "static" / "dashboard.html").write_text("<html><body>v1</body></html>\n", encoding="utf-8")
            (root / "static" / "theme.css").write_text("body { color: #111; }\n", encoding="utf-8")
            (root / "static" / "unreferenced.html").write_text("<p>unused</p>\n", encoding="utf-8")
            (root / "static" / "unreferenced.css").write_text("p { margin: 0; }\n", encoding="utf-8")
            (root / "static" / "admin" / "index.html").write_text("<h1>admin</h1>\n", encoding="utf-8")
            (root / "static" / "public" / "index.html").write_text("<h1>public</h1>\n", encoding="utf-8")
            (root / "static" / "admin" / "styles.css").write_text(".admin {}\n", encoding="utf-8")
            (root / "static" / "public" / "styles.css").write_text(".public {}\n", encoding="utf-8")

            (root / "tests" / "test_static_export.py").write_text(
                "from pathlib import Path\nimport unittest\n\n"
                "REPO_ROOT = Path(__file__).resolve().parents[1]\n\n"
                "class TestStatic(unittest.TestCase):\n"
                "    def test_dashboard(self) -> None:\n"
                '        html = REPO_ROOT / "static" / "dashboard.html"\n'
                '        css_name = "theme.css"\n'
                '        admin_idx = REPO_ROOT / "static" / "admin" / "index.html"\n'
                '        admin_css = REPO_ROOT / "static" / "admin" / "styles.css"\n'
                "        self.assertTrue(bool(html and css_name and admin_idx and admin_css))\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_temp_html_css.py").write_text(
                "from pathlib import Path\nimport tempfile\nimport unittest\n\n"
                "class TestTempHtmlCss(unittest.TestCase):\n"
                "    def test_tmp(self) -> None:\n"
                "        with tempfile.TemporaryDirectory() as td:\n"
                '            (Path(td) / "index.html").write_text("<p/>", encoding="utf-8")\n'
                '            (Path(td) / "styles.css").write_text("a{}", encoding="utf-8")\n'
                "            self.assertTrue(True)\n",
                encoding="utf-8",
            )
            _git(root, "add", "-A")
            _git(root, "commit", "-m", "chore: add static html/css fixtures")
            _git(root, "branch", "-f", "main", "HEAD")

            # 1. Distinctive .html and .css edits select test_static_export.py
            (root / "static" / "dashboard.html").write_text("<html><body>v2</body></html>\n", encoding="utf-8")
            sel_html = select_affected_test_files(root, base_ref="main")
            self.assertEqual(sel_html["selected_test_files"], ["tests/test_static_export.py"])
            self.assertEqual(
                sel_html["selection_reasons"]["tests/test_static_export.py"],
                ["asset_path_ref:static/dashboard.html"],
            )
            _git(root, "checkout", "--", "static/dashboard.html")

            (root / "static" / "theme.css").write_text("body { color: #222; }\n", encoding="utf-8")
            sel_css = select_affected_test_files(root, base_ref="main")
            self.assertEqual(sel_css["selected_test_files"], ["tests/test_static_export.py"])
            self.assertEqual(
                sel_css["selection_reasons"]["tests/test_static_export.py"],
                ["asset_path_ref:static/theme.css"],
            )
            _git(root, "checkout", "--", "static/theme.css")

            # 2. Unreferenced .html / .css select 0 tests
            (root / "static" / "unreferenced.html").write_text("<p>v2</p>\n", encoding="utf-8")
            (root / "static" / "unreferenced.css").write_text("p { margin: 1px; }\n", encoding="utf-8")
            self.assertEqual(select_affected_test_files(root, base_ref="main")["selected_test_files"], [])
            _git(root, "checkout", "--", "static/unreferenced.html", "static/unreferenced.css")

            # 3. Generic index.html / styles.css require parent context:
            #    static/public/{index.html,styles.css} -> [] (never triggers test_temp_html_css.py or admin test!)
            (root / "static" / "public" / "index.html").write_text("<h1>public v2</h1>\n", encoding="utf-8")
            (root / "static" / "public" / "styles.css").write_text(".public { color: red; }\n", encoding="utf-8")
            self.assertEqual(select_affected_test_files(root, base_ref="main")["selected_test_files"], [])
            _git(root, "checkout", "--", "static/public/index.html", "static/public/styles.css")

            #    static/admin/{index.html,styles.css} -> selects ONLY test_static_export.py, NOT test_temp_html_css.py!
            (root / "static" / "admin" / "index.html").write_text("<h1>admin v2</h1>\n", encoding="utf-8")
            sel_admin_html = select_affected_test_files(root, base_ref="main")
            self.assertEqual(sel_admin_html["selected_test_files"], ["tests/test_static_export.py"])
            _git(root, "checkout", "--", "static/admin/index.html")

            (root / "static" / "admin" / "styles.css").write_text(".admin { color: blue; }\n", encoding="utf-8")
            sel_admin_css = select_affected_test_files(root, base_ref="main")
            self.assertEqual(sel_admin_css["selected_test_files"], ["tests/test_static_export.py"])


class TestAdoptRule0BranchHygieneDoc(unittest.TestCase):
    """Doc hygiene check for `#346`."""

    def test_adopt_rule0_recommends_delete_branch_on_merge_and_fetch_prune(self) -> None:
        skill_text = (REPO_ROOT / "skills" / "adopt-rule0" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("gh repo edit --delete-branch-on-merge", skill_text)
        self.assertIn("git config --global fetch.prune true", skill_text)


if __name__ == "__main__":
    unittest.main()
