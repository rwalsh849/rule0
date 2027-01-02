"""Dual-profile unit tests for rule0.guard (Profile A single-package & Profile B monorepo)."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

from tests._sdid_test_helper import require_sdid

from rule0.guard import (
    audit_diff_rule0_invariants,
    audit_repo_rule0_invariants,
    build_adoption_advice,
    build_brownfield_baseline_report,
    check_bundle_airgap,
    check_pr_integration_command_guard,
    classify_release_cmd,
    handle_hook_payload,
    main as guard_main,
    resolve_plugin_cache_path,
)


def _init_git_repo(root: Path, *, branch: str = "main") -> None:
    subprocess.run(["git", "-C", str(root), "init", "-b", branch], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "Test User"], check=True, capture_output=True)


def _git_commit_all(root: Path, msg: str = "init") -> None:
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "commit", "-m", msg], check=True, capture_output=True)


class TestRule0GuardDualProfile(unittest.TestCase):
    def test_profile_a_detects_all_core_violations_and_honors_rule0_ok(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / "scripts").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "profile-a",
                        "rule0": {
                            "scan_dirs": ["src", "scripts"],
                            "strict_src_dirs": ["src"],
                            "agents_md_max_bytes": 2048,
                            "extra_checks_module": "scripts/custom_checks.py",
                        },
                    }
                ),
                encoding="utf-8",
            )
            (root / "AGENTS.md").write_text("x" * 2100, encoding="utf-8")
            (root / "src" / "bad.py").write_text(
                "import json\n"
                "from src.helper import _secret\n"
                "LOCAL = '/Users/alice/data.bin'\n"
                "def run(mode='auto'):\n"
                "    try:\n"
                "        return json.loads('{}')\n"
                "    except json.JSONDecodeError:\n"
                "        return {}\n"
                "def broad():\n"
                "    try:\n"
                "        return 1\n"
                "    except Exception:\n"
                "        return 0\n"
                "def ok_boundary():\n"
                "    try:\n"
                "        return 1\n"
                "    except Exception:  # rule0-ok: external socket boundary\n"
                "        return 0\n",
                encoding="utf-8",
            )
            (root / "scripts" / "custom_checks.py").write_text(
                "def audit_repo(repo_root, config):\n"
                "    return ['[CustomDomainCheck] domain invariant failed']\n",
                encoding="utf-8",
            )

            (root / "src" / "clean.py").write_text(
                "import json\n"
                "def ok_http(resp):\n"
                "    try:\n"
                "        json.loads('{')\n"
                "    except json.JSONDecodeError:\n"
                "        resp.send_error(400)\n"
                "def ok_record():\n"
                "    last_err = None\n"
                "    try:\n"
                "        json.loads('{')\n"
                "    except json.JSONDecodeError as exc:\n"
                "        last_err = exc\n"
                "    return last_err\n",
                encoding="utf-8",
            )
            (root / "src" / "rel_priv.py").write_text("from .clean import _hidden\n", encoding="utf-8")

            violations = audit_repo_rule0_invariants(root, use_cache=False)
            joined = "\n".join(violations)
            self.assertIn("[L4 AGENTS Budget]", joined)
            self.assertIn("[BroadExcept]", joined)
            self.assertIn("[SilentSwallower]", joined)
            self.assertIn("[AutoDefault]", joined)
            self.assertIn("[PrivateImport]", joined)
            self.assertIn("from .clean import _hidden", joined)
            self.assertIn("[HardcodedPath]", joined)
            self.assertIn("[CustomDomainCheck]", joined)
            self.assertNotIn("ok_boundary", joined)
            self.assertNotIn("src/clean.py", joined)

    def test_profile_a_extra_checks_fails_closed_when_missing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"extra_checks_module": "scripts/missing.py"}}),
                encoding="utf-8",
            )
            violations = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(any("[ExtraChecksFailClosed]" in v for v in violations))

    def test_profile_b_diff_inline_vocab_and_ast_cache(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            (root / ".agents").mkdir()
            (root / "backend" / "app").mkdir(parents=True)
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "profile-b",
                        "rule0": {
                            "scan_dirs": ["backend/app"],
                            "strict_src_dirs": ["backend/app"],
                            "watch_paths": ["backend/app", "AGENTS.md"],
                            "check_inline_vocab_in_diff": True,
                            "inline_vocab_min_items": 4,
                            "use_ast_cache": True,
                        },
                    }
                ),
                encoding="utf-8",
            )
            (root / "AGENTS.md").write_text("# Clean\n", encoding="utf-8")
            (root / "backend" / "app" / "router.py").write_text("X = 1\n", encoding="utf-8")
            _git_commit_all(root, "initial")

            # First cached sweep creates rule0_ast_cache.json
            self.assertEqual(audit_repo_rule0_invariants(root, use_cache=True), [])
            self.assertTrue((root / ".git" / "rule0_ast_cache.json").is_file())

            # Introduce inline vocab list in diff
            (root / "backend" / "app" / "router.py").write_text(
                "X = 1\nWORDS = {'alpha', 'bravo', 'charlie', 'delta'}\n",
                encoding="utf-8",
            )
            diff_violations = audit_diff_rule0_invariants(root, base_ref="HEAD")
            self.assertTrue(any("[Diff InlineVocab]" in v for v in diff_violations))

    def test_inline_vocab_binop_union_and_grown_multiline_diff_dual_profile(self) -> None:
        """Issue #362: catch BinOp (`|`/`+`)/.union()/Starred inline vocabs and grown multi-line literals in --check-diff."""
        for profile in ("profile_a", "profile_b"):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                _init_git_repo(root)
                (root / ".agents").mkdir()
                src_dir = "src" if profile == "profile_a" else "backend/app"
                (root / src_dir).mkdir(parents=True)
                (root / ".agents" / "rule0.json").write_text(
                    json.dumps(
                        {
                            "schema_version": "1.0",
                            "repo_name": f"vocab-{profile}",
                            "rule0": {
                                "scan_dirs": [src_dir],
                                "strict_src_dirs": [src_dir],
                                "watch_paths": [src_dir, "AGENTS.md"],
                                "check_inline_vocab_in_diff": True,
                                "inline_vocab_min_items": 4,
                            },
                        }
                    ),
                    encoding="utf-8",
                )
                (root / "AGENTS.md").write_text("# Clean\n", encoding="utf-8")
                target = root / src_dir / "vocab.py"
                # Baseline: 3 items (below threshold 4) across multiple lines
                target.write_text(
                    "BASE_TOKENS = frozenset(\n"
                    "    {\n"
                    "        'alpha',\n"
                    "        'bravo',\n"
                    "        'charlie',\n"
                    "    }\n"
                    ")\n",
                    encoding="utf-8",
                )
                _git_commit_all(root, "baseline 3-item multi-line literal")
                self.assertEqual(audit_diff_rule0_invariants(root, base_ref="HEAD"), [])

                # 1. Grow existing multi-line literal from 3 -> 4 items WITHOUT touching line 1 -> MUST be caught!
                target.write_text(
                    "BASE_TOKENS = frozenset(\n"
                    "    {\n"
                    "        'alpha',\n"
                    "        'bravo',\n"
                    "        'charlie',\n"
                    "        'delta',\n"
                    "    }\n"
                    ")\n",
                    encoding="utf-8",
                )
                grown_v = audit_diff_rule0_invariants(root, base_ref="HEAD")
                self.assertTrue(
                    any("[Diff InlineVocab]" in v and "`BASE_TOKENS`" in v for v in grown_v),
                    grown_v,
                )

                # 2. BinOp `|` union, `+` concat, `.union(...)`, and Starred literals -> ALL caught!
                target.write_text(
                    "BASE_TOKENS = frozenset({'alpha', 'bravo', 'charlie'})\n"
                    "UNION_SET = frozenset({'one', 'two'}) | frozenset({'three', 'four'})\n"
                    "CONCAT_TUPLE = ('east', 'west') + ('north', 'south')\n"
                    "METHOD_UNION = frozenset({'red', 'blue'}).union({'green', 'yellow'})\n"
                    "STARRED_SET = {*BASE_TOKENS, 'extra', 'more', 'items', 'here'}\n"
                    "EXEMPT_UNION = frozenset({'one', 'two'}) | frozenset({'three', 'four'})  # rule0-ok: intentional test fixture\n",
                    encoding="utf-8",
                )
                expr_v = audit_diff_rule0_invariants(root, base_ref="HEAD")
                for sym in ("UNION_SET", "CONCAT_TUPLE", "METHOD_UNION", "STARRED_SET"):
                    self.assertTrue(
                        any("[Diff InlineVocab]" in v and f"`{sym}`" in v for v in expr_v),
                        f"Missing {sym} in {expr_v}",
                    )
                self.assertFalse(any("`EXEMPT_UNION`" in v for v in expr_v), expr_v)

    def test_stop_hook_no_false_positive_on_readonly_turn_with_preexisting_untracked(self) -> None:
        """Regression test for tracked Item #1: pre-existing untracked files + read-only run_command."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            art_dir = root / "_artifacts"
            art_dir.mkdir()
            _init_git_repo(root)
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / "sim" / "env_cache").mkdir(parents=True)
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src"], "watch_paths": ["src", "sim"]},
                    }
                ),
                encoding="utf-8",
            )
            (root / "src" / "clean.py").write_text("VALUE = 42\n", encoding="utf-8")
            _git_commit_all(root, "initial")

            # Pre-existing untracked directory before turn begins
            (root / "sim" / "env_cache" / "scene.dat").write_text("data\n", encoding="utf-8")

            # Transcript contains a read-only run_command call
            transcript = art_dir / "transcript.jsonl"
            transcript.write_text(
                json.dumps({"tool_calls": [{"name": "run_command", "args": {"CommandLine": "ls -la"}}]}) + "\n",
                encoding="utf-8",
            )

            # PreInvocation records baseline diff hash at invocationNum == 0
            pre_res = handle_hook_payload(
                {
                    "hookEventName": "PreInvocation",
                    "invocationNum": 0,
                    "conversationId": "conv-ro-1",
                    "workspacePaths": [str(root)],
                    "artifactDirectoryPath": str(art_dir),
                }
            )
            self.assertEqual(pre_res, {})

            # Stop sees unchanged diff hash -> allows stopping cleanly!
            stop_res = handle_hook_payload(
                {
                    "hookEventName": "Stop",
                    "fullyIdle": True,
                    "terminationReason": "NO_TOOL_CALL",
                    "conversationId": "conv-ro-1",
                    "workspacePaths": [str(root)],
                    "artifactDirectoryPath": str(art_dir),
                    "transcriptPath": str(transcript),
                }
            )
            self.assertEqual(stop_res, {"decision": "stop"})

            # Now mutate a watched file during a new turn -> Stop MUST trigger cold diff audit
            (root / "src" / "clean.py").write_text("VALUE = 99\n", encoding="utf-8")
            stop_mutated = handle_hook_payload(
                {
                    "hookEventName": "Stop",
                    "fullyIdle": True,
                    "terminationReason": "NO_TOOL_CALL",
                    "conversationId": "conv-ro-1",
                    "workspacePaths": [str(root)],
                    "artifactDirectoryPath": str(art_dir),
                    "transcriptPath": str(transcript),
                }
            )
            self.assertEqual(stop_mutated["decision"], "continue")
            self.assertIn("Rule 0 Cold Diff Audit", stop_mutated["reason"])

            # Subsequent Stop on the exact same stamped diff hash stops cleanly
            stop_stamped = handle_hook_payload(
                {
                    "hookEventName": "Stop",
                    "fullyIdle": True,
                    "terminationReason": "NO_TOOL_CALL",
                    "conversationId": "conv-ro-1",
                    "workspacePaths": [str(root)],
                    "artifactDirectoryPath": str(art_dir),
                    "transcriptPath": str(transcript),
                }
            )
            self.assertEqual(stop_stamped, {"decision": "stop"})

    def test_pr_integration_and_dependabot_command_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root, branch="integrate/train")
            (root / "README.md").write_text("hi\n", encoding="utf-8")
            _git_commit_all(root, "train commit")

            squash_err = check_pr_integration_command_guard("git merge --squash pr-12", root)
            self.assertIsNotNone(squash_err)
            self.assertIn("PR Integration Gate", squash_err or "")

            gh_squash_err = check_pr_integration_command_guard("gh pr merge integrate/train -s", root)
            self.assertIsNotNone(gh_squash_err)

            dep_close_err = check_pr_integration_command_guard("gh pr close 99", root)
            self.assertIsNotNone(dep_close_err)
            self.assertIn("Dependabot Consolidation Gate", dep_close_err or "")

            self.assertIsNone(check_pr_integration_command_guard("git merge --no-ff pr-12", root))
            is_mut, force_full, _ = classify_release_cmd("git merge --ff-only origin/main", root, root)
            self.assertTrue(is_mut)
            self.assertFalse(force_full)

    def test_runtime_airgap_dockerignore_and_min_python_version(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / "scripts").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["src", "scripts"],
                            "strict_src_dirs": ["src"],
                            "check_runtime_airgap": True,
                            "check_dockerignore_airgap": True,
                        },
                    }
                ),
                encoding="utf-8",
            )
            # Runtime code importing rule0 MUST fail; # rule0-ok: opt-out and scripts/ MUST pass
            (root / "src" / "bad_imp.py").write_text("import rule0\nfrom rule0.ledger import append_run\n", encoding="utf-8")
            (root / "src" / "allowed_imp.py").write_text("import rule0  # rule0-ok: dev CLI bridge\n", encoding="utf-8")
            (root / "scripts" / "dev_tool.py").write_text("from rule0.config import load_config\n", encoding="utf-8")
            (root / "Dockerfile").write_text("FROM python:3.12-slim\n", encoding="utf-8")

            violations = audit_repo_rule0_invariants(root, use_cache=False)
            joined = "\n".join(violations)
            self.assertIn("[RuntimeAirgap]", joined)
            self.assertIn("src/bad_imp.py", joined)
            self.assertNotIn("src/allowed_imp.py", joined)
            self.assertNotIn("scripts/dev_tool.py", joined)
            self.assertIn("[DockerignoreAirgap]", joined)

            # Adding .dockerignore with all default forbidden_runtime_prefixes clears [DockerignoreAirgap]
            (root / ".dockerignore").write_text(".rule0/\n.agents/\ndocs/agents/\n", encoding="utf-8")
            violations2 = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertFalse(any("[DockerignoreAirgap]" in v for v in violations2))

            # min_python_version fail-closed enforcement
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"min_python_version": [99, 0]}}),
                encoding="utf-8",
            )
            with self.assertRaises(RuntimeError):
                audit_repo_rule0_invariants(root, use_cache=False)

    def test_check_bundle_airgap_dir_tar_and_zip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1. Directory check
            clean_dir = root / "clean_bundle"
            (clean_dir / "app").mkdir(parents=True)
            (clean_dir / "app" / "main.py").write_text("print('ok')\n", encoding="utf-8")
            self.assertEqual(check_bundle_airgap(clean_dir), [])

            dirty_dir = root / "dirty_bundle"
            (dirty_dir / ".rule0" / "rule0").mkdir(parents=True)
            (dirty_dir / ".rule0" / "rule0" / "guard.py").write_text("x=1\n", encoding="utf-8")
            (dirty_dir / ".agents").mkdir(parents=True)
            (dirty_dir / ".agents" / "rule0.json").write_text("{}\n", encoding="utf-8")
            dir_v = check_bundle_airgap(dirty_dir)
            self.assertTrue(any(".rule0/rule0/guard.py" in v for v in dir_v))
            self.assertTrue(any(".agents/rule0.json" in v for v in dir_v))
            self.assertTrue(all("[BundleAirgap]" in v for v in dir_v))

            # 2. Tarball check
            tar_path = root / "bundle.tar.gz"
            with tarfile.open(tar_path, "w:gz") as tf:
                tf.add(clean_dir / "app" / "main.py", arcname="app/main.py")
                tf.add(dirty_dir / ".rule0" / "rule0" / "guard.py", arcname=".rule0/rule0/guard.py")
            tar_v = check_bundle_airgap(tar_path)
            self.assertEqual(len(tar_v), 1)
            self.assertIn(".rule0/rule0/guard.py", tar_v[0])

            # 3. Zip check
            zip_path = root / "bundle.zip"
            with zipfile.ZipFile(zip_path, "w") as zf:
                zf.writestr("app/main.py", "print('ok')\n")
                zf.writestr("docs/agents/internal.md", "# internal\n")
            zip_v = check_bundle_airgap(zip_path)
            self.assertEqual(len(zip_v), 1)
            self.assertIn("docs/agents/internal.md", zip_v[0])

            # 4. Missing target fails closed
            with self.assertRaises(FileNotFoundError):
                check_bundle_airgap(root / "nonexistent.tar.gz")

    def test_utf8_bom_python_file_scans_without_syntax_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]}}),
                encoding="utf-8",
            )
            (root / "src" / "bom_mod.py").write_bytes(b"\xef\xbb\xbf\"\"\"BOM docstring.\"\"\"\nVALUE = 1\n")
            self.assertEqual(audit_repo_rule0_invariants(root, use_cache=False), [])

    def test_brownfield_one_way_ratchet_locked_clean_and_baseline_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            (root / ".agents").mkdir()
            (root / "src" / "clean_pkg").mkdir(parents=True)
            (root / "src" / "legacy").mkdir(parents=True)
            (root / "src" / "clean_pkg" / "ok.py").write_text("VALUE = 1\n", encoding="utf-8")
            (root / "src" / "legacy" / "old.py").write_text(
                "def f():\n    try:\n        return 1\n    except Exception:\n        return 0\n",
                encoding="utf-8",
            )
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]}}),
                encoding="utf-8",
            )
            _git_commit_all(root, "brownfield init")

            # 1. Read-only baseline report discovers legacy count, clean dir, and missing domain probes
            report = build_brownfield_baseline_report(root)
            self.assertEqual(report["counts_by_category"]["broad_except"], 1)
            self.assertIn("src/clean_pkg", report["suggested_locked_clean_paths"])
            self.assertEqual(report["suggested_ratchet_caps"], {"broad_except": 1})
            self.assertFalse(report["domain_probes_exists"])

            # 2. Configure one-way ratchet cap=1 + lock src/clean_pkg -> passes existing debt
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["src"],
                            "strict_src_dirs": ["src"],
                            "locked_clean_paths": ["src/clean_pkg"],
                            "ratchet_caps": {"broad_except": 1},
                        },
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(audit_repo_rule0_invariants(root, use_cache=False), [])

            # 3. Adding a violation inside locked_clean_paths fails IMMEDIATELY even when cap=5
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["src"],
                            "strict_src_dirs": ["src"],
                            "locked_clean_paths": ["src/clean_pkg"],
                            "ratchet_caps": {"broad_except": 5},
                        },
                    }
                ),
                encoding="utf-8",
            )
            (root / "src" / "clean_pkg" / "ok.py").write_text(
                "def bad():\n    try:\n        return 1\n    except Exception:\n        return 0\n",
                encoding="utf-8",
            )
            locked_v = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(any("[LockedCleanPath]" in v for v in locked_v))
            # Diff guard ALWAYS blocks new violations regardless of ratchet_caps
            diff_v = audit_diff_rule0_invariants(root, base_ref="HEAD")
            self.assertTrue(any("[Diff BroadExcept]" in v for v in diff_v))

            # 4. Exceeding cap in unlocked legacy dir triggers [RatchetCapExceeded]
            (root / "src" / "clean_pkg" / "ok.py").write_text("VALUE = 1\n", encoding="utf-8")
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["src"],
                            "strict_src_dirs": ["src"],
                            "locked_clean_paths": ["src/clean_pkg"],
                            "ratchet_caps": {"broad_except": 1},
                        },
                    }
                ),
                encoding="utf-8",
            )
            (root / "src" / "legacy" / "old2.py").write_text(
                "def g():\n    try:\n        return 1\n    except Exception:\n        return 0\n",
                encoding="utf-8",
            )
            cap_v = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(any("[RatchetCapExceeded]" in v for v in cap_v))

    def test_v051_plugin_cache_isolation_use_cache_forwarding_and_warm_no_rewrite(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / "scripts").mkdir()
            (root / "src" / "clean.py").write_text("X = 1\n", encoding="utf-8")
            (root / "scripts" / "cache_aware_plugin.py").write_text(
                "def audit_repo(repo_root, config, *, use_cache=True):\n"
                "    return [f'[PluginCacheFlag] use_cache={use_cache}']\n",
                encoding="utf-8",
            )
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["src"],
                            "strict_src_dirs": ["src"],
                            "use_ast_cache": True,
                            "extra_checks_module": "scripts/cache_aware_plugin.py",
                        },
                    }
                ),
                encoding="utf-8",
            )
            _git_commit_all(root, "init")

            # 1. Collision-free plugin cache path never equals rule0_ast_cache.json
            plugin_cache = resolve_plugin_cache_path(root, "repo_checks")
            self.assertIsNotNone(plugin_cache)
            assert plugin_cache is not None
            self.assertEqual(plugin_cache.name, "rule0_plugin_repo_checks_cache.json")
            self.assertNotEqual(plugin_cache.name, "rule0_ast_cache.json")
            with self.assertRaises(ValueError):
                resolve_plugin_cache_path(root, "...")

            # 2. use_cache flag is forwarded accurately to cache-aware plugins (warm=True, cold=False)
            warm_v = audit_repo_rule0_invariants(root, use_cache=True)
            self.assertIn("[PluginCacheFlag] use_cache=True", warm_v)
            cold_v = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertIn("[PluginCacheFlag] use_cache=False", cold_v)

            # 3. Unchanged warm run does not rewrite rule0_ast_cache.json unnecessarily
            cache_file = root / ".git" / "rule0_ast_cache.json"
            self.assertTrue(cache_file.is_file())
            first_inode = cache_file.stat().st_ino
            first_mtime = cache_file.stat().st_mtime_ns
            audit_repo_rule0_invariants(root, use_cache=True)
            self.assertEqual(cache_file.stat().st_ino, first_inode)
            self.assertEqual(cache_file.stat().st_mtime_ns, first_mtime)

    def test_new_module_spec_touch_diff_gate_profile_a(self) -> None:
        require_sdid(self)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / "scripts").mkdir()
            (root / "spec" / "architecture").mkdir(parents=True)
            (root / "spec" / "capabilities").mkdir(parents=True)
            (root / "spec" / "contracts").mkdir(parents=True)
            (root / "spec" / "decisions").mkdir(parents=True)
            (root / "spec" / "schemas").mkdir(parents=True)
            (root / "src" / "existing.py").write_text("V = 1\n", encoding="utf-8")
            graph_file = root / "spec" / "architecture" / "system_graph.json"
            graph_file.write_text('{"nodes": []}\n', encoding="utf-8")
            cap_file = root / "spec" / "capabilities" / "CAP-001.md"
            cap_file.write_text("# CAP-001\n", encoding="utf-8")
            cfg_path = root / ".agents" / "rule0.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src", "scripts"], "strict_src_dirs": ["src"]},
                        "spec": {"spec_dir": "spec", "require_spec_touch_on_new_module": False},
                    }
                ),
                encoding="utf-8",
            )
            _git_commit_all(root, "init")

            # Default false: adding new strict_src module without spec touch passes
            new_mod = root / "src" / "feature.py"
            new_mod.write_text("F = 1\n", encoding="utf-8")
            self.assertEqual(audit_diff_rule0_invariants(root, base_ref="HEAD"), [])

            # Enable gate
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src", "scripts"], "strict_src_dirs": ["src"]},
                        "spec": {"spec_dir": "spec", "require_spec_touch_on_new_module": True},
                    }
                ),
                encoding="utf-8",
            )
            _git_commit_all(root, "enable gate")
            # Remove src/feature.py cleanly on a fresh branch commit for crisp assertions
            new_mod.unlink()
            _git_commit_all(root, "baseline without feature")

            # Modifying existing strict_src module, adding __init__.py, or adding scripts/ helper passes
            (root / "src" / "existing.py").write_text("V = 2\n", encoding="utf-8")
            (root / "src" / "sub").mkdir()
            (root / "src" / "sub" / "__init__.py").write_text("", encoding="utf-8")
            (root / "scripts" / "helper.py").write_text("H = 1\n", encoding="utf-8")
            self.assertEqual(audit_diff_rule0_invariants(root, base_ref="HEAD"), [])

            # Untracked new strict_src module without spec touch fails closed
            new_mod.write_text("F = 1\n", encoding="utf-8")
            v_both = audit_diff_rule0_invariants(root, base_ref="HEAD")
            self.assertTrue(any("[Diff SpecDrift]" in v and "system_graph.json" in v and "capabilities/" in v for v in v_both))

            # Tracked (staged) new strict_src module without spec touch also fails closed
            subprocess.run(["git", "-C", str(root), "add", "src/feature.py"], check=True, capture_output=True)
            v_staged = audit_diff_rule0_invariants(root, base_ref="HEAD")
            self.assertTrue(any("[Diff SpecDrift]" in v and "src/feature.py" in v for v in v_staged))

            # Updating ONLY system_graph.json fails closed (missing spec layer)
            graph_file.write_text('{"nodes": [{"id": "N1"}]}\n', encoding="utf-8")
            v_graph_only = audit_diff_rule0_invariants(root, base_ref="HEAD")
            self.assertEqual(len(v_graph_only), 1)
            self.assertIn("capabilities/", v_graph_only[0])
            self.assertNotIn("without updating spec/architecture/system_graph.json", v_graph_only[0])

            # Deleting CAP-001.md while updating system_graph.json MUST still fail closed (--diff-filter=ACMR)
            cap_file.unlink()
            v_deleted = audit_diff_rule0_invariants(root, base_ref="HEAD")
            self.assertTrue(any("[Diff SpecDrift]" in v for v in v_deleted))
            subprocess.run(["git", "-C", str(root), "checkout", "--", "spec/capabilities/CAP-001.md"], check=True, capture_output=True)

            # Updating ONLY CAP-002.md fails closed (missing system_graph.json)
            subprocess.run(["git", "-C", str(root), "checkout", "--", "spec/architecture/system_graph.json"], check=True, capture_output=True)
            cap2 = root / "spec" / "capabilities" / "CAP-002.md"
            cap2.write_text("# CAP-002\n", encoding="utf-8")
            v_cap_only = audit_diff_rule0_invariants(root, base_ref="HEAD")
            self.assertEqual(len(v_cap_only), 1)
            self.assertIn("without updating spec/architecture/system_graph.json", v_cap_only[0])

            # Updating system_graph.json AND any one of capabilities/, contracts/, decisions/, schemas/ passes
            graph_file.write_text('{"nodes": [{"id": "N1"}]}\n', encoding="utf-8")
            for layer_rel in (
                "spec/capabilities/CAP-002.md",
                "spec/contracts/CONTRACT-001.md",
                "spec/decisions/DEC-001.md",
                "spec/schemas/payload.schema.json",
            ):
                lp = root / layer_rel
                lp.write_text("ok\n", encoding="utf-8")
                self.assertEqual(audit_diff_rule0_invariants(root, base_ref="HEAD"), [], f"failed for {layer_rel}")
                lp.unlink()

    def test_new_module_spec_touch_diff_gate_profile_b_custom_spec_dir(self) -> None:
        require_sdid(self)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            (root / ".agents").mkdir()
            (root / "backend" / "app").mkdir(parents=True)
            (root / "docs" / "spec" / "architecture").mkdir(parents=True)
            (root / "docs" / "spec" / "contracts").mkdir(parents=True)
            (root / "backend" / "app" / "main.py").write_text("APP = 1\n", encoding="utf-8")
            (root / "docs" / "spec" / "architecture" / "system_graph.json").write_text('{"nodes": []}\n', encoding="utf-8")
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["backend/app"], "strict_src_dirs": ["backend/app"]},
                        "spec": {"spec_dir": "docs/spec", "require_spec_touch_on_new_module": True},
                    }
                ),
                encoding="utf-8",
            )
            _git_commit_all(root, "monorepo init")

            # Add new module on a branch and commit against base ref
            base_sha = subprocess.run(
                ["git", "-C", str(root), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            (root / "backend" / "app" / "billing.py").write_text("BILL = 1\n", encoding="utf-8")
            _git_commit_all(root, "add billing")

            v_miss = audit_diff_rule0_invariants(root, base_ref=base_sha)
            self.assertTrue(any("[Diff SpecDrift]" in v and "docs/spec/architecture/system_graph.json" in v for v in v_miss))

            (root / "docs" / "spec" / "architecture" / "system_graph.json").write_text(
                '{"nodes": [{"id": "BILLING"}]}\n', encoding="utf-8"
            )
            (root / "docs" / "spec" / "contracts" / "CONTRACT-BILLING.md").write_text("# Contract\n", encoding="utf-8")
            _git_commit_all(root, "update docs/spec")
            self.assertEqual(audit_diff_rule0_invariants(root, base_ref=base_sha), [])

    def test_extra_check_commands_pass_fail_and_missing_executable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            cfg_path = root / ".agents" / "rule0.json"

            # Passing command -> 0 violations
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["src"],
                            "strict_src_dirs": ["src"],
                            "extra_check_commands": [[sys.executable, "-c", "print('ok')"]],
                        },
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(audit_repo_rule0_invariants(root, use_cache=False), [])

            # Failing command -> fail-closed [ExtraCheckCommand] with exit code & stderr snippet
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["src"],
                            "strict_src_dirs": ["src"],
                            "extra_check_commands": [
                                [sys.executable, "-c", "import sys; sys.stderr.write('lint failed here\\n'); sys.exit(2)"]
                            ],
                        },
                    }
                ),
                encoding="utf-8",
            )
            viols = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertEqual(len(viols), 1)
            self.assertIn("[ExtraCheckCommand]", viols[0])
            self.assertIn("exit 2", viols[0])
            self.assertIn("lint failed here", viols[0])

            # Missing executable -> fail-closed [ExtraCheckCommand]
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["src"],
                            "strict_src_dirs": ["src"],
                            "extra_check_commands": [["__rule0_nonexistent_linter_bin__"]],
                        },
                    }
                ),
                encoding="utf-8",
            )
            miss_viols = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertEqual(len(miss_viols), 1)
            self.assertIn("[ExtraCheckCommand]", miss_viols[0])
            self.assertIn("__rule0_nonexistent_linter_bin__", miss_viols[0])

    def test_new_module_spec_touch_multilang_profile_b(self) -> None:
        require_sdid(self)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            (root / ".agents").mkdir()
            (root / "frontend" / "src").mkdir(parents=True)
            (root / "spec" / "architecture").mkdir(parents=True)
            (root / "spec" / "capabilities").mkdir(parents=True)
            (root / "frontend" / "src" / "index.ts").write_text("export const ok = true;\n", encoding="utf-8")
            (root / "spec" / "architecture" / "system_graph.json").write_text('{"nodes": []}\n', encoding="utf-8")
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["frontend/src"],
                            "strict_src_dirs": ["frontend/src"],
                        },
                        "spec": {
                            "spec_dir": "spec",
                            "source_extensions": [".ts", ".tsx"],
                            "require_spec_touch_on_new_module": True,
                        },
                    }
                ),
                encoding="utf-8",
            )
            _git_commit_all(root, "ts monorepo init")

            # Adding a new .ts file without touching spec/ fails closed
            (root / "frontend" / "src" / "widget.ts").write_text("export const w = 1;\n", encoding="utf-8")
            v_miss = audit_diff_rule0_invariants(root, base_ref="HEAD")
            self.assertTrue(any("[Diff SpecDrift]" in v and "frontend/src/widget.ts" in v for v in v_miss))

            # Updating system_graph.json + capabilities/ clears the gate
            (root / "spec" / "architecture" / "system_graph.json").write_text(
                '{"nodes": [{"id": "UI"}]}\n', encoding="utf-8"
            )
            (root / "spec" / "capabilities" / "CAP-UI.md").write_text("# UI\n", encoding="utf-8")
            self.assertEqual(audit_diff_rule0_invariants(root, base_ref="HEAD"), [])

    def test_advise_surfaces_repo_specific_recommendations_non_intrusively(self) -> None:
        require_sdid(self)
        with tempfile.TemporaryDirectory() as td:
            clean_root = Path(td) / "clean"
            clean_root.mkdir()
            (clean_root / ".agents").mkdir()
            (clean_root / "src").mkdir()
            (clean_root / "src" / "app.py").write_text("X = 1\n", encoding="utf-8")
            (clean_root / "AGENTS.md").write_text("# Guide\n- Keep crisp.\n", encoding="utf-8")
            (clean_root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]}}),
                encoding="utf-8",
            )
            self.assertEqual(build_adoption_advice(clean_root)["recommendations"], [])

            rich_root = Path(td) / "rich"
            (rich_root / ".agents").mkdir(parents=True)
            (rich_root / "src").mkdir()
            (rich_root / "frontend" / "src").mkdir(parents=True)
            (rich_root / "spec" / "architecture").mkdir(parents=True)
            (rich_root / "experiments").mkdir()
            (rich_root / "Dockerfile").write_text("FROM python:3.12-slim\n", encoding="utf-8")
            (rich_root / "src" / "app.py").write_text("X = 1\n", encoding="utf-8")
            (rich_root / "frontend" / "src" / "App.tsx").write_text("export const App = () => null;\n", encoding="utf-8")
            (rich_root / "spec" / "architecture" / "system_graph.json").write_text(
                json.dumps({"nodes": [{"id": "core", "module_globs": ["src/**"]}]}),
                encoding="utf-8",
            )
            (rich_root / "experiments" / "ledger.jsonl").write_text('{"run_id":"r1"}\n', encoding="utf-8")
            (rich_root / "AGENTS.md").write_text(
                "# Bloated\n" + ("```bash\necho hi\n```\n" * 3) + ("x" * 100),
                encoding="utf-8",
            )
            (rich_root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["src", "frontend/src"],
                            "strict_src_dirs": ["src"],
                            "ratchet_caps": {"broad_except": 3},
                        },
                    }
                ),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = guard_main(["--repo-root", str(rich_root), "--advise", "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            ids = {r["id"] for r in payload["recommendations"]}
            self.assertEqual(
                ids,
                {
                    "dockerignore_airgap",
                    "ratchet_tighten",
                    "agents_md_bloat",
                    "polyglot_extensibility",
                    "sdid_module_coverage",
                    "sdid_ledger_verify",
                    "ledger_markdown_summary",
                },
            )

    def test_install_hooks_refuses_clobber_and_uses_relative_path(self) -> None:
        installer_src = Path(__file__).resolve().parent.parent / "enforcement" / "git-hooks"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            hooks_dst = root / ".rule0" / "enforcement" / "git-hooks"
            shutil.copytree(installer_src, hooks_dst)

            # First install sets repo-relative path
            r1 = subprocess.run(
                ["sh", str(hooks_dst / "install_hooks.sh")],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            configured = subprocess.run(
                ["git", "-C", str(root), "config", "--local", "--get", "core.hooksPath"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            self.assertEqual(configured, ".rule0/enforcement/git-hooks")
            self.assertFalse(configured.startswith("/"))

            # Simulate existing hook manager -> must fail closed without --force
            subprocess.run(["git", "-C", str(root), "config", "--local", "core.hooksPath", ".husky"], check=True)
            r2 = subprocess.run(
                ["sh", str(hooks_dst / "install_hooks.sh")],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(r2.returncode, 0)
            self.assertIn(".husky", r2.stderr)
            still_husky = subprocess.run(
                ["git", "-C", str(root), "config", "--local", "--get", "core.hooksPath"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            self.assertEqual(still_husky, ".husky")

            # Explicit --force overrides cleanly
            r3 = subprocess.run(
                ["sh", str(hooks_dst / "install_hooks.sh"), "--force"],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r3.returncode, 0, r3.stderr)
            after_force = subprocess.run(
                ["git", "-C", str(root), "config", "--local", "--get", "core.hooksPath"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            self.assertEqual(after_force, ".rule0/enforcement/git-hooks")

    def test_install_hooks_refuses_sidelining_existing_git_hooks(self) -> None:
        installer_src = Path(__file__).resolve().parent.parent / "enforcement" / "git-hooks"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            hooks_dst = root / ".rule0" / "enforcement" / "git-hooks"
            shutil.copytree(installer_src, hooks_dst)

            pre_commit = root / ".git" / "hooks" / "pre-commit"
            pre_commit.parent.mkdir(parents=True, exist_ok=True)
            pre_commit.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

            r_block = subprocess.run(
                ["sh", str(hooks_dst / "install_hooks.sh")],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(r_block.returncode, 0)
            self.assertIn("pre-commit", r_block.stderr)
            unset = subprocess.run(
                ["git", "-C", str(root), "config", "--local", "--get", "core.hooksPath"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(unset.returncode, 0)
            self.assertEqual(unset.stdout.strip(), "")

            r_force = subprocess.run(
                ["sh", str(hooks_dst / "install_hooks.sh"), "--force"],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_force.returncode, 0, r_force.stderr)
            configured = subprocess.run(
                ["git", "-C", str(root), "config", "--local", "--get", "core.hooksPath"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            self.assertEqual(configured, ".rule0/enforcement/git-hooks")

    def test_extra_check_commands_timeout_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": [],
                            "check_runtime_airgap": False,
                            "extra_check_command_timeout_seconds": 1,
                            "extra_check_commands": [[sys.executable, "-c", "import time; time.sleep(5)"]],
                        },
                    }
                ),
                encoding="utf-8",
            )
            viols = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(
                any("[ExtraCheckCommand]" in v and "timed out" in v for v in viols),
                viols,
            )

    def test_check_diff_explicit_base_ref_uses_merge_base(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]}}),
                encoding="utf-8",
            )
            (root / "src").mkdir()
            (root / "src" / "legacy.py").write_text("X = 1\n", encoding="utf-8")
            (root / "src" / "feature.py").write_text("Y = 1\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "base"], check=True, capture_output=True)

            subprocess.run(["git", "-C", str(root), "checkout", "-b", "feat/clean"], check=True, capture_output=True)
            (root / "src" / "feature.py").write_text("Y = 2\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "src/feature.py"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "clean feat"], check=True, capture_output=True)

            # Main advances with an unrelated violation after branch point
            subprocess.run(["git", "-C", str(root), "checkout", "main"], check=True, capture_output=True)
            (root / "src" / "legacy.py").write_text(
                "def bad():\n    try:\n        return 1\n    except Exception:\n        return 0\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(root), "add", "src/legacy.py"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "main violation"], check=True, capture_output=True)

            subprocess.run(["git", "-C", str(root), "checkout", "feat/clean"], check=True, capture_output=True)
            viols = audit_diff_rule0_invariants(root, base_ref="main")
            self.assertEqual(viols, [])

    def test_guard_ledger_split_audit_gate_and_advise_jump_warning(self) -> None:
        require_sdid(self)
        from sdid.split_audit import compute_split_audit_sha256

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            (root / "experiments").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": [], "check_runtime_airgap": False},
                        "ledger": {"require_split_audit_for_promoted": True, "jump_warning_pp": 20.0},
                    }
                ),
                encoding="utf-8",
            )
            clean_sa = {
                "schema_version": "1.0",
                "zero_leakage_verified": True,
                "hash_algorithm": "sha256",
                "train_count": 50,
                "eval_count": 10,
                "train_groups": ["g1"],
                "eval_groups": ["g2"],
                "train_split_manifest_sha256": "a1",
                "eval_split_manifest_sha256": "b2",
                "content_hash_overlaps": 0,
                "group_overlaps": 0,
                "perceptual_overlaps": 0,
                "issues": [],
            }
            clean_sa["audit_sha256"] = compute_split_audit_sha256(clean_sa)
            ledger = root / "experiments" / "ledger.jsonl"
            rows = [
                {
                    "run_id": "base-1",
                    "status": "baseline",
                    "params": {"architecture": "m1"},
                    "metrics": {"map50": 0.40},
                    "split_audit": clean_sa,
                },
                {
                    "run_id": "promo-no-audit",
                    "status": "promoted",
                    "params": {"architecture": "m1"},
                    "metrics": {"map50": 0.85},
                },
            ]
            ledger.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

            viols = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(any("[LedgerSplitAuditMissing]" in v and "promo-no-audit" in v for v in viols), viols)

            advice = build_adoption_advice(root)
            rec_ids = [r["id"] for r in advice["recommendations"]]
            self.assertIn("ledger_metric_jump", rec_ids)

            # Absolute path inside spec.ledger_paths must not raise NotImplementedError
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": [], "check_runtime_airgap": False},
                        "spec": {"ledger_paths": [str(ledger)]},
                        "ledger": {"require_split_audit_for_promoted": True, "jump_warning_pp": 20.0},
                    }
                ),
                encoding="utf-8",
            )
            viols_abs = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(any("[LedgerSplitAuditMissing]" in v for v in viols_abs), viols_abs)
            advice_abs = build_adoption_advice(root)
            self.assertIn("ledger_metric_jump", [r["id"] for r in advice_abs["recommendations"]])

    def test_guard_main_tty_prints_help_without_blocking(self) -> None:
        from unittest import mock

        buf = io.StringIO()
        with mock.patch("sys.stdin.isatty", return_value=True), redirect_stdout(buf):
            rc = guard_main([])
        self.assertEqual(rc, 0)
        self.assertIn("usage:", buf.getvalue().lower())

    def test_check_dockerignore_airgap_detects_nested_and_named_dockerfiles(self) -> None:
        from rule0.guard import _check_dockerignore_airgap

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Dockerfile inside skip_dirs must be ignored
            (root / ".venv").mkdir()
            (root / ".venv" / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
            self.assertEqual(_check_dockerignore_airgap(root, (".rule0", ".agents")), [])

            # Nested backend/Dockerfile must be flagged when .dockerignore is missing
            (root / "backend").mkdir()
            (root / "backend" / "Dockerfile").write_text("FROM python:3.12\n", encoding="utf-8")
            viols = _check_dockerignore_airgap(root, (".rule0", ".agents"))
            self.assertTrue(any("backend/Dockerfile" in v for v in viols), viols)

            # Named Dockerfile.prod must also trigger .dockerignore check
            (root / "backend" / "Dockerfile").unlink()
            (root / "Dockerfile.prod").write_text("FROM python:3.12\n", encoding="utf-8")
            viols_named = _check_dockerignore_airgap(root, (".rule0", ".agents"))
            self.assertTrue(any("Dockerfile.prod" in v for v in viols_named), viols_named)

            (root / ".dockerignore").write_text(".rule0\n.agents\n", encoding="utf-8")
            self.assertEqual(_check_dockerignore_airgap(root, (".rule0", ".agents")), [])

    def test_check_dockerignore_airgap_context_local_and_globs(self) -> None:
        from rule0.guard import _check_dockerignore_airgap

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "Dockerfile.prod").write_text("FROM python:3.12\n", encoding="utf-8")
            # Context-local <Dockerfile>.dockerignore covers Dockerfile.prod without root .dockerignore
            (root / "Dockerfile.prod.dockerignore").write_text(".rule0/*\n**/.agents\n", encoding="utf-8")
            self.assertEqual(_check_dockerignore_airgap(root, (".rule0", ".agents")), [])

            # Mixed Dockerfiles: uncovered backend/Dockerfile is flagged, covered Dockerfile.prod is not
            (root / "backend").mkdir()
            (root / "backend" / "Dockerfile").write_text("FROM python:3.12\n", encoding="utf-8")
            viols_mixed = _check_dockerignore_airgap(root, (".rule0", ".agents"))
            self.assertEqual(len(viols_mixed), 1, viols_mixed)
            self.assertIn("backend/Dockerfile", viols_mixed[0])
            self.assertNotIn("Dockerfile.prod", viols_mixed[0])

            # Context-local backend/Dockerfile.dockerignore overrides a valid root .dockerignore
            (root / ".dockerignore").write_text("**/.rule0\n./.agents/\n**/docs/agents/*\n", encoding="utf-8")
            (root / "backend" / "Dockerfile.dockerignore").write_text(".rule0\n!.agents\n", encoding="utf-8")
            viols_override = _check_dockerignore_airgap(root, (".rule0", ".agents", "docs/agents"))
            self.assertTrue(
                any("backend/Dockerfile.dockerignore" in v and "'.agents'" in v for v in viols_override),
                viols_override,
            )
            self.assertTrue(
                any("backend/Dockerfile.dockerignore" in v and "'docs/agents'" in v for v in viols_override),
                viols_override,
            )
            self.assertFalse(
                any("'.rule0'" in v for v in viols_override),
                viols_override,
            )

            # Valid glob variants clear all exclusions
            (root / "Dockerfile.prod.dockerignore").write_text(
                ".rule0/*\n**/.agents\n**/docs/agents/*\n",
                encoding="utf-8",
            )
            (root / "backend" / "Dockerfile.dockerignore").write_text(
                ".rule0/*\n/.agents/**\n**/docs/agents\n",
                encoding="utf-8",
            )
            self.assertEqual(_check_dockerignore_airgap(root, (".rule0", ".agents", "docs/agents")), [])

            # Negation-only entry must fail closed
            (root / ".dockerignore").write_text("!.rule0\n.agents\n", encoding="utf-8")
            (root / "Dockerfile.prod.dockerignore").unlink()
            viols_neg = _check_dockerignore_airgap(root, (".rule0", ".agents"))
            self.assertTrue(any(".dockerignore" in v and "'.rule0'" in v for v in viols_neg), viols_neg)

    def test_audit_diff_staged_ignores_unstaged_wip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
                    }
                ),
                encoding="utf-8",
            )
            (root / "src").mkdir()
            (root / "src" / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
            (root / "src" / "wip.py").write_text("W = 1\n", encoding="utf-8")
            _git_commit_all(root, "init")

            # Stage clean edit in app.py, then add unstaged broad-except WIP in both app.py and wip.py
            (root / "src" / "app.py").write_text("def ok():\n    return 2\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "src/app.py"], check=True, capture_output=True)
            (root / "src" / "app.py").write_text(
                "def ok():\n    try:\n        return 2\n    except Exception:\n        return 0\n",
                encoding="utf-8",
            )
            (root / "src" / "wip.py").write_text(
                "def bad():\n    try:\n        return 1\n    except Exception:\n        return 0\n",
                encoding="utf-8",
            )
            (root / "src" / "untracked.py").write_text(
                "def untracked_bad():\n    try:\n        return 1\n    except Exception:\n        return 0\n",
                encoding="utf-8",
            )

            self.assertEqual(audit_diff_rule0_invariants(root, staged=True), [])
            self.assertTrue(len(audit_diff_rule0_invariants(root, staged=False)) > 0)

            # Now stage the broad-except in app.py -> staged check must catch it
            subprocess.run(["git", "-C", str(root), "add", "src/app.py"], check=True, capture_output=True)
            staged_viols = audit_diff_rule0_invariants(root, staged=True)
            self.assertTrue(any("[Diff BroadExcept]" in v and "src/app.py" in v for v in staged_viols), staged_viols)
            self.assertFalse(any("wip.py" in v or "untracked.py" in v for v in staged_viols), staged_viols)

    def test_guard_runs_prf1_check_without_require_split_audit(self) -> None:
        require_sdid(self)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            (root / "experiments").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": [], "check_runtime_airgap": False},
                        "ledger": {"require_split_audit_for_promoted": False},
                    }
                ),
                encoding="utf-8",
            )
            ledger = root / "experiments" / "ledger.jsonl"
            ledger.write_text(
                json.dumps(
                    {
                        "run_id": "bad-prf1",
                        "status": "ablation",
                        "metrics": {"precision": 0.90, "recall": 0.80, "f1": 0.50},
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            viols = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(any("[LedgerPrecisionRecallF1Mismatch]" in v for v in viols), viols)

    def test_branch_not_yet_landed_resolves_origin_master(self) -> None:
        from rule0._guard_hooks import branch_not_yet_landed_on_main

        with tempfile.TemporaryDirectory() as td:
            base = Path(td).resolve()
            bare = base / "remote.git"
            work = base / "work"
            subprocess.run(["git", "init", "--bare", "-b", "master", str(bare)], check=True, capture_output=True)
            subprocess.run(["git", "clone", str(bare), str(work)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work), "config", "user.email", "t@e.com"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work), "config", "user.name", "T"], check=True, capture_output=True)
            (work / "README.md").write_text("hi\n", encoding="utf-8")
            _git_commit_all(work, "init")
            subprocess.run(["git", "-C", str(work), "push", "-u", "origin", "master"], check=True, capture_output=True)

            # Remove origin/HEAD so fallback must discover origin/master without origin/main
            subprocess.run(["git", "-C", str(work), "remote", "set-head", "origin", "-d"], check=True, capture_output=True)
            self.assertFalse(branch_not_yet_landed_on_main(work, "master"))

            subprocess.run(["git", "-C", str(work), "checkout", "-b", "feat/unmerged"], check=True, capture_output=True)
            (work / "extra.txt").write_text("x\n", encoding="utf-8")
            _git_commit_all(work, "unmerged")
            self.assertTrue(branch_not_yet_landed_on_main(work, "feat/unmerged"))

    def test_advise_suggests_test_timing_audit_when_unconfigured(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            (root / "tests").mkdir()
            for i in range(5):
                (root / "tests" / f"test_mod_{i}.py").write_text("def test_x():\n    pass\n", encoding="utf-8")
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"scan_dirs": [], "check_runtime_airgap": False}}),
                encoding="utf-8",
            )
            advice = build_adoption_advice(root)
            self.assertIn("test_timing_audit", [r["id"] for r in advice["recommendations"]])

            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": [], "check_runtime_airgap": False},
                        "test_audit": {"max_total_seconds": 30.0},
                    }
                ),
                encoding="utf-8",
            )
            advice_after = build_adoption_advice(root)
            self.assertNotIn("test_timing_audit", [r["id"] for r in advice_after["recommendations"]])

    def test_staged_and_base_ref_mutually_exclusive(self) -> None:
        from contextlib import redirect_stderr

        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            rc = guard_main(["--check-diff", "--staged", "--base-ref", "origin/main"])
        self.assertEqual(rc, 2)
        self.assertIn("mutually exclusive", err_buf.getvalue())

    def test_advise_detects_nested_and_named_dockerfiles(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"scan_dirs": [], "check_dockerignore_airgap": False}}),
                encoding="utf-8",
            )
            (root / ".venv").mkdir()
            (root / ".venv" / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
            self.assertNotIn("dockerignore_airgap", [r["id"] for r in build_adoption_advice(root)["recommendations"]])

            (root / "backend").mkdir()
            (root / "backend" / "Dockerfile.prod").write_text("FROM python:3.12\n", encoding="utf-8")
            recs = build_adoption_advice(root)["recommendations"]
            self.assertIn("dockerignore_airgap", [r["id"] for r in recs])

    def test_subprocess_timeout_and_max_module_lines_checks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["src"],
                            "strict_src_dirs": ["src"],
                            "check_subprocess_timeout": True,
                            "max_module_lines": 50,
                        },
                    }
                ),
                encoding="utf-8",
            )
            (root / "src" / "cmds.py").write_text(
                "import subprocess\n"
                "def f(kw):\n"
                "    subprocess.run(['echo', 'bad'])\n"
                "    subprocess.run(['echo', 'bad_none'], timeout=None)\n"
                "    subprocess.run(['echo', 'ok'], timeout=5)\n"
                "    subprocess.run(['echo', 'ok_exc'])  # rule0-ok: interactive\n"
                "    subprocess.run(['echo', 'ok_kw'], **kw)\n",
                encoding="utf-8",
            )
            long_body = "\n".join(f"X{i} = {i}" for i in range(60)) + "\n"
            (root / "src" / "big.py").write_text(long_body, encoding="utf-8")

            viols = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(any("[SubprocessNoTimeout]" in v and "cmds.py:3" in v for v in viols), viols)
            self.assertTrue(any("[SubprocessNoTimeout]" in v and "cmds.py:4" in v for v in viols), viols)
            self.assertFalse(any("cmds.py:5" in v or "cmds.py:6" in v or "cmds.py:7" in v for v in viols), viols)
            self.assertTrue(any("[ModuleLineBudget]" in v and "big.py" in v for v in viols), viols)

    def test_classify_release_cmd_rebase_avoids_domain_substring_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            is_mut, force_full, _ = classify_release_cmd("git rebase domain", root, root)
            self.assertFalse(is_mut)
            self.assertFalse(force_full)
            is_mut2, force_full2, _ = classify_release_cmd("git rebase origin/main", root, root)
            self.assertTrue(is_mut2)
            self.assertTrue(force_full2)

    def test_tightened_ast_guard_control_flow_logging_subprocess_variants_and_single_file_diff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["src"],
                            "strict_src_dirs": ["src"],
                            "check_subprocess_timeout": True,
                        },
                    }
                ),
                encoding="utf-8",
            )
            (root / "src" / "handlers.py").write_text(
                "import json, sys\n"
                "def cond_raise(debug):\n"
                "    try:\n"
                "        return 1\n"
                "    except Exception:\n"
                "        if debug:\n"
                "            raise\n"
                "        return 0\n"
                "def nested_raise():\n"
                "    try:\n"
                "        return 1\n"
                "    except Exception:\n"
                "        def inner():\n"
                "            raise ValueError('x')\n"
                "        return inner\n"
                "def exhaustive_exit(cond):\n"
                "    try:\n"
                "        return 1\n"
                "    except Exception:\n"
                "        if cond:\n"
                "            raise\n"
                "        else:\n"
                "            sys.exit(1)\n"
                "def generic_swallow():\n"
                "    i = 0\n"
                "    results = []\n"
                "    try:\n"
                "        json.loads('{')\n"
                "    except json.JSONDecodeError:\n"
                "        i += 1\n"
                "        results.append(None)\n"
                "def tracked_ok():\n"
                "    errors = []\n"
                "    failed_count = 0\n"
                "    sink = []\n"
                "    try:\n"
                "        json.loads('{')\n"
                "    except json.JSONDecodeError:\n"
                "        errors.append('bad')\n"
                "    try:\n"
                "        json.loads('{')\n"
                "    except json.JSONDecodeError:\n"
                "        failed_count += 1\n"
                "    try:\n"
                "        json.loads('{')\n"
                "    except json.JSONDecodeError as exc:\n"
                "        sink.append(exc)\n",
                encoding="utf-8",
            )
            (root / "src" / "subprocs.py").write_text(
                "import subprocess\n"
                "from subprocess import run as srun\n"
                "def f():\n"
                "    subprocess.check_output(['echo', 'a'])\n"
                "    subprocess.check_call(['echo', 'b'])\n"
                "    subprocess.call(['echo', 'c'])\n"
                "    srun(['echo', 'd'])\n"
                "    subprocess.Popen(['echo', 'ok'])\n",
                encoding="utf-8",
            )

            viols = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(any("[BroadExcept]" in v and "handlers.py:5" in v for v in viols), viols)
            self.assertTrue(any("[BroadExcept]" in v and "handlers.py:12" in v for v in viols), viols)
            self.assertFalse(any("handlers.py:19" in v for v in viols), viols)
            self.assertTrue(any("[SilentSwallower]" in v and "handlers.py:29" in v for v in viols), viols)
            self.assertFalse(any("handlers.py:38" in v or "handlers.py:42" in v or "handlers.py:46" in v for v in viols), viols)

            self.assertTrue(any("[SubprocessNoTimeout]" in v and "subprocs.py:4" in v and "check_output" in v for v in viols), viols)
            self.assertTrue(any("[SubprocessNoTimeout]" in v and "subprocs.py:5" in v and "check_call" in v for v in viols), viols)
            self.assertTrue(any("[SubprocessNoTimeout]" in v and "subprocs.py:6" in v and "subprocess.call" in v for v in viols), viols)
            self.assertTrue(any("[SubprocessNoTimeout]" in v and "subprocs.py:7" in v and "subprocess.run" in v for v in viols), viols)
            self.assertFalse(any("subprocs.py:8" in v for v in viols), viols)

            # Single .py file entry in scan_dirs must work for untracked files in --check-diff
            root2 = Path(td) / "single_file_repo"
            root2.mkdir()
            _init_git_repo(root2)
            (root2 / ".agents").mkdir()
            (root2 / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"scan_dirs": ["app.py"], "strict_src_dirs": ["app.py"]}}),
                encoding="utf-8",
            )
            (root2 / "README.md").write_text("init\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root2), "add", "-A"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root2), "commit", "-m", "init"], check=True, capture_output=True)
            (root2 / "app.py").write_text("def bad():\n    try:\n        return 1\n    except Exception:\n        return 0\n", encoding="utf-8")
            diff_v = audit_diff_rule0_invariants(root2, base_ref="HEAD")
            self.assertTrue(any("[Diff BroadExcept]" in v and "app.py:4" in v for v in diff_v), diff_v)

    def test_v0162_early_return_ast_pretooluse_git_c_cd_staged_quotepath_and_prf1_toggle(self) -> None:
        from rule0._guard_hooks import classify_diff_guard_mode

        with tempfile.TemporaryDirectory() as td:
            base = Path(td).resolve()
            root = base / "repo"
            root.mkdir()
            _init_git_repo(root)
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / "experiments").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
                        "ledger": {"check_prf1_consistency": False},
                    }
                ),
                encoding="utf-8",
            )
            # Ledger with mismatched binary P/R/F1 must be skipped when check_prf1_consistency=False
            (root / "experiments" / "experiment_ledger.jsonl").write_text(
                json.dumps({"run_id": "r1", "status": "baseline", "metrics": {"precision": 0.9, "recall": 0.9, "f1": 0.1}}) + "\n",
                encoding="utf-8",
            )
            (root / "src" / "early.py").write_text(
                "def f(strict):\n"
                "    try:\n"
                "        return 1\n"
                "    except Exception:\n"
                "        if not strict:\n"
                "            return None\n"
                "        raise\n"
                "def loop_break_ok(items):\n"
                "    try:\n"
                "        return 1\n"
                "    except Exception:\n"
                "        for x in items:\n"
                "            if x:\n"
                "                break\n"
                "        raise\n"
                "def outer_break_bad(items):\n"
                "    for _ in items:\n"
                "        try:\n"
                "            return 1\n"
                "        except Exception:\n"
                "            if items:\n"
                "                break\n"
                "            raise\n",
                encoding="utf-8",
            )
            viols = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertFalse(any("LedgerPrecisionRecallF1Mismatch" in v for v in viols), viols)
            self.assertTrue(any("[BroadExcept]" in v and "early.py:4" in v for v in viols), viols)
            self.assertFalse(any("early.py:11" in v for v in viols), viols)
            self.assertTrue(any("[BroadExcept]" in v and "early.py:20" in v for v in viols), viols)

            # Commit clean baseline before testing PreToolUse staged vs working_tree & non-ASCII path
            (root / "src" / "early.py").write_text("def clean():\n    return 1\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "baseline"], check=True, capture_output=True)

            # Diff guard mode classification
            self.assertEqual(classify_diff_guard_mode(f"git -C {root} commit -m ok", base), "staged")
            self.assertEqual(classify_diff_guard_mode(f"git -C {root} commit -am ok", base), "working_tree")
            self.assertEqual(classify_diff_guard_mode(f"git -C {root} commit -ma", base), "staged")
            self.assertEqual(classify_diff_guard_mode("git add . && git commit -m ok", root), "working_tree")
            self.assertEqual(classify_diff_guard_mode(f"git -C {root} push origin main", base), "working_tree")
            self.assertIsNone(classify_diff_guard_mode("git status", root))

            # Non-ASCII filename caught by audit_diff_rule0_invariants (core.quotepath=false)
            (root / "src" / "café.py").write_text("def bad():\n    try:\n        return 1\n    except Exception:\n        return 0\n", encoding="utf-8")
            diff_na = audit_diff_rule0_invariants(root, base_ref="HEAD")
            self.assertTrue(any("café.py" in v and "[Diff BroadExcept]" in v for v in diff_na), diff_na)
            (root / "src" / "café.py").unlink()

            # PreToolUse `git -C <root> commit -m ok` must check staged index (not fail on unstaged WIP)
            # First test: staged clean, unstaged bad diff -> allowed
            (root / "src" / "early.py").write_text("def clean():\n    return 2\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "src/early.py"], check=True, capture_output=True)
            # Modify an unrelated file outside scan_dirs? No, structural check runs on working tree;
            # verify classify_diff_guard_mode + staged=True via cd tracking on PR Integration Gate
            train_wt = base / "train-wt"
            subprocess.run(["git", "-C", str(root), "checkout", "-b", "integrate/train"], check=True, capture_output=True)
            train_wt.mkdir()
            _init_git_repo(train_wt)
            subprocess.run(["git", "-C", str(train_wt), "checkout", "-b", "integrate/train"], check=True, capture_output=True)
            (train_wt / "README.md").write_text("train\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(train_wt), "add", "-A"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(train_wt), "commit", "-m", "train init"], check=True, capture_output=True)
            cd_res = check_pr_integration_command_guard(
                "cd train-wt && git merge --squash pr-1",
                base,
                enforce_pr_integration=True,
                enforce_dependabot_gate=True,
            )
            self.assertIsNotNone(cd_res)
            self.assertIn("PR Integration Gate", cd_res or "")

            # `cd <root> && git commit -m ok` resolves audit_root to <root>
            _, _, audit_r = classify_release_cmd("cd repo && git commit -m ok", base, base)
            self.assertEqual(audit_r, root)

            # `git -C <root> commit -m ok` allows clean staged change, and denies staged bad change
            (root / "src" / "early.py").write_text("def clean():\n    return 2\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "src/early.py"], check=True, capture_output=True)
            hook_out = handle_hook_payload(
                {
                    "hookEventName": "PreToolUse",
                    "toolCall": {
                        "name": "run_command",
                        "args": {"CommandLine": f"git -C {root} commit -m ok", "Cwd": str(base)},
                    },
                },
                repo_root=base,
            )
            self.assertEqual(hook_out["decision"], "allow", hook_out)

            # Stage a broad except in a separate repo via `git -C` -> MUST deny via Diff AST Gate
            (root / "src" / "bad_staged.py").write_text(
                "def bad():\n    try:\n        return 1\n    except Exception:\n        return 0\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(root), "add", "src/bad_staged.py"], check=True, capture_output=True)
            hook_deny = handle_hook_payload(
                {
                    "hookEventName": "PreToolUse",
                    "toolCall": {
                        "name": "run_command",
                        "args": {"CommandLine": f"git -C {root} commit -m bad", "Cwd": str(base)},
                    },
                },
                repo_root=base,
            )
            self.assertEqual(hook_deny["decision"], "deny", hook_deny)

    def test_invariant_shell_prefix_equivalence_for_release_and_diff_guards(self) -> None:
        from rule0._guard_hooks import classify_diff_guard_mode

        with tempfile.TemporaryDirectory() as td:
            base = Path(td).resolve()
            repo = base / "repo"
            repo.mkdir()
            _init_git_repo(repo)
            (repo / "README.md").write_text("init\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

            cmds = [
                "commit -m ok",
                "commit -am ok",
                "push origin main",
                "merge feat/x",
                "merge --ff-only origin/main",
                "rebase origin/main",
            ]
            for sub in cmds:
                bare_rel = classify_release_cmd(f"git {sub}", repo, repo)
                dash_c_rel = classify_release_cmd(f"git -C {repo} {sub}", base, base)
                cd_rel = classify_release_cmd(f"cd repo && git {sub}", base, base)
                self.assertEqual(dash_c_rel[:2], bare_rel[:2], sub)
                self.assertEqual(cd_rel[:2], bare_rel[:2], sub)
                if bare_rel[0]:
                    self.assertEqual(dash_c_rel[2], bare_rel[2], sub)
                    self.assertEqual(cd_rel[2], bare_rel[2], sub)

                bare_mode = classify_diff_guard_mode(f"git {sub}", repo)
                dash_c_mode = classify_diff_guard_mode(f"git -C {repo} {sub}", base)
                cd_mode = classify_diff_guard_mode(f"cd repo && git {sub}", base)
                self.assertEqual(dash_c_mode, bare_mode, sub)
                self.assertEqual(cd_mode, bare_mode, sub)

            train_wt = base / "train-wt"
            train_wt.mkdir()
            _init_git_repo(train_wt)
            subprocess.run(["git", "-C", str(train_wt), "checkout", "-b", "integrate/train"], check=True, capture_output=True)
            (train_wt / "README.md").write_text("t\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(train_wt), "add", "-A"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(train_wt), "commit", "-m", "t"], check=True, capture_output=True)

            for cwd, cmd in (
                (train_wt, "git merge --squash pr-1"),
                (base, f"git -C {train_wt} merge --squash pr-1"),
                (base, "cd train-wt && git merge --squash pr-1"),
            ):
                res = check_pr_integration_command_guard(
                    cmd, cwd, enforce_pr_integration=True, enforce_dependabot_gate=True
                )
                self.assertIsNotNone(res, cmd)
                self.assertIn("PR Integration Gate", res or "", cmd)

    def test_invariant_ast_exit_analysis_combinator_matrix(self) -> None:
        from rule0._guard_ast import scan_python_file
        from rule0.config import load_config

        cfg = load_config(Path("."))
        must_flag = [
            ("pass", "        pass\n"),
            ("return_none", "        return None\n"),
            ("if_raise_no_else", "        if c:\n            raise\n"),
            ("if_return_then_raise", "        if not c:\n            return None\n        raise\n"),
            ("if_yield_then_raise", "        if c:\n            yield 1\n        raise\n"),
            ("assign_yield_then_raise", "        val = yield 1\n        raise\n"),
            ("bare_system_exit", "        SystemExit(1)\n"),
            ("loop_return_then_raise", "        for x in xs:\n            if x:\n                return x\n        raise\n"),
            ("nested_def_raise", "        def inner():\n            raise ValueError('x')\n        return inner\n"),
            ("try_if_return_finally_pass", "        try:\n            if c:\n                return\n        finally:\n            pass\n"),
            ("match_without_catchall", "        match x:\n            case 1:\n                raise\n"),
        ]
        must_allow = [
            ("bare_raise", "        raise\n"),
            ("raise_system_exit", "        raise SystemExit(1)\n"),
            ("sys_exit", "        sys.exit(1)\n"),
            ("if_else_exit", "        if c:\n            raise\n        else:\n            sys.exit(1)\n"),
            ("with_raise", "        with ctx():\n            raise\n"),
            ("inner_loop_break_then_raise", "        for x in xs:\n            if x:\n                break\n        raise\n"),
            ("try_finally_raise", "        try:\n            cleanup()\n        finally:\n            raise\n"),
            ("try_except_else_raise", "        try:\n            risky()\n        except OSError:\n            raise\n        else:\n            raise\n"),
            ("match_with_catchall", "        match x:\n            case 1:\n                raise\n            case _:\n                sys.exit(1)\n"),
        ]

        for label, body in must_flag:
            src = f"def f(c, xs, x, ctx):\n    try:\n        return 1\n    except Exception:\n{body}"
            res = scan_python_file(Path("m.py"), "m.py", in_strict_src=True, cfg=cfg, source_override=src)
            self.assertTrue(res["broad"], f"Expected [BroadExcept] for {label}")

        for label, body in must_allow:
            src = f"import sys\ndef f(c, xs, x, ctx):\n    try:\n        return 1\n    except Exception:\n{body}"
            res = scan_python_file(Path("m.py"), "m.py", in_strict_src=True, cfg=cfg, source_override=src)
            self.assertEqual(res["broad"], [], f"Unexpected [BroadExcept] for {label}: {res['broad']}")

        for kw in ("break", "continue"):
            src = (
                "def f(c, items):\n"
                "    for _ in items:\n"
                "        try:\n"
                "            return 1\n"
                "        except Exception:\n"
                "            if c:\n"
                f"                {kw}\n"
                "            raise\n"
            )
            res = scan_python_file(Path("m.py"), "m.py", in_strict_src=True, cfg=cfg, source_override=src)
            self.assertTrue(res["broad"], f"Expected [BroadExcept] for outer loop {kw}")

    def test_guard_verifies_sibling_locked_checkpoints_and_advises_ledger_markdown(self) -> None:
        require_sdid(self)
        from sdid.ledger import LOCKED_CHECKPOINTS_FILENAME, lock_checkpoint, upsert_experiment_run

        with tempfile.TemporaryDirectory() as td:
            base = Path(td).resolve()
            root = base / "repo"
            bench = root / "experiments"
            vault = base / "vault"
            bench.mkdir(parents=True)
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
                        "ledger": {"default_ledger_relpath": "experiments/ledger.jsonl"},
                    }
                ),
                encoding="utf-8",
            )
            artifact = root / "weights.pt"
            artifact.write_bytes(b"ok")
            ledger = bench / "ledger.jsonl"
            upsert_experiment_run({"run_id": "r1", "status": "promoted", "metrics": {"f1": 0.9}}, ledger_path=ledger)
            lock_checkpoint(
                "lk1",
                run_id="r1",
                component="core",
                artifact_relpaths=["weights.pt"],
                bench_dir=bench,
                ledger_filename="ledger.jsonl",
                repo_root=root,
                vault_root=vault,
            )

            # Advisory flags missing LEDGER.md summary
            adv = build_adoption_advice(root)
            self.assertTrue(any(r["id"] == "ledger_markdown_summary" for r in adv["recommendations"]), adv)

            # Tampering locked_checkpoints.json fails guard.py --check
            lp = bench / LOCKED_CHECKPOINTS_FILENAME
            doc = json.loads(lp.read_text(encoding="utf-8"))
            doc["locks"][0]["content_sha256"] = "f" * 64
            lp.write_text(json.dumps(doc), encoding="utf-8")
            viols = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(any("[LockedCheckpointIntegrity]" in v for v in viols), viols)

    def test_gh_pr_subcmd_parsing_avoids_false_triggers_on_non_release_commands(self) -> None:
        from rule0._guard_hooks import classify_diff_guard_mode

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            for cmd in (
                "gh pr list --search merge",
                "gh pr comment 42 -b create",
                "gh pr view 12",
                "gh -R owner/repo pr list --state merged",
            ):
                is_mut, force_full, _ = classify_release_cmd(cmd, root, root)
                self.assertFalse(is_mut, cmd)
                self.assertFalse(force_full, cmd)
                self.assertIsNone(classify_diff_guard_mode(cmd, root), cmd)

            is_mut_m, force_full_m, _ = classify_release_cmd("gh -R owner/repo pr merge 42", root, root)
            self.assertTrue(is_mut_m)
            self.assertTrue(force_full_m)
            self.assertEqual(classify_diff_guard_mode("gh -R owner/repo pr merge 42", root), "working_tree")

            is_mut_c, force_full_c, _ = classify_release_cmd("gh pr create --title x", root, root)
            self.assertTrue(is_mut_c)
            self.assertFalse(force_full_c)
            self.assertEqual(classify_diff_guard_mode("gh pr create --title x", root), "working_tree")

    def test_classify_release_cmd_skips_readonly_inspection_segments(self) -> None:
        from rule0._guard_hooks import matches_non_readonly_shell_patterns
        from rule0.config import ProjectConfig, Rule0Config

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            cfg = ProjectConfig(
                rule0=Rule0Config(
                    mutating_release_patterns=(r"\brelease_tool\b", r"\bvalidate-release\b", r"AWS_PROFILE=prod"),
                    full_sweep_patterns=(r"\brelease_tool\b", r"\bvalidate-release\b", r"AWS_PROFILE=prod"),
                )
            )
            for readonly_cmd in (
                'rg -n "secrets\\.py|bundle" scripts/release_tool.py 2>/dev/null | head -n 120',
                'grep -n "validate-release" scripts/release_tool.py >/dev/null 2>&1',
                "git diff -- scripts/release_tool.py",
                "git log -n 5 -- scripts/release_tool.py",
                "cat scripts/release_tool.py | wc -l",
            ):
                is_mut, force_full, _ = classify_release_cmd(readonly_cmd, root, root, config=cfg)
                self.assertFalse(is_mut, readonly_cmd)
                self.assertFalse(force_full, readonly_cmd)
                self.assertFalse(
                    matches_non_readonly_shell_patterns(
                        readonly_cmd, cfg.rule0.mutating_release_patterns, cmd_worktree=root
                    ),
                    readonly_cmd,
                )

            for mutating_cmd in (
                "python scripts/release_tool.py publish",
                'rg -n "foo" scripts/release_tool.py && python scripts/release_tool.py publish',
                "echo $(python scripts/release_tool.py publish)",
                'rg -n "foo" scripts/release_tool.py > /tmp/out.txt',
                "cat scripts/release_tool.py>/tmp/out.txt",
                "/usr/bin/env python scripts/release_tool.py publish",
                "fd -x python scripts/release_tool.py publish",
                "rg --pre sh scripts/release_tool.py",
                "git -c diff.external=sh diff scripts/release_tool.py",
                "find . -name release_tool.py -exec rm {} +",
                "git diff --output=/tmp/d.patch scripts/release_tool.py",
                "X=$(release_tool)",
                "X=$(release_tool) rg foo bar.py",
                "AWS_PROFILE=prod ./scripts/push.sh",
                "GIT_EXTERNAL_DIFF=release_tool git diff",
                "cd $(release_tool)",
            ):
                is_mut, force_full, _ = classify_release_cmd(mutating_cmd, root, root, config=cfg)
                self.assertTrue(is_mut, mutating_cmd)
                self.assertTrue(force_full, mutating_cmd)

    def test_issue_382_diff_ast_http_timeout_nan_equality_and_nonatomic_state_write(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "src").mkdir()
            target = root / "src" / "worker.py"
            target.write_text("VALUE = 1\n", encoding="utf-8")
            subprocess.run(["git", "init", "-b", "main"], cwd=str(root), capture_output=True, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=str(root), capture_output=True, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=str(root), capture_output=True, check=True)
            subprocess.run(["git", "add", "."], cwd=str(root), capture_output=True, check=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=str(root), capture_output=True, check=True)

            # Bad additions should all trigger diff AST violations (including template_state / attempt_state)
            target.write_text(
                "import math\n"
                "import urllib.request\n"
                "from pathlib import Path\n"
                "def bad(x: float, cache_path: Path, template_state: Path, attempt_state: Path) -> bool:\n"
                "    urllib.request.urlopen('https://example.com')\n"
                "    cache_path.write_text('{}', encoding='utf-8')\n"
                "    template_state.write_text('{}', encoding='utf-8')\n"
                "    attempt_state.write_text('{}', encoding='utf-8')\n"
                "    return x == float('nan') or x != math.nan\n",
                encoding="utf-8",
            )
            viols = audit_diff_rule0_invariants(root, use_cache=False)
            self.assertTrue(any("[Diff HttpNoTimeout]" in v for v in viols), viols)
            non_atomic_viols = [v for v in viols if "[Diff NonAtomicStateWrite]" in v]
            self.assertEqual(len(non_atomic_viols), 3, non_atomic_viols)
            self.assertTrue(any("[Diff NanEquality]" in v for v in viols), viols)

            # Clean equivalents (positional timeout, non-state words like timestamp/statement/index.html, tmp write, math.isnan)
            target.write_text(
                "import math\n"
                "import urllib.request\n"
                "from pathlib import Path\n"
                "def good(x: float, out_dir: Path, statement_path: Path, timestamp: str) -> bool:\n"
                "    urllib.request.urlopen('https://example.com', None, 10)\n"
                "    (out_dir / f'report_{timestamp}.md').write_text('ok', encoding='utf-8')\n"
                "    statement_path.write_text('ok', encoding='utf-8')\n"
                "    (out_dir / 'index.html').write_text('<html/>', encoding='utf-8')\n"
                "    (out_dir / 'state.tmp').write_text('{}', encoding='utf-8')\n"
                "    return math.isnan(x)\n",
                encoding="utf-8",
            )
            clean_viols = audit_diff_rule0_invariants(root, use_cache=False)
            self.assertFalse(
                any(
                    tag in v
                    for v in clean_viols
                    for tag in ("[Diff HttpNoTimeout]", "[Diff NonAtomicStateWrite]", "[Diff NanEquality]")
                ),
                clean_viols,
            )

            # Clean equivalents (explicit timeout=, temp file write, math.isnan) should pass cleanly
            target.write_text(
                "import math\n"
                "import urllib.request\n"
                "from pathlib import Path\n"
                "TIMEOUT_SEC = 5.0\n"
                "def good(x: float, tmp_cache_path: Path) -> bool:\n"
                "    urllib.request.urlopen('https://example.com', timeout=TIMEOUT_SEC)\n"
                "    tmp_cache_path.write_text('{}', encoding='utf-8')\n"
                "    return math.isnan(x)\n",
                encoding="utf-8",
            )
            clean_viols = audit_diff_rule0_invariants(root, use_cache=False)
            self.assertEqual(clean_viols, [])

    def test_issue_385_custom_hook_divergence_advice_and_persisted_acceptance(self) -> None:
        from rule0.config import ConfigError, load_config
        from rule0.guard import build_adoption_advice

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / "scripts").mkdir()
            (root / ".agents" / "hooks.json").write_text(
                json.dumps(
                    {
                        "custom-guard": {
                            "PreToolUse": [{"matcher": "run_command", "hooks": [{"type": "command", "command": 'python "../scripts/local_hook.py"'}]}],
                            "Stop": [{"type": "command", "command": 'python "../scripts/local_hook.py"'}],
                        }
                    }
                ),
                encoding="utf-8",
            )
            (root / "scripts" / "local_hook.py").write_text(
                "def handle_hook_payload(payload):\n"
                "    if payload.get('hookEventName') == 'PreToolUse':\n"
                "        return {'decision': 'allow'}\n"
                "    if payload.get('hookEventName') == 'Stop':\n"
                "        return {'decision': 'stop'}\n"
                "    return {}\n",
                encoding="utf-8",
            )
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"rule0": {"scan_dirs": ["scripts"]}}),
                encoding="utf-8",
            )

            adv = build_adoption_advice(root)
            rec_ids = [r["id"] for r in adv["recommendations"]]
            self.assertIn("custom_hook_wrapper_divergence", rec_ids)
            self.assertEqual(adv["accepted_recommendation_count"], 0)

            # Persisting acceptance in rule0.accepted_advice suppresses repeated nagging
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "rule0": {
                            "scan_dirs": ["scripts"],
                            "accepted_advice": {
                                "custom_hook_wrapper_divergence": "Intentional legacy wrapper until plugin migration"
                            },
                        }
                    }
                ),
                encoding="utf-8",
            )
            adv_acc = build_adoption_advice(root)
            self.assertNotIn("custom_hook_wrapper_divergence", [r["id"] for r in adv_acc["recommendations"]])
            acc_ids = {r["id"]: r["accepted_reason"] for r in adv_acc["accepted_recommendations"]}
            self.assertEqual(
                acc_ids.get("custom_hook_wrapper_divergence"),
                "Intentional legacy wrapper until plugin migration",
            )

            # Empty rationale fails closed
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"rule0": {"accepted_advice": {"custom_hook_wrapper_divergence": "   "}}}),
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError):
                load_config(root)

    def test_hook_reports_more_than_ten_violations_and_combines_structural_and_diff(self) -> None:
        from rule0.guard import _format_hook_violation_list

        # 1. Helper shows up to 100 items in full and explicitly reports overflow count
        many = [f"[Diff MagicNumber] src/a.py:{idx} bare numeric literal `{idx + 10}`" for idx in range(1, 36)]
        rendered_35 = _format_hook_violation_list(many)
        self.assertIn("src/a.py:35", rendered_35)
        self.assertNotIn("more;", rendered_35)

        overflow = [f"[Diff MagicNumber] src/a.py:{idx}" for idx in range(1, 116)]
        rendered_115 = _format_hook_violation_list(overflow)
        self.assertIn("src/a.py:100", rendered_115)
        self.assertNotIn("src/a.py:101", rendered_115)
        self.assertIn("(+15 more; run 'rule0 guard --repo-root . --check --no-cache' to see all)", rendered_115)

        # 2. Stop hook reports BOTH structural and >10 diff violations in a single turn
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "rule0": {
                            "scan_dirs": ["src"],
                            "strict_src_dirs": ["src"],
                            "watch_paths": ["src"],
                            "check_broad_except": True,
                            "check_magic_numbers_in_diff": True,
                            "friction_telemetry": False,
                        }
                    }
                ),
                encoding="utf-8",
            )
            target = root / "src" / "watchdog.py"
            target.write_text("VALUE = 1\n", encoding="utf-8")
            subprocess.run(["git", "init", "-b", "main"], cwd=str(root), capture_output=True, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=str(root), capture_output=True, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=str(root), capture_output=True, check=True)
            subprocess.run(["git", "add", "."], cwd=str(root), capture_output=True, check=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=str(root), capture_output=True, check=True)

            # Add 1 structural violation (broad except) + 15 diff magic numbers in one edit
            magic_lines = "\n".join(f"    x_{i} = {100 + i}" for i in range(1, 16))
            target.write_text(
                "def run():\n"
                f"{magic_lines}\n"
                "    try:\n"
                "        return x_1\n"
                "    except Exception:\n"
                "        return 0\n",
                encoding="utf-8",
            )
            decision = handle_hook_payload(
                {"hookEventName": "Stop", "fullyIdle": True, "terminationReason": "NO_TOOL_CALL"},
                repo_root=root,
            )
            self.assertEqual(decision["decision"], "continue")
            reason = decision["reason"]
            self.assertIn("[Rule 0 AST Gate]", reason)
            self.assertIn("[Rule 0 Diff AST Gate]", reason)
            # All 15 magic numbers (including #15, well past the old [:10] cap) appear in one pass
            self.assertIn("`115`", reason)

    def test_baseline_report_warns_on_zero_files_scanned_with_unscanned_python_dirs(self) -> None:
        from contextlib import redirect_stdout
        import io

        from rule0.guard import build_adoption_advice, build_brownfield_baseline_report, main as guard_main

        # Flat-package layout (e.g. httpx/) with auxiliary tests/ dir
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "httpx").mkdir()
            (root / "httpx" / "__init__.py").write_text("", encoding="utf-8")
            (root / "httpx" / "client.py").write_text("X = 1\n", encoding="utf-8")
            (root / "tests").mkdir()
            (root / "tests" / "test_client.py").write_text("def test_ok(): pass\n", encoding="utf-8")

            report = build_brownfield_baseline_report(root)
            self.assertEqual(report["total_files_scanned"], 0)
            self.assertEqual(report["configured_scan_dirs"], ["src", "scripts"])
            self.assertEqual(report["suggested_scan_dirs"], ["httpx"])
            self.assertTrue(report["warnings"])
            self.assertIn("httpx", report["warnings"][0])

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = guard_main(["--repo-root", str(root), "--baseline-report"])
            self.assertEqual(rc, 0)
            self.assertIn("WARNING:", buf.getvalue())
            self.assertIn('Suggested scan_dirs: ["httpx"]', buf.getvalue())

            advice = build_adoption_advice(root)
            rec = next((r for r in advice["recommendations"] if r["id"] == "configure_scan_dirs"), None)
            self.assertIsNotNone(rec, advice)
            self.assertEqual(rec["suggested_scan_dirs"], ["httpx"])

        # Root-script layout (e.g. nanoGPT train.py)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "train.py").write_text("EPOCHS = 1\n", encoding="utf-8")
            (root / "config").mkdir()
            (root / "config" / "default.py").write_text("LR = 0.01\n", encoding="utf-8")

            report = build_brownfield_baseline_report(root)
            self.assertEqual(report["total_files_scanned"], 0)
            self.assertEqual(report["suggested_scan_dirs"], [".", "config"])
            self.assertTrue(report["warnings"])

    def test_private_import_ignores_type_checking_and_respects_allow_intra_package_toggle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / "src" / "mypkg").mkdir(parents=True)
            (root / "src" / "otherpkg").mkdir(parents=True)
            (root / "src" / "mypkg" / "__init__.py").write_text("", encoding="utf-8")
            (root / "src" / "mypkg" / "helpers.py").write_text("_priv = 1\n", encoding="utf-8")
            (root / "src" / "otherpkg" / "__init__.py").write_text("", encoding="utf-8")
            (root / "src" / "otherpkg" / "mod.py").write_text("_secret = 2\n", encoding="utf-8")
            (root / "src" / "mypkg" / "consumer.py").write_text(
                "import typing\n"
                "from typing import TYPE_CHECKING\n"
                "if TYPE_CHECKING:\n"
                "    from hashlib import _Hash\n"
                "if typing.TYPE_CHECKING:\n"
                "    from pathlib import _Accessor\n"
                "else:\n"
                "    from otherpkg.mod import _else_secret\n"
                "from .helpers import _priv\n"
                "from mypkg.helpers import _priv_abs\n"
                "from otherpkg.mod import _secret\n",
                encoding="utf-8",
            )

            # Default (false): skips TYPE_CHECKING bodies, still flags else:, intra-pkg, and cross-pkg
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]}}),
                encoding="utf-8",
            )
            viols_default = [v for v in audit_repo_rule0_invariants(root, use_cache=False) if "[PrivateImport]" in v]
            joined_def = "\n".join(viols_default)
            self.assertNotIn("_Hash", joined_def)
            self.assertNotIn("_Accessor", joined_def)
            self.assertIn("_else_secret", joined_def)
            self.assertIn("_priv", joined_def)
            self.assertIn("_priv_abs", joined_def)
            self.assertIn("_secret", joined_def)

            # Opt-in allow_intra_package_private_imports: true allows .helpers and mypkg.helpers,
            # while still flagging else: and cross-package otherpkg.mod
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["src"],
                            "strict_src_dirs": ["src"],
                            "allow_intra_package_private_imports": True,
                        },
                    }
                ),
                encoding="utf-8",
            )
            viols_allow = [v for v in audit_repo_rule0_invariants(root, use_cache=False) if "[PrivateImport]" in v]
            joined_allow = "\n".join(viols_allow)
            self.assertNotIn("_Hash", joined_allow)
            self.assertNotIn("_Accessor", joined_allow)
            self.assertNotIn("from .helpers import _priv", joined_allow)
            self.assertNotIn("from mypkg.helpers import _priv_abs", joined_allow)
            self.assertIn("_else_secret", joined_allow)
            self.assertIn("_secret", joined_allow)

    def test_guard_scoped_ledger_split_audit_and_schema_drift_profiles_a_and_b(self) -> None:
        require_sdid(self)
        from rule0.config import ConfigError, LedgerConfig, ProjectConfig, Rule0Config
        from sdid.split_audit import compute_split_audit_sha256

        def _clean_sa() -> dict:
            blk = {
                "schema_version": "1.0",
                "zero_leakage_verified": True,
                "hash_algorithm": "sha256",
                "train_count": 60,
                "eval_count": 15,
                "train_groups": ["site_1"],
                "eval_groups": ["site_2"],
                "train_split_manifest_sha256": "aaa",
                "eval_split_manifest_sha256": "bbb",
                "content_hash_overlaps": 0,
                "group_overlaps": 0,
                "perceptual_overlaps": 0,
                "issues": [],
            }
            blk["audit_sha256"] = compute_split_audit_sha256(blk)
            return blk

        # Profile A: single-package (src/ + scripts/) with mixed ML + non-ML ledger
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / "scripts").mkdir()
            (root / "experiments").mkdir()
            (root / "src" / "app.py").write_text("X = 1\n", encoding="utf-8")
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src", "scripts"], "strict_src_dirs": ["src"]},
                        "ledger": {
                            "require_split_audit_for_promoted": True,
                            "split_audit_exempt_phases": ["physics_sim"],
                            "split_audit_exempt_run_kinds": ["system_bench"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            ledger = root / "experiments" / "ledger.jsonl"
            ledger.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "run_id": "ml-promo",
                                "status": "promoted",
                                "phase": "ml_eval",
                                "run_kind": "ml_eval",
                                "split_audit": _clean_sa(),
                            }
                        ),
                        json.dumps(
                            {
                                "run_id": "sim-promo",
                                "status": "promoted",
                                "phase": "physics_sim",
                                "run_kind": "sim",
                            }
                        ),
                        json.dumps(
                            {
                                "run_id": "latency-promo",
                                "status": "promoted",
                                "phase": "bench",
                                "run_kind": "system_bench",
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            self.assertEqual(audit_repo_rule0_invariants(root, use_cache=False), [])

            # Adding an in-scope ML promoted row missing split_audit fails closed
            with ledger.open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps({"run_id": "ml-missing", "status": "promoted", "phase": "ml_eval"}) + "\n"
                )
            viols = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertEqual(len(viols), 1, viols)
            self.assertIn("[LedgerSplitAuditMissing]", viols[0])
            self.assertIn("ml-missing", viols[0])

            # Programmatic overlapping config fails closed via [LedgerAuditFailClosed]
            bad_cfg = ProjectConfig(
                rule0=Rule0Config(scan_dirs=("src",), strict_src_dirs=("src",)),
                ledger=LedgerConfig(
                    require_split_audit_for_promoted=True,
                    split_audit_required_phases=("ml_eval",),
                    split_audit_exempt_phases=("ml_eval",),
                ),
            )
            bad_viols = audit_repo_rule0_invariants(root, config=bad_cfg, use_cache=False)
            self.assertTrue(any("[LedgerAuditFailClosed]" in v for v in bad_viols), bad_viols)

            # Config file with contradictory overlap fails closed with ConfigError
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "ledger": {
                            "require_split_audit_for_promoted": True,
                            "split_audit_required_run_kinds": ["ml_eval"],
                            "split_audit_exempt_run_kinds": ["ml_eval"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises((ConfigError, ValueError)):
                audit_repo_rule0_invariants(root, use_cache=False)

        # Profile B: monorepo (backend/ + frontend/) with spec.ledger_paths glob + outcome schema drift
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / "backend").mkdir()
            (root / "frontend" / "src").mkdir(parents=True)
            (root / "backend" / "evals").mkdir()
            (root / "backend" / "svc.py").write_text("OK = True\n", encoding="utf-8")
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["backend"], "strict_src_dirs": ["backend"]},
                        "spec": {"ledger_paths": ["backend/evals/*.jsonl"]},
                        "ledger": {
                            "require_split_audit_for_promoted": True,
                            "split_audit_required_run_kinds": ["ml_eval"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            mono_ledger = root / "backend" / "evals" / "mixed.jsonl"
            mono_ledger.write_text(
                "\n".join(
                    [
                        json.dumps({"run_id": "sys-promo", "status": "promoted", "run_kind": "system_bench"}),
                        json.dumps({"run_id": "legacy-outcome-drift", "outcome": "promoted", "run_kind": "ml_eval"}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            viols_b = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertEqual(len(viols_b), 1, viols_b)
            self.assertIn("[LedgerSchemaDrift]", viols_b[0])
            self.assertIn("legacy-outcome-drift", viols_b[0])

    def test_stop_hook_continuation_short_circuit_and_fail_closed_errors(self) -> None:
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            art_dir = root / "_artifacts"
            art_dir.mkdir()
            _init_git_repo(root)
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"scan_dirs": ["src"], "watch_paths": ["src"]}}),
                encoding="utf-8",
            )
            (root / "src" / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
            _git_commit_all(root, "initial")
            (root / "src" / "app.py").write_text("VALUE = 2\n", encoding="utf-8")

            base_payload = {
                "hookEventName": "Stop",
                "fullyIdle": True,
                "terminationReason": "NO_TOOL_CALL",
                "conversationId": "conv-63",
                "workspacePaths": [str(root)],
                "artifactDirectoryPath": str(art_dir),
            }

            # 1. continuationActive=True must short-circuit BEFORE audit_repo_rule0_invariants
            with patch("rule0.guard.audit_repo_rule0_invariants", side_effect=AssertionError("must not run")) as m_audit:
                res = handle_hook_payload({**base_payload, "continuationActive": True})
            self.assertEqual(res, {"decision": "stop"})
            m_audit.assert_not_called()

            # 2. RuntimeError from audit_diff_rule0_invariants fails closed with valid JSON
            with patch("rule0.guard.audit_diff_rule0_invariants", side_effect=RuntimeError("git diff exploded")):
                res_err = handle_hook_payload(base_payload)
            self.assertEqual(res_err["decision"], "continue")
            self.assertIn("[Rule 0 Diff Fail-Closed]", res_err["reason"])
            self.assertIn("git diff exploded", res_err["reason"])

            # 3. Corrupt (non-UTF-8) stamp file must not crash and must fail closed (trigger continue nudge)
            stamp_file = art_dir / "rule0_audited_diff.sha256"
            stamp_file.write_bytes(b"\xff\xfe\x80\x81")
            res_corrupt = handle_hook_payload(base_payload)
            self.assertEqual(res_corrupt["decision"], "continue")
            self.assertIn("Rule 0 Cold Diff Audit", res_corrupt["reason"])

            # 4. OSError reading stamp file must not crash and must fail closed
            orig_read_text = Path.read_text

            def _boom_read(self_path: Path, *args: object, **kwargs: object) -> str:
                if self_path.name == "rule0_audited_diff.sha256":
                    raise OSError("permission denied")
                return orig_read_text(self_path, *args, **kwargs)  # type: ignore[arg-type]

            with patch.object(Path, "read_text", _boom_read):
                res_oserr = handle_hook_payload(base_payload)
            self.assertEqual(res_oserr["decision"], "continue")
            self.assertIn("Rule 0 Cold Diff Audit", res_oserr["reason"])

    def test_baseline_report_skipped_dirs_and_non_waiving_noqa_hint(self) -> None:
        from contextlib import redirect_stdout
        import io

        from rule0.guard import main as guard_main

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"scan_dirs": ["."], "strict_src_dirs": ["."]}}),
                encoding="utf-8",
            )
            (root / "app.py").write_text(
                "def run():\n"
                "    try:\n"
                "        return 1\n"
                "    except Exception:  # noqa: PIE-786\n"
                "        pass\n",
                encoding="utf-8",
            )
            # Skipped dirs WITH .py files (nested and direct)
            (root / "data" / "ds1").mkdir(parents=True)
            (root / "data" / "ds2").mkdir(parents=True)
            (root / "data" / "ds1" / "prepare.py").write_text("X = 1\n", encoding="utf-8")
            (root / "data" / "ds2" / "prepare.py").write_text("Y = 2\n", encoding="utf-8")
            (root / "data" / "ds2" / "notes.txt").write_text("ignore\n", encoding="utf-8")
            # Skipped dirs WITHOUT .py files (empty and non-Python) must NOT be listed
            (root / "build").mkdir()
            (root / "dist").mkdir()
            (root / "dist" / "bundle.js").write_text("console.log(1);\n", encoding="utf-8")

            report = build_brownfield_baseline_report(root)
            self.assertEqual(report["skipped_dirs"], {"data": 2})
            # # noqa: must NOT waive violations
            self.assertEqual(report["counts_by_category"]["broad_except"], 1)
            self.assertEqual(report["dirty_file_count"], 1)
            self.assertEqual(report["noqa_flagged_lines"], ["app.py:4"])
            self.assertEqual(len(report["migration_hints"]), 1)
            self.assertIn("does NOT waive `# noqa:`", report["migration_hints"][0])
            self.assertIn("# rule0-ok:", report["migration_hints"][0])

            # Text output surfaces skipped dirs and migration hint
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = guard_main(["--repo-root", str(root), "--baseline-report"])
            self.assertEqual(rc, 0)
            out = buf.getvalue()
            self.assertIn('Skipped directories (with .py files): {"data": 2}', out)
            self.assertIn("HINT:", out)
            self.assertIn("# noqa:", out)

            # JSON output exposes structured fields
            jbuf = io.StringIO()
            with redirect_stdout(jbuf):
                rc_json = guard_main(["--repo-root", str(root), "--baseline-report", "--json"])
            self.assertEqual(rc_json, 0)
            jdoc = json.loads(jbuf.getvalue())
            self.assertEqual(jdoc["skipped_dirs"], {"data": 2})
            self.assertEqual(jdoc["noqa_flagged_lines"], ["app.py:4"])
            self.assertEqual(jdoc["counts_by_category"]["broad_except"], 1)

    def test_baseline_report_skipped_dirs_prunes_infra_and_virtualenvs_profiles_a_and_b(self) -> None:
        from unittest import mock
        import os

        # Profile A: single-package / root scan_dirs with noisy virtualenv, cache, and build trees
        with tempfile.TemporaryDirectory() as td:
            root_a = Path(td).resolve() / "profile_a"
            (root_a / ".agents").mkdir(parents=True)
            (root_a / "src").mkdir()
            (root_a / "src" / "main.py").write_text("X = 1\n", encoding="utf-8")
            (root_a / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["."],
                            "strict_src_dirs": ["src"],
                            "skip_dirs": [
                                ".git",
                                "__pycache__",
                                "node_modules",
                                ".venv",
                                "venv",
                                ".local_env",
                                ".pytest_cache",
                                ".mypy_cache",
                                "build",
                                "dist",
                                "data",
                                "experiments",
                                "models",
                            ],
                        },
                    }
                ),
                encoding="utf-8",
            )
            noisy_py_files = (
                ".venv/lib/python3.12/site-packages/pkg.py",
                "venv/lib/python3.12/site-packages/pkg2.py",
                ".local_env/venv/lib/site-packages/pkg3.py",
                "node_modules/tool/helper.py",
                "build/lib/gen.py",
                "dist/out.py",
                "__pycache__/cached.py",
                ".git/hooks/hook.py",
                ".pytest_cache/p.py",
                ".mypy_cache/m.py",
                "experiments/.venv/lib/site-packages/nested_dep.py",
                "experiments/__pycache__/nested_cache.py",
            )
            for rel_py in noisy_py_files:
                fp = root_a / rel_py
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text("NOISE = 1\n", encoding="utf-8")

            for rel_content in ("data/prepare.py", "experiments/run_eval.py", "models/arch.py"):
                fp = root_a / rel_content
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text("CONTENT = 1\n", encoding="utf-8")

            walked_dirs: list[str] = []
            real_walk = os.walk

            def _spy_walk(top: object, *args: object, **kwargs: object):  # type: ignore[no-untyped-def]
                for dirpath, dirnames, filenames in real_walk(top, *args, **kwargs):  # type: ignore[arg-type]
                    walked_dirs.append(Path(dirpath).as_posix())
                    yield dirpath, dirnames, filenames

            with mock.patch("os.walk", side_effect=_spy_walk):
                report_a = build_brownfield_baseline_report(root_a)

            self.assertEqual(report_a["skipped_dirs"], {"data": 1, "experiments": 1, "models": 1})
            self.assertFalse(any("site-packages" in d for d in walked_dirs), walked_dirs)

            # Profile B: monorepo (`backend` + `frontend`) with nested backend/.venv and frontend/node_modules
            root_b = Path(td).resolve() / "profile_b"
            (root_b / ".agents").mkdir(parents=True)
            (root_b / "backend" / "app").mkdir(parents=True)
            (root_b / "frontend" / "src").mkdir(parents=True)
            (root_b / "backend" / "app" / "api.py").write_text("OK = True\n", encoding="utf-8")
            (root_b / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["backend", "frontend"],
                            "strict_src_dirs": ["backend/app"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            for rel_noise in (
                "backend/.venv/lib/python3.12/site-packages/dep.py",
                "backend/build/gen.py",
                "frontend/node_modules/pkg/script.py",
                "frontend/dist/bundle.py",
            ):
                fp = root_b / rel_noise
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text("NOISE = 1\n", encoding="utf-8")
            (root_b / "backend" / "data").mkdir(parents=True)
            (root_b / "backend" / "data" / "seed.py").write_text("SEED = 1\n", encoding="utf-8")

            walked_b: list[str] = []

            def _spy_walk_b(top: object, *args: object, **kwargs: object):  # type: ignore[no-untyped-def]
                for dirpath, dirnames, filenames in real_walk(top, *args, **kwargs):  # type: ignore[arg-type]
                    walked_b.append(Path(dirpath).as_posix())
                    yield dirpath, dirnames, filenames

            with mock.patch("os.walk", side_effect=_spy_walk_b):
                report_b = build_brownfield_baseline_report(root_b)

            self.assertEqual(report_b["skipped_dirs"], {"backend/data": 1})
            self.assertFalse(any("site-packages" in d for d in walked_b), walked_b)

    def test_check_dockerignore_airgap_negations_and_parent_exclusions(self) -> None:
        from rule0.guard import _check_dockerignore_airgap

        prefixes = (".rule0/", ".agents/", "docs/agents/")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "Dockerfile").write_text("FROM python:3.12-slim\n", encoding="utf-8")
            di = root / ".dockerignore"

            # 1. Parent directory exclusions (docs/, docs/**, docs/*, **/docs, allowlist *) cover docs/agents/
            passing_contents = (
                ".rule0/\n.agents/\ndocs/\n",
                ".rule0\n.agents\ndocs/**\n",
                ".rule0\n.agents\ndocs/*\n",
                ".rule0\n.agents\n**/docs\n",
                ".rule0\n.agents\ndocs/\n!docs/public/\n!docs/openapi.json\n",
                "*\n!src/**\n!pyproject.toml\n",
                ".rule0\n.agents\ndocs/\n!docs/*\ndocs/agents/\n",
            )
            for idx, content in enumerate(passing_contents):
                with self.subTest(passing_case=idx):
                    di.write_text(content, encoding="utf-8")
                    self.assertEqual(_check_dockerignore_airgap(root, prefixes), [], content)

            # 2. `!` negation re-inclusions fail closed for exact, glob, subpath, parent, and root negations
            failing_cases = (
                ("neg_exact_agents", ".rule0\n.agents\ndocs/agents\n!.agents\n", "'.agents'"),
                ("neg_star_agents", ".rule0\n.agents\ndocs/agents\n!.agents/*\n", "'.agents'"),
                ("neg_globstar_agents", ".rule0\n.agents\ndocs/agents\n!.agents/**\n", "'.agents'"),
                ("neg_file_under_agents", ".rule0\n.agents\ndocs/agents\n!.agents/rule0.json\n", "'.agents'"),
                ("neg_unanchored_rule0_json", ".rule0\n.agents\ndocs/agents\n!**/rule0.json\n", "'.agents'"),
                ("neg_parent_docs", ".rule0\n.agents\ndocs/\n!docs/\n", "'docs/agents'"),
                ("neg_parent_docs_star", ".rule0\n.agents\ndocs/\n!docs/*\n", "'docs/agents'"),
                ("neg_docs_agents_subfile", ".rule0\n.agents\ndocs/\n!docs/agents/DOMAIN_PROBES.md\n", "'docs/agents'"),
                ("neg_dot_root", ".rule0\n.agents\ndocs/agents\n!.\n", "'.rule0'"),
                ("neg_star_root", "*\n!*\n", "'.agents'"),
                ("prefix_substring_not_parent", ".rule0\n.agents\ndoc/\n", "'docs/agents'"),
            )
            for label, content, expected_tok in failing_cases:
                with self.subTest(failing_case=label):
                    di.write_text(content, encoding="utf-8")
                    viols = _check_dockerignore_airgap(root, prefixes)
                    self.assertTrue(
                        any("[DockerignoreAirgap]" in v and expected_tok in v for v in viols),
                        f"{label}: {viols}",
                    )

    def test_corrupt_ast_cache_turn_baseline_and_transcript_log_stderr_and_fail_closed(self) -> None:
        from contextlib import redirect_stderr
        from rule0._guard_assets import transcript_is_read_only

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            art_dir = root / "_artifacts"
            art_dir.mkdir()
            _init_git_repo(root)
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"], "watch_paths": ["src"]},
                    }
                ),
                encoding="utf-8",
            )
            (root / "src" / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
            _git_commit_all(root, "init")

            # 1. Corrupt AST cache logs warning to stderr, performs cold scan, and heals cache
            cache_path = root / ".git" / "rule0_ast_cache.json"
            cache_path.write_text("{corrupt-json", encoding="utf-8")
            err_cache = io.StringIO()
            with redirect_stderr(err_cache):
                self.assertEqual(audit_repo_rule0_invariants(root, use_cache=True), [])
            self.assertIn("WARNING: ignoring unreadable/corrupt AST cache", err_cache.getvalue())
            healed_cache = json.loads(cache_path.read_text(encoding="utf-8"))
            self.assertIn("src/app.py", healed_cache["files"])

            # 2. Malformed transcript JSONL line returns False (never bypasses Stop as read-only)
            bad_transcript = art_dir / "bad_transcript.jsonl"
            bad_transcript.write_text('{"event":"ok"}\nnot-valid-json\n', encoding="utf-8")
            err_tr = io.StringIO()
            with redirect_stderr(err_tr):
                self.assertFalse(transcript_is_read_only(str(bad_transcript)))
            self.assertIn("WARNING: malformed transcript JSONL line", err_tr.getvalue())

            # 3. Corrupt turn baseline fails closed on Stop (runs audit) and heals on PreInvocation
            (root / "src" / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
            baseline_file = art_dir / "scratch" / "rule0_turn_baseline.json"
            baseline_file.parent.mkdir(parents=True, exist_ok=True)
            baseline_file.write_text("{corrupt-baseline", encoding="utf-8")

            err_stop = io.StringIO()
            with redirect_stderr(err_stop):
                stop_res = handle_hook_payload(
                    {
                        "hookEventName": "Stop",
                        "fullyIdle": True,
                        "terminationReason": "NO_TOOL_CALL",
                        "conversationId": "conv-corrupt",
                        "workspacePaths": [str(root)],
                        "artifactDirectoryPath": str(art_dir),
                        "transcriptPath": str(bad_transcript),
                    }
                )
            self.assertEqual(stop_res["decision"], "continue")
            self.assertIn("WARNING: ignoring unreadable/corrupt turn baseline", err_stop.getvalue())

            err_pre = io.StringIO()
            with redirect_stderr(err_pre):
                handle_hook_payload(
                    {
                        "hookEventName": "PreInvocation",
                        "invocationNum": 0,
                        "conversationId": "conv-corrupt",
                        "workspacePaths": [str(root)],
                        "artifactDirectoryPath": str(art_dir),
                    }
                )
            self.assertIn("WARNING: resetting corrupt turn baseline", err_pre.getvalue())
            healed_base = json.loads(baseline_file.read_text(encoding="utf-8"))
            self.assertIn("conv-corrupt", healed_base)

    def test_enforce_polyglot_roots_wired_into_guard_check(self) -> None:
        require_sdid(self)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / "src" / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
            (root / "rust" / "src").mkdir(parents=True)
            (root / "rust" / "Cargo.toml").write_text('[package]\nname = "demo"\n', encoding="utf-8")
            (root / "rust" / "src" / "lib.rs").write_text("pub fn answer() -> i32 { 42 }\n", encoding="utf-8")
            (root / "spec" / "architecture").mkdir(parents=True)
            graph_path = root / "spec" / "architecture" / "system_graph.json"
            core_node = {
                "id": "core",
                "name": "Core",
                "tier": "core",
                "purpose": "Core Python modules.",
                "depends_on": [],
                "forbidden_deps": [],
                "capabilities": [],
                "module_globs": ["src/**"],
            }
            graph_path.write_text(
                json.dumps({"schema_version": "1.0", "nodes": [core_node]}),
                encoding="utf-8",
            )
            cfg_path = root / ".agents" / "rule0.json"

            # Default enforce_polyglot_roots=False ignores unmapped rust/
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
                        "spec": {"spec_dir": "spec", "enforce_polyglot_roots": False},
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(audit_repo_rule0_invariants(root, use_cache=False), [])

            # Enabling enforce_polyglot_roots=True surfaces [SpecUnmappedSourceRoot] in guard.py --check
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
                        "spec": {"spec_dir": "spec", "enforce_polyglot_roots": True},
                    }
                ),
                encoding="utf-8",
            )
            viols = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(
                any("[SpecUnmappedSourceRoot]" in v and "rust/" in v for v in viols),
                msg=f"Expected [SpecUnmappedSourceRoot] for rust/, got: {viols}",
            )

            # Mapping rust/** in system_graph.json clears the violation
            native_node = {
                "id": "native",
                "name": "Native",
                "tier": "core",
                "purpose": "Native Rust modules.",
                "depends_on": [],
                "forbidden_deps": [],
                "capabilities": [],
                "module_globs": ["rust/**"],
            }
            graph_path.write_text(
                json.dumps({"schema_version": "1.0", "nodes": [core_node, native_node]}),
                encoding="utf-8",
            )
            self.assertEqual(audit_repo_rule0_invariants(root, use_cache=False), [])

    def test_new_module_spec_touch_accepts_pending_dir_default_and_custom(self) -> None:
        require_sdid(self)
        # 1. Profile A with default spec/pending/
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / "spec" / "architecture").mkdir(parents=True)
            (root / "spec" / "pending").mkdir(parents=True)
            (root / "src" / "existing.py").write_text("X = 1\n", encoding="utf-8")
            graph_file = root / "spec" / "architecture" / "system_graph.json"
            graph_file.write_text('{"nodes": []}\n', encoding="utf-8")
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
                        "spec": {"spec_dir": "spec", "require_spec_touch_on_new_module": True},
                    }
                ),
                encoding="utf-8",
            )
            _git_commit_all(root, "init")

            # New module + pending fragment ONLY (no system_graph.json) still fails closed
            (root / "src" / "feature.py").write_text("F = 1\n", encoding="utf-8")
            (root / "spec" / "pending" / "feat-1.md").write_text("---\nid: feat-1\n---\n", encoding="utf-8")
            v_no_graph = audit_diff_rule0_invariants(root, base_ref="HEAD")
            self.assertTrue(
                any("[Diff SpecDrift]" in v and "system_graph.json" in v for v in v_no_graph),
                msg=f"Expected missing system_graph.json failure, got: {v_no_graph}",
            )

            # Adding system_graph.json alongside spec/pending/<slug>.md passes!
            graph_file.write_text('{"nodes": [{"id": "FEAT"}]}\n', encoding="utf-8")
            self.assertEqual(audit_diff_rule0_invariants(root, base_ref="HEAD"), [])

        # 2. Profile B with custom pending_dir OUTSIDE spec_dir
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            (root / ".agents").mkdir()
            (root / "backend" / "app").mkdir(parents=True)
            (root / "docs" / "spec" / "architecture").mkdir(parents=True)
            (root / "pending_fragments").mkdir(parents=True)
            (root / "backend" / "app" / "main.py").write_text("APP = 1\n", encoding="utf-8")
            graph_file = root / "docs" / "spec" / "architecture" / "system_graph.json"
            graph_file.write_text('{"nodes": []}\n', encoding="utf-8")
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["backend/app"], "strict_src_dirs": ["backend/app"]},
                        "spec": {
                            "spec_dir": "docs/spec",
                            "pending_dir": "pending_fragments",
                            "require_spec_touch_on_new_module": True,
                        },
                    }
                ),
                encoding="utf-8",
            )
            _git_commit_all(root, "init custom pending_dir")

            (root / "backend" / "app" / "payments.py").write_text("PAY = 1\n", encoding="utf-8")
            graph_file.write_text('{"nodes": [{"id": "PAY"}]}\n', encoding="utf-8")
            # Without pending fragment -> fails closed
            v_miss = audit_diff_rule0_invariants(root, base_ref="HEAD")
            self.assertTrue(
                any("[Diff SpecDrift]" in v and "pending_fragments/" in v for v in v_miss),
                msg=f"Expected pending_fragments/ in error message, got: {v_miss}",
            )
            # With custom pending_dir fragment -> passes!
            (root / "pending_fragments" / "pay-pr.md").write_text("---\nid: pay-pr\n---\n", encoding="utf-8")
            self.assertEqual(audit_diff_rule0_invariants(root, base_ref="HEAD"), [])

    def test_new_module_spec_touch_allows_existing_wildcard_private_helper_profiles_a_and_b(self) -> None:
        require_sdid(self)
        # Profile A: single-package (src/ + scripts/) with existing src/_*.py wildcard in system_graph.json
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / "scripts").mkdir()
            (root / "spec" / "architecture").mkdir(parents=True)
            (root / "spec" / "capabilities").mkdir(parents=True)
            (root / "src" / "existing.py").write_text("X = 1\n", encoding="utf-8")
            graph_file = root / "spec" / "architecture" / "system_graph.json"
            graph_file.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "nodes": [
                            {
                                "id": "core",
                                "module_globs": ["src/existing.py", "src/_helper_*.py"],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src", "scripts"], "strict_src_dirs": ["src"]},
                        "spec": {
                            "spec_dir": "spec",
                            "enforce_unique_module_ownership": True,
                            "require_spec_touch_on_new_module": True,
                        },
                    }
                ),
                encoding="utf-8",
            )
            _git_commit_all(root, "init profile a wildcard")

            # 1. Matched private helper passes both untracked and --staged without dummy system_graph.json edit
            priv_helper = root / "src" / "_helper_parse.py"
            priv_helper.write_text("HP = 1\n", encoding="utf-8")
            self.assertEqual(audit_diff_rule0_invariants(root, base_ref="HEAD"), [])
            subprocess.run(["git", "-C", str(root), "add", "src/_helper_parse.py"], check=True, capture_output=True)
            self.assertEqual(audit_diff_rule0_invariants(root, staged=True), [])

            # 2. Unmapped private helper src/_orphan.py still fails closed
            orphan = root / "src" / "_orphan.py"
            orphan.write_text("ORPH = 1\n", encoding="utf-8")
            v_orphan = audit_diff_rule0_invariants(root, base_ref="HEAD")
            self.assertTrue(
                any("[Diff SpecDrift]" in v and "src/_orphan.py" in v for v in v_orphan),
                v_orphan,
            )
            self.assertFalse(any("_helper_parse.py" in v for v in v_orphan), v_orphan)

            # 3. Adding src/_*.py in the SAME diff as src/_orphan.py without a spec-layer touch still fails closed
            graph_file.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "nodes": [{"id": "core", "module_globs": ["src/**"]}],
                    }
                ),
                encoding="utf-8",
            )
            v_sneaky = audit_diff_rule0_invariants(root, base_ref="HEAD")
            self.assertTrue(
                any("[Diff SpecDrift]" in v and "src/_orphan.py" in v and "capabilities/" in v for v in v_sneaky),
                v_sneaky,
            )
            orphan.unlink()
            _git_commit_all(root, "commit broad src/** wildcard")

            # 4. Even under an existing broad `src/**` wildcard, new public module & dunder __main__.py fail closed,
            #    while a new private src/_helper.py passes without dummy system_graph.json edit!
            (root / "src" / "_helper.py").write_text("H = 1\n", encoding="utf-8")
            self.assertEqual(audit_diff_rule0_invariants(root, base_ref="HEAD"), [])

            pub_feat = root / "src" / "feature.py"
            pub_feat.write_text("F = 1\n", encoding="utf-8")
            v_pub = audit_diff_rule0_invariants(root, base_ref="HEAD")
            self.assertTrue(
                any("[Diff SpecDrift]" in v and "src/feature.py" in v and "system_graph.json" in v for v in v_pub),
                v_pub,
            )
            self.assertFalse(any("src/_helper.py" in v for v in v_pub), v_pub)
            pub_feat.unlink()

            dunder_main = root / "src" / "__main__.py"
            dunder_main.write_text("M = 1\n", encoding="utf-8")
            v_dunder = audit_diff_rule0_invariants(root, base_ref="HEAD")
            self.assertTrue(any("[Diff SpecDrift]" in v and "src/__main__.py" in v for v in v_dunder), v_dunder)

        # Profile B: monorepo (backend/ + frontend/) with TypeScript source_extensions & custom spec_dir
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_git_repo(root)
            (root / ".agents").mkdir()
            (root / "backend" / "app").mkdir(parents=True)
            (root / "frontend" / "src").mkdir(parents=True)
            (root / "docs" / "spec" / "architecture").mkdir(parents=True)
            (root / "frontend" / "src" / "index.ts").write_text("export const ok = 1;\n", encoding="utf-8")
            (root / "docs" / "spec" / "architecture" / "system_graph.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "nodes": [{"id": "ui", "module_globs": ["frontend/src/index.ts", "frontend/src/_*.ts"]}],
                    }
                ),
                encoding="utf-8",
            )
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["backend/app", "frontend/src"], "strict_src_dirs": ["frontend/src"]},
                        "spec": {
                            "spec_dir": "docs/spec",
                            "source_extensions": [".py", ".ts"],
                            "require_spec_touch_on_new_module": True,
                        },
                    }
                ),
                encoding="utf-8",
            )
            _git_commit_all(root, "init profile b wildcard")
            base_sha = subprocess.run(
                ["git", "-C", str(root), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()

            (root / "frontend" / "src" / "_dom_helper.ts").write_text("export const h = 1;\n", encoding="utf-8")
            _git_commit_all(root, "split private ts helper")
            self.assertEqual(audit_diff_rule0_invariants(root, base_ref=base_sha), [])

            (root / "frontend" / "src" / "widget.ts").write_text("export const w = 1;\n", encoding="utf-8")
            v_ts_pub = audit_diff_rule0_invariants(root, base_ref=base_sha)
            self.assertTrue(any("[Diff SpecDrift]" in v and "frontend/src/widget.ts" in v for v in v_ts_pub), v_ts_pub)

    def test_advise_leaf_spec_doc_bloat_opt_in_advisory_without_check_failure(self) -> None:
        require_sdid(self)
        from sdid.rule0_plugin import advise_leaf_spec_doc_bloat

        # Profile A (`spec/`) & Profile B (`docs/spec/`): advisory only on `--advise`, zero `--check` failure
        for spec_rel, strict_dir in (("spec", "src"), ("docs/spec", "backend/app")):
            with self.subTest(spec_dir=spec_rel), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                _init_git_repo(root)
                (root / ".agents").mkdir()
                (root / strict_dir).mkdir(parents=True)
                (root / strict_dir / "app.py").write_text("OK = 1\n", encoding="utf-8")
                for sub in ("capabilities", "decisions", "contracts"):
                    (root / spec_rel / sub).mkdir(parents=True)
                (root / ".agents" / "rule0.json").write_text(
                    json.dumps(
                        {
                            "schema_version": "1.0",
                            "rule0": {"scan_dirs": [strict_dir], "strict_src_dirs": [strict_dir]},
                            "spec": {"spec_dir": spec_rel},
                        }
                    ),
                    encoding="utf-8",
                )

                # Normal leaf docs (including exact 16,384-byte boundary) stay completely silent
                cap_file = root / spec_rel / "capabilities" / "CAP-001.md"
                dec_file = root / spec_rel / "decisions" / "DEC-001.md"
                con_file = root / spec_rel / "contracts" / "CONTRACT-001.md"
                cap_file.write_text("a" * 16384, encoding="utf-8")
                dec_file.write_text("# DEC-001\nCrisp ADR.\n", encoding="utf-8")
                con_file.write_text("# CONTRACT-001\nCrisp contract.\n", encoding="utf-8")
                _git_commit_all(root, "normal spec docs")

                self.assertIsNone(advise_leaf_spec_doc_bloat(root))
                self.assertEqual(build_adoption_advice(root)["recommendations"], [])

                # Exceeding 16,384 bytes emits gentle `sdid_leaf_doc_bloat` advisory on `--advise`
                cap_file.write_text("a" * 16385, encoding="utf-8")
                dec_file.write_text("b" * 17000, encoding="utf-8")
                con_file.write_text("c" * 18000, encoding="utf-8")

                direct_rec = advise_leaf_spec_doc_bloat(root)
                self.assertIsNotNone(direct_rec)
                assert direct_rec is not None
                self.assertEqual(direct_rec["id"], "sdid_leaf_doc_bloat")
                self.assertEqual(
                    [f["file"] for f in direct_rec["files"]],
                    [
                        f"{spec_rel}/capabilities/CAP-001.md",
                        f"{spec_rel}/contracts/CONTRACT-001.md",
                        f"{spec_rel}/decisions/DEC-001.md",
                    ],
                )
                self.assertIn("CONTRACT-*", direct_rec["suggestion"])
                self.assertIn("*.schema.json", direct_rec["suggestion"])

                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = guard_main(["--repo-root", str(root), "--advise"])
                self.assertEqual(rc, 0)
                self.assertIn("sdid_leaf_doc_bloat", buf.getvalue())
                self.assertIn("CONTRACT-*", buf.getvalue())

                # MUST NEVER fail `--check` or `--check-diff` (strictly read-only opt-in advisory)
                self.assertEqual(audit_repo_rule0_invariants(root, use_cache=False), [])
                self.assertEqual(audit_diff_rule0_invariants(root, base_ref="HEAD"), [])

    def test_claude_code_hook_protocol_pretooluse_and_stop_dual_profile(self) -> None:
        from contextlib import redirect_stdout
        from unittest.mock import patch

        from rule0._guard_assets import (
            format_claude_hook_response,
            is_claude_hook_payload,
            normalize_claude_hook_payload,
            transcript_is_read_only,
        )
        from rule0.guard import main as guard_main

        def _run_guard_stdin(repo_root: Path, stdin_payload: object) -> tuple[int, dict[str, object]]:
            out = io.StringIO()
            fake_in = io.StringIO(json.dumps(stdin_payload))
            with patch.object(sys, "stdin", fake_in), redirect_stdout(out):
                rc = guard_main(["--repo-root", str(repo_root)])
            return rc, json.loads(out.getvalue())

        # Helper contract & fail-closed checks
        self.assertTrue(is_claude_hook_payload({"hook_event_name": "PreToolUse"}))
        self.assertFalse(is_claude_hook_payload({"hookEventName": "PreToolUse"}))
        self.assertFalse(is_claude_hook_payload(["not-an-object"]))
        with self.assertRaises(ValueError):
            normalize_claude_hook_payload(["bad"])  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            format_claude_hook_response("PreToolUse", {"decision": "bogus"})
        with self.assertRaises(ValueError):
            format_claude_hook_response("Stop", {"decision": "bogus"})
        with self.assertRaises(ValueError):
            handle_hook_payload(["bad"])  # type: ignore[arg-type]

        # Dual-Profile loop: Profile A (src/ + scripts/) and Profile B (backend/app + frontend/)
        profiles = (
            ("profile_a", ["src", "scripts"], ["src"], "src/worker.py"),
            ("profile_b", ["backend/app", "frontend"], ["backend/app"], "backend/app/worker.py"),
        )
        for label, scan_dirs, strict_dirs, mod_rel in profiles:
            with self.subTest(profile=label), tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                _init_git_repo(root, branch="integrate/train")
                (root / ".agents").mkdir()
                for d in scan_dirs:
                    (root / d).mkdir(parents=True, exist_ok=True)
                mod_file = root / mod_rel
                mod_file.parent.mkdir(parents=True, exist_ok=True)
                mod_file.write_text("def run() -> int:\n    return 1\n", encoding="utf-8")
                (root / ".agents" / "rule0.json").write_text(
                    json.dumps(
                        {
                            "schema_version": "1.0",
                            "repo_name": "private-core",
                            "github_repo": "acme/private-core",
                            "rule0": {
                                "scan_dirs": scan_dirs,
                                "strict_src_dirs": strict_dirs,
                                "watch_paths": scan_dirs,
                                "enforce_pr_integration_guard": True,
                                "enforce_cross_repo_leak_guard": True,
                                "private_repo_tokens": ["ConfidentialToken"],
                            },
                        }
                    ),
                    encoding="utf-8",
                )
                _git_commit_all(root, "initial clean baseline")

                # 1. PreToolUse Bash with `gh pr merge --squash` returns Claude structured deny JSON (exit 0)
                rc_sq, res_sq = _run_guard_stdin(
                    root,
                    {
                        "session_id": "claude-sess-1",
                        "cwd": str(root),
                        "hook_event_name": "PreToolUse",
                        "tool_name": "Bash",
                        "tool_input": {"command": "gh pr merge --squash"},
                    },
                )
                self.assertEqual(rc_sq, 0)
                self.assertEqual(
                    res_sq.get("hookSpecificOutput", {}).get("hookEventName"),  # type: ignore[union-attr]
                    "PreToolUse",
                )
                self.assertEqual(
                    res_sq.get("hookSpecificOutput", {}).get("permissionDecision"),  # type: ignore[union-attr]
                    "deny",
                )
                self.assertIn(
                    "[PR Integration Gate]",
                    str(res_sq.get("hookSpecificOutput", {}).get("permissionDecisionReason")),  # type: ignore[union-attr]
                )

                # 2. PreToolUse Bash with cross-repo private leak returns Claude structured deny JSON (exit 0)
                def _vis(slug: str, *_args: object, **_kwargs: object) -> str:
                    return "PRIVATE" if slug == "acme/private-core" else "PUBLIC"

                with patch("rule0._guard_hooks.resolve_gh_repo_visibility", side_effect=_vis):
                    rc_leak, res_leak = _run_guard_stdin(
                        root,
                        {
                            "session_id": "claude-sess-1",
                            "cwd": str(root),
                            "hook_event_name": "PreToolUse",
                            "tool_name": "Bash",
                            "tool_input": {
                                "command": (
                                    f'gh issue create -R rwalsh849/rule0 '
                                    f'--title "Bug in ConfidentialToken" --body "See {mod_rel}"'
                                )
                            },
                        },
                    )
                self.assertEqual(rc_leak, 0)
                leak_out = res_leak.get("hookSpecificOutput", {})
                assert isinstance(leak_out, dict)
                self.assertEqual(leak_out.get("permissionDecision"), "deny")
                self.assertIn("[CrossRepoLeakGuard]", str(leak_out.get("permissionDecisionReason")))
                self.assertIn("ConfidentialToken", str(leak_out.get("permissionDecisionReason")))

                # 3. Read-only PreToolUse Bash (`pytest` / `ls`) & non-Bash tool return `{}` without running AST checks
                with patch(
                    "rule0.guard.audit_repo_rule0_invariants",
                    side_effect=AssertionError("AST sweep must not run on read-only Bash"),
                ) as mock_ast:
                    for ro_payload in (
                        {
                            "hook_event_name": "PreToolUse",
                            "cwd": str(root),
                            "tool_name": "Bash",
                            "tool_input": {"command": "pytest -q"},
                        },
                        {
                            "hook_event_name": "PreToolUse",
                            "cwd": str(root),
                            "tool_name": "Bash",
                            "tool_input": {"command": "ls -la"},
                        },
                        {
                            "hook_event_name": "PreToolUse",
                            "cwd": str(root),
                            "tool_name": "Edit",
                            "tool_input": {"file_path": mod_rel},
                        },
                    ):
                        rc_ro, res_ro = _run_guard_stdin(root, ro_payload)
                        self.assertEqual(rc_ro, 0)
                        self.assertEqual(res_ro, {})
                    mock_ast.assert_not_called()

                # 4. Stop hook respects `stop_hook_active: True` (returns `{}`) and blocks on structural violations
                mod_file.write_text(
                    "def bad() -> int:\n    try:\n        return 1\n    except Exception:\n        return 0\n",
                    encoding="utf-8",
                )
                claude_mut_transcript = root / ".git" / "claude_mutating.jsonl"
                claude_mut_transcript.write_text(
                    json.dumps(
                        {
                            "type": "assistant",
                            "message": {
                                "role": "assistant",
                                "content": [{"type": "tool_use", "name": "Edit", "input": {"file_path": mod_rel}}],
                            },
                        }
                    )
                    + "\n",
                    encoding="utf-8",
                )
                self.assertFalse(transcript_is_read_only(str(claude_mut_transcript)))

                with patch(
                    "rule0.guard.audit_repo_rule0_invariants",
                    side_effect=AssertionError("Stop must short-circuit when stop_hook_active is True"),
                ) as mock_stop_ast:
                    rc_active, res_active = _run_guard_stdin(
                        root,
                        {
                            "session_id": "claude-sess-1",
                            "cwd": str(root),
                            "hook_event_name": "Stop",
                            "stop_hook_active": True,
                        },
                    )
                    self.assertEqual(rc_active, 0)
                    self.assertEqual(res_active, {})
                    mock_stop_ast.assert_not_called()

                # Non-boolean string `"false"` must NOT fail open as active continuation, and mutating Claude
                # transcript must NOT falsely bypass Stop as read-only!
                rc_block, res_block = _run_guard_stdin(
                    root,
                    {
                        "session_id": "claude-sess-1",
                        "cwd": str(root),
                        "transcript_path": str(claude_mut_transcript),
                        "hook_event_name": "Stop",
                        "stop_hook_active": False,
                    },
                )
                self.assertEqual(rc_block, 0)
                self.assertEqual(res_block.get("decision"), "block")
                self.assertIn("[Rule 0 AST Gate]", str(res_block.get("reason")))
                self.assertIn("[BroadExcept]", str(res_block.get("reason")))

                # Read-only Claude transcript (`Read` / `Grep` only) allows stopping cleanly without nagging
                claude_ro_transcript = root / ".git" / "claude_readonly.jsonl"
                claude_ro_transcript.write_text(
                    json.dumps(
                        {
                            "type": "assistant",
                            "message": {
                                "role": "assistant",
                                "content": [{"type": "tool_use", "name": "Read", "input": {"file_path": mod_rel}}],
                            },
                        }
                    )
                    + "\n",
                    encoding="utf-8",
                )
                self.assertTrue(transcript_is_read_only(str(claude_ro_transcript)))
                rc_ro_stop, res_ro_stop = _run_guard_stdin(
                    root,
                    {
                        "session_id": "claude-sess-ro",
                        "cwd": str(root),
                        "transcript_path": str(claude_ro_transcript),
                        "hook_event_name": "Stop",
                        "stop_hook_active": False,
                    },
                )
                self.assertEqual(rc_ro_stop, 0)
                self.assertEqual(res_ro_stop, {})

                # Clean watched-file edit triggers single-bounce Cold Diff Audit block once, then `{}` on re-Stop
                mod_file.write_text("def clean_v2() -> int:\n    return 2\n", encoding="utf-8")
                rc_nudge, res_nudge = _run_guard_stdin(
                    root,
                    {
                        "session_id": "claude-sess-1",
                        "cwd": str(root),
                        "transcript_path": str(claude_mut_transcript),
                        "hook_event_name": "Stop",
                        "stop_hook_active": False,
                    },
                )
                self.assertEqual(rc_nudge, 0)
                self.assertEqual(res_nudge.get("decision"), "block")
                self.assertIn("[Rule 0 Cold Diff Audit]", str(res_nudge.get("reason")))

                rc_stamped, res_stamped = _run_guard_stdin(
                    root,
                    {
                        "session_id": "claude-sess-1",
                        "cwd": str(root),
                        "transcript_path": str(claude_mut_transcript),
                        "hook_event_name": "Stop",
                        "stop_hook_active": False,
                    },
                )
                self.assertEqual(rc_stamped, 0)
                self.assertEqual(res_stamped, {})

    def test_check_diff_enforces_spec_first_blocks_unspecd_and_allows_provisional_and_exempt_tiers(self) -> None:
        require_sdid(self)
        profiles = (
            ("profile_a", ["src", "scripts"], ["src"], "src"),
            ("profile_b", ["backend/app", "frontend"], ["backend/app"], "backend/app"),
        )
        for label, scan_dirs, strict_dirs, strict_root in profiles:
            with self.subTest(profile=label), tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                _init_git_repo(root, branch="main")
                for rel in (
                    ".agents",
                    "spec/architecture",
                    "spec/schemas",
                    "spec/capabilities",
                    "spec/decisions",
                    "spec/contracts",
                    f"{strict_root}/core",
                    f"{strict_root}/research",
                    f"{strict_root}/unowned",
                ):
                    (root / rel).mkdir(parents=True, exist_ok=True)
                for d in scan_dirs:
                    (root / d).mkdir(parents=True, exist_ok=True)
                (root / ".agents" / "rule0.json").write_text(
                    json.dumps(
                        {
                            "schema_version": "1.0",
                            "rule0": {"scan_dirs": scan_dirs, "strict_src_dirs": strict_dirs},
                            "spec": {
                                "spec_dir": "spec",
                                "workflow_mode": "spec_first",
                                "spec_first_tiers": ["core"],
                                "require_spec_touch_on_new_module": False,
                            },
                        }
                    ),
                    encoding="utf-8",
                )
                graph_path = root / "spec" / "architecture" / "system_graph.json"
                base_graph = {
                    "nodes": [
                        {
                            "id": "core_kernel",
                            "name": "Core Kernel",
                            "tier": "core",
                            "purpose": "Core domain logic.",
                            "depends_on": [],
                            "forbidden_deps": [],
                            "capabilities": ["CAP-001"],
                            "module_globs": [f"{strict_root}/core/*.py"],
                        },
                        {
                            "id": "research_lab",
                            "name": "Research Lab",
                            "tier": "eval",
                            "purpose": "Exempt exploratory research tier.",
                            "depends_on": [],
                            "forbidden_deps": [],
                            "capabilities": [],
                            "module_globs": [f"{strict_root}/research/*.py"],
                        },
                    ]
                }
                graph_path.write_text(json.dumps(base_graph, indent=2), encoding="utf-8")
                (root / "spec" / "capabilities" / "CAP-001.md").write_text(
                    "---\nid: CAP-001\ntitle: Core Kernel\nstatus: active\nowner_node: core_kernel\ntier: core\n"
                    "schemas: []\ndecisions: [DEC-001]\ncontracts: []\nsource_issues: []\nsource_prs: []\n---\n"
                    "## Purpose & Behavior\nCore.\n## Fail-Closed Invariants\nStrict.\n## Abstract Operator Affordances\nCLI.\n",
                    encoding="utf-8",
                )
                (root / "spec" / "decisions" / "DEC-001.md").write_text(
                    "---\nid: DEC-001\ntitle: Core Provisional Design\nstatus: provisional\nevidence_refs: [issue:1]\n"
                    'reopen_triggers: ["Requirements change"]\nanti_specs: []\ncapabilities: [CAP-001]\nsource_issues: [1]\nsource_prs: []\n---\n'
                    "## Context & Evidence\nCtx.\n## Decision\nProvisional design.\n## Anti-Specs (Do Not Rebuild)\nNone.\n",
                    encoding="utf-8",
                )
                (root / strict_root / "core" / "existing.py").write_text("def base_fn() -> int:\n    return 1\n", encoding="utf-8")
                _git_commit_all(root, "chore: baseline spec with provisional DEC-001")

                subprocess.run(["git", "-C", str(root), "checkout", "-b", "feat/spec-first"], check=True, capture_output=True, timeout=10.0)

                # 1. Pre-existing provisional spec allows implementing new module under core + exempt eval tier module
                (root / strict_root / "core" / "impl.py").write_text("def implemented_fn() -> int:\n    return 2\n", encoding="utf-8")
                (root / strict_root / "research" / "exp.py").write_text("def probe() -> int:\n    return 3\n", encoding="utf-8")
                _git_commit_all(root, "feat: implement against pre-existing provisional spec & exempt tier")
                self.assertEqual(audit_diff_rule0_invariants(root, base_ref="main"), [])
                self.assertEqual(audit_diff_rule0_invariants(root, staged=True), [])

                # 2. Adding a new unspec'd strict_src module fails closed with [SpecFirstMissingSpec]
                unowned_py = root / strict_root / "unowned" / "sneaky.py"
                unowned_py.write_text("def unspecd() -> int:\n    return 4\n", encoding="utf-8")
                _git_commit_all(root, "feat: unspecd module")
                viols_unowned = audit_diff_rule0_invariants(root, base_ref="main")
                self.assertTrue(any("[SpecFirstMissingSpec]" in v and "sneaky.py" in v for v in viols_unowned), viols_unowned)

                # Verify CLI `--check-diff --base-ref main` also exits 1 with [SpecFirstMissingSpec]
                cli_out = io.StringIO()
                with redirect_stdout(cli_out):
                    rc_fail = guard_main(["--repo-root", str(root), "--check-diff", "--base-ref", "main"])
                self.assertEqual(rc_fail, 1)
                self.assertIn("[SpecFirstMissingSpec]", cli_out.getvalue())

                # 3. Removing unowned module but sneaking a brand-new CAP-002 in the same diff as core code also fails closed
                unowned_py.unlink()
                base_graph["nodes"][0]["capabilities"].append("CAP-002")
                graph_path.write_text(json.dumps(base_graph, indent=2), encoding="utf-8")
                (root / "spec" / "capabilities" / "CAP-002.md").write_text(
                    "---\nid: CAP-002\ntitle: Same-PR Cap\nstatus: active\nowner_node: core_kernel\ntier: core\n"
                    "schemas: []\ndecisions: []\ncontracts: []\nsource_issues: []\nsource_prs: []\n---\n"
                    "## Purpose & Behavior\nCap2.\n## Fail-Closed Invariants\nStrict.\n## Abstract Operator Affordances\nCLI.\n",
                    encoding="utf-8",
                )
                _git_commit_all(root, "feat: sneak CAP-002 in same diff")
                viols_same_pr_cap = audit_diff_rule0_invariants(root, base_ref="main")
                self.assertTrue(
                    any("[SpecFirstMissingSpec]" in v and "CAP-002.md" in v for v in viols_same_pr_cap),
                    viols_same_pr_cap,
                )

    def test_advise_lists_all_opt_in_capabilities_in_deterministic_priority_order(self) -> None:
        """Issue #294: --advise surfaces all applicable opt-in capabilities + plugins sorted by priority with zero side effects."""
        from rule0.plugins import Rule0Plugin, register_builtin_plugin_factory, unregister_builtin_plugin_factory

        # 1. skills/upgrade-rule0/SKILL.md removes the "at most 3" cap
        skill_text = (Path(__file__).resolve().parent.parent / "skills" / "upgrade-rule0" / "SKILL.md").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("at most **3", skill_text.lower())
        self.assertNotIn("at most 3", skill_text.lower())
        self.assertIn("priority order", skill_text.lower())

        class _StubAdvisePlugin(Rule0Plugin):
            name = "stub_advise_294"

            def on_advise(self, repo_root: Path, config: object) -> list[dict[str, object]]:
                return [
                    {
                        "id": "plugin_low_hint",
                        "level": 3,
                        "priority": "low",
                        "priority_rank": 48,
                        "reason": "Optional plugin hygiene hint.",
                        "suggestion": "Enable optional plugin hygiene flag.",
                    },
                    {
                        "id": "plugin_high_safety",
                        "level": 2,
                        "priority": "high",
                        "priority_rank": 18,
                        "reason": "High-priority plugin safety check disabled.",
                        "suggestion": "Enable plugin safety gate.",
                    },
                ]

        register_builtin_plugin_factory("stub_advise_294", _StubAdvisePlugin)
        try:
            for profile, src_dir in (("profile_a", "src"), ("profile_b", "backend/app")):
                with self.subTest(profile=profile), tempfile.TemporaryDirectory() as td:
                    root = Path(td).resolve()
                    (root / ".agents").mkdir()
                    (root / src_dir).mkdir(parents=True)
                    (root / "tests").mkdir()
                    (root / "docs" / "agents").mkdir(parents=True)
                    (root / "docs" / "agents" / "DOMAIN_PROBES.md").write_text("# Probes\n", encoding="utf-8")
                    (root / "Dockerfile").write_text("FROM python:3.12-slim\n", encoding="utf-8")
                    (root / src_dir / "paths.py").write_text(
                        "def norm(p: str) -> str:\n    return p.lstrip('./')\n",
                        encoding="utf-8",
                    )
                    for i in range(5):
                        (root / "tests" / f"test_mod_{i}.py").write_text("assert True\n", encoding="utf-8")

                    cfg_file = root / ".agents" / "rule0.json"
                    orig_cfg_text = (
                        json.dumps(
                            {
                                "schema_version": "1.0",
                                "repo_name": f"advise-294-{profile}",
                                "rule0": {
                                    "scan_dirs": [src_dir],
                                    "strict_src_dirs": [src_dir],
                                },
                                "queue": {
                                    "integration_branch": "integrate/train",
                                    "drift_cap_prs": 10,
                                },
                                "train": {
                                    "base_branch": "integrate/train",
                                    "compileall_targets": [src_dir],
                                },
                                "test_audit": {
                                    "test_dirs": ["tests"],
                                    "max_total_seconds": 60.0,
                                },
                            },
                            indent=2,
                        )
                        + "\n"
                    )
                    cfg_file.write_text(orig_cfg_text, encoding="utf-8")

                    buf_json = io.StringIO()
                    with redirect_stdout(buf_json):
                        rc = guard_main(["--repo-root", str(root), "--advise", "--json"])
                    self.assertEqual(rc, 0)
                    payload = json.loads(buf_json.getvalue())
                    recs = payload["recommendations"]
                    ids = [r["id"] for r in recs]

                    # All applicable disabled opt-in capabilities + plugins are present (>3 items, no cap)
                    self.assertGreaterEqual(len(recs), 6)
                    for expected_id in (
                        "dockerignore_airgap",
                        "unsafe_path_strip_guard",
                        "plugin_high_safety",
                        "pre_merge_cold_audit",
                        "test_audit_mutation_workers",
                        "poweruser_config_migration",
                        "plugin_low_hint",
                    ):
                        self.assertIn(expected_id, ids, ids)

                    # Every recommendation carries valid priority metadata and is strictly sorted
                    sort_keys = [(r["priority_rank"], r["level"], r["id"]) for r in recs]
                    self.assertEqual(sort_keys, sorted(sort_keys))
                    for r in recs:
                        self.assertIn(r["priority"], ("high", "medium", "low"))
                        self.assertIsInstance(r["priority_rank"], int)
                    self.assertLess(ids.index("unsafe_path_strip_guard"), ids.index("pre_merge_cold_audit"))
                    self.assertLess(ids.index("plugin_high_safety"), ids.index("test_audit_mutation_workers"))
                    self.assertLess(ids.index("test_audit_mutation_workers"), ids.index("poweruser_config_migration"))
                    self.assertLess(ids.index("poweruser_config_migration"), ids.index("plugin_low_hint"))

                    # Human-readable CLI output shows priority labels and all items
                    buf_txt = io.StringIO()
                    with redirect_stdout(buf_txt):
                        rc_txt = guard_main(["--repo-root", str(root), "--advise"])
                    self.assertEqual(rc_txt, 0)
                    txt = buf_txt.getvalue()
                    self.assertIn("[P:HIGH |", txt)
                    self.assertIn("[P:MEDIUM |", txt)
                    self.assertIn("[P:LOW |", txt)
                    self.assertIn("poweruser_config_migration", txt)

                    # Zero auto-enable side effects on .agents/rule0.json
                    self.assertEqual(cfg_file.read_text(encoding="utf-8"), orig_cfg_text)

                    # Clean 0-hit repo with >=5 files emits unsafe_path_strip_guard at medium priority (rank 36)
                    (root / src_dir / "paths.py").write_text("def norm(p: str) -> str:\n    return p.removeprefix('./')\n", encoding="utf-8")
                    for j in range(4):
                        (root / src_dir / f"extra_{j}.py").write_text(f"VAL = {j}\n", encoding="utf-8")
                    recs_clean = build_adoption_advice(root)["recommendations"]
                    strip_rec = next(r for r in recs_clean if r["id"] == "unsafe_path_strip_guard")
                    self.assertEqual(strip_rec["priority"], "medium")
                    self.assertEqual(strip_rec["hit_count"], 0)
        finally:
            unregister_builtin_plugin_factory("stub_advise_294")

    def test_dual_profile_hardcoded_path_ignores_url_routes_and_keeps_os_paths_395(self) -> None:
        from rule0._guard_ast import is_hardcoded_local_path_literal

        # Positive OS paths MUST be flagged
        for real_path in (
            "/Users/alice/data.bin",
            "/home/runner/work/project",
            "file:///Users/alice/cache.db",
            r"C:\Users\alice\file.txt",
            r"c:\data\out.csv",
            "--output=/home/dev/out",
        ):
            self.assertTrue(is_hardcoded_local_path_literal(real_path), real_path)

        # Lowercase URL path routes, bare prefixes, and HTTP(S) URLs MUST NOT false-positive
        for safe_literal in (
            "/users/",
            "/users/username/repos/my-repo/pull-requests/1",
            "/USERS/admin/profile",
            "/home/",
            "/Home/Index",
            "https://bitbucket.example.com/users/alice/repos/demo/pull-requests/1",
            "https://example.com/Users/alice/profile",
            "http://localhost:8080/home/dashboard",
        ):
            self.assertFalse(is_hardcoded_local_path_literal(safe_literal), safe_literal)

        # Dual-profile (Profile A: src/, Profile B: backend/) structural + diff audit parity
        for profile_name, src_dir in (("profile-a", "src"), ("profile-b", "backend")):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                _init_git_repo(root)
                (root / ".agents").mkdir()
                (root / src_dir).mkdir()
                (root / ".agents" / "rule0.json").write_text(
                    json.dumps(
                        {
                            "schema_version": "1.0",
                            "repo_name": profile_name,
                            "rule0": {
                                "scan_dirs": [src_dir],
                                "strict_src_dirs": [src_dir],
                                "check_runtime_airgap": False,
                            },
                        }
                    ),
                    encoding="utf-8",
                )
                (root / src_dir / "provider.py").write_text("def parse(url: str) -> str:\n    return url\n", encoding="utf-8")
                subprocess.run(["git", "-C", str(root), "add", "."], check=True, timeout=15)
                subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", "base"], check=True, timeout=15)

                # Adding URL routing literals produces 0 structural and 0 diff violations
                (root / src_dir / "provider.py").write_text(
                    "def parse(url: str) -> str:\n"
                    "    if '/users/' in url:\n"
                    "        return url.split('/users/')[1]\n"
                    "    return 'https://example.com/home/index'\n",
                    encoding="utf-8",
                )
                self.assertEqual(audit_repo_rule0_invariants(root, use_cache=False), [])
                self.assertEqual(audit_diff_rule0_invariants(root, base_ref="HEAD", use_cache=False), [])

                # Adding a real local macOS path still triggers both structural and diff checks
                (root / src_dir / "provider.py").write_text(
                    "LOCAL_CACHE = '/Users/alice/cache.bin'\n",
                    encoding="utf-8",
                )
                struct_viols = audit_repo_rule0_invariants(root, use_cache=False)
                diff_viols = audit_diff_rule0_invariants(root, base_ref="HEAD", use_cache=False)
                self.assertTrue(any("[HardcodedPath]" in v for v in struct_viols), struct_viols)
                self.assertTrue(any("[Diff HardcodedPath]" in v for v in diff_viols), diff_viols)


if __name__ == "__main__":
    unittest.main()
