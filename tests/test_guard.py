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
        from rule0.split_audit import compute_split_audit_sha256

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


if __name__ == "__main__":
    unittest.main()
