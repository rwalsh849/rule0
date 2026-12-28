"""Dual-profile regression tests for unborn-HEAD (0-commit) Git repos (`#339`)."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from rule0._guard_test_quality import find_untested_code_diff_files, resolve_git_merge_base
from rule0.config import (
    GIT_EMPTY_TREE_SHA,
    GIT_EMPTY_TREE_SHA256,
    load_config,
    resolve_git_head_or_empty_tree,
)
from rule0.guard import audit_diff_rule0_invariants, compute_code_diff_sha256, handle_hook_payload


def _init_unborn_repo(
    base: Path,
    *,
    profile: str,
    object_format: str | None = None,
    name: str | None = None,
) -> Path:
    repo = base / (name or f"repo_{profile}_{object_format or 'sha1'}")
    repo.mkdir(parents=True)
    init_cmd = ["git", "-C", str(repo), "init"]
    if object_format:
        init_cmd.append(f"--object-format={object_format}")
    subprocess.run(init_cmd, check=True, capture_output=True, timeout=15.0)
    (repo / ".agents").mkdir()
    if profile == "profile_a":
        cfg = {
            "schema_version": "1.0",
            "repo_name": "demo-pkg",
            "rule0": {
                "scan_dirs": ["src", "scripts"],
                "strict_src_dirs": ["src"],
                "watch_paths": ["src", "scripts", "AGENTS.md"],
            },
            "test_audit": {
                "test_dirs": ["tests"],
                "code_diff_test_policy": "enforce",
            },
        }
    else:
        cfg = {
            "schema_version": "1.0",
            "repo_name": "demo-mono",
            "rule0": {
                "scan_dirs": ["backend", "scripts"],
                "strict_src_dirs": ["backend"],
                "watch_paths": ["backend", "frontend", "AGENTS.md"],
            },
            "test_audit": {
                "test_dirs": ["tests"],
                "code_diff_test_policy": "enforce",
            },
        }
    (repo / ".agents" / "rule0.json").write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    (repo / "AGENTS.md").write_text("# Agent Guide\n", encoding="utf-8")
    return repo


class TestUnbornHeadDiffGuard(unittest.TestCase):
    def test_unborn_head_clean_repo_passes_diff_and_hooks_dual_profile(self) -> None:
        for profile in ("profile_a", "profile_b"):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as tmp:
                repo = _init_unborn_repo(Path(tmp), profile=profile)
                src_dir = repo / ("src" if profile == "profile_a" else "backend")
                src_dir.mkdir(parents=True)
                (src_dir / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
                (repo / "tests").mkdir()
                (repo / "tests" / "test_app.py").write_text("def test_add() -> None:\n    assert 1 + 1 == 2\n", encoding="utf-8")

                self.assertEqual(resolve_git_head_or_empty_tree(repo), GIT_EMPTY_TREE_SHA)
                self.assertEqual(resolve_git_merge_base(repo, GIT_EMPTY_TREE_SHA), GIT_EMPTY_TREE_SHA)

                cfg = load_config(repo)
                sha = compute_code_diff_sha256(repo, config=cfg)
                self.assertEqual(len(sha), 64)

                self.assertEqual(audit_diff_rule0_invariants(repo, config=cfg, staged=False), [])
                untested, test_files = find_untested_code_diff_files(repo, cfg, staged=False)
                self.assertEqual(untested, [])
                self.assertIn("tests/test_app.py", test_files)

                # Staging files on unborn HEAD works cleanly for staged=True and PreToolUse git commit
                subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True, timeout=15.0)
                self.assertEqual(audit_diff_rule0_invariants(repo, config=cfg, staged=True), [])
                commit_resp = handle_hook_payload(
                    {
                        "hookEventName": "PreToolUse",
                        "cwd": str(repo),
                        "toolCall": {
                            "name": "run_command",
                            "args": {
                                "CommandLine": "git add -A && git commit -m 'init'",
                                "Cwd": str(repo),
                            },
                        },
                    },
                    repo_root=repo,
                )
                self.assertEqual(commit_resp.get("decision"), "allow")

                stop_resp = handle_hook_payload(
                    {
                        "hookEventName": "Stop",
                        "cwd": str(repo),
                        "fullyIdle": True,
                        "conversationId": f"conv-unborn-clean-{profile}",
                    },
                    repo_root=repo,
                )
                self.assertNotIn("exit status 128", str(stop_resp.get("reason", "")))
                self.assertNotIn("[Rule 0 Diff Fail-Closed]", str(stop_resp.get("reason", "")))
                stop_resp_2 = handle_hook_payload(
                    {
                        "hookEventName": "Stop",
                        "cwd": str(repo),
                        "fullyIdle": True,
                        "conversationId": f"conv-unborn-clean-{profile}",
                    },
                    repo_root=repo,
                )
                self.assertEqual(stop_resp_2.get("decision"), "stop")

    def test_unborn_head_blocks_violations_and_corrupt_or_nongit_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = _init_unborn_repo(base, profile="profile_a")
            (repo / "src").mkdir()
            (repo / "src" / "bad.py").write_text(
                "def risky() -> None:\n    try:\n        pass\n    except Exception:\n        pass\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True, timeout=15.0)
            cfg = load_config(repo)

            # 1. Both unstaged and staged diff audits enforce Rule 0 invariants on unborn HEAD
            for staged_flag in (False, True):
                viols = audit_diff_rule0_invariants(repo, config=cfg, staged=staged_flag)
                joined = "\n".join(viols)
                self.assertIn("[Diff BroadExcept]", joined)
                self.assertIn("[Diff MissingTests]", joined)

            # 2. PreToolUse git commit hook denies staged Rule 0 violations on unborn HEAD
            #    (both structural [BroadExcept] and diff-only [Diff MissingTests])
            deny_commit = handle_hook_payload(
                {
                    "hookEventName": "PreToolUse",
                    "cwd": str(repo),
                    "toolCall": {
                        "name": "run_command",
                        "args": {
                            "CommandLine": "git commit -m 'bad init'",
                            "Cwd": str(repo),
                        },
                    },
                },
                repo_root=repo,
            )
            self.assertEqual(deny_commit.get("decision"), "deny")
            self.assertIn("[BroadExcept]", str(deny_commit.get("reason", "")))

            # Clean production code without tests reaches the staged diff gate on unborn HEAD
            (repo / "src" / "bad.py").write_text("def clean(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True, timeout=15.0)
            deny_diff_commit = handle_hook_payload(
                {
                    "hookEventName": "PreToolUse",
                    "cwd": str(repo),
                    "toolCall": {
                        "name": "run_command",
                        "args": {
                            "CommandLine": "git commit -m 'untested init'",
                            "Cwd": str(repo),
                        },
                    },
                },
                repo_root=repo,
            )
            self.assertEqual(deny_diff_commit.get("decision"), "deny")
            self.assertIn("[Diff MissingTests]", str(deny_diff_commit.get("reason", "")))

            # 3. Non-git directory MUST fail closed on both empty-tree resolution and merge-base
            non_git = base / "not_a_git_repo"
            non_git.mkdir()
            (non_git / "AGENTS.md").write_text("# Not Git\n", encoding="utf-8")
            self.assertEqual(resolve_git_head_or_empty_tree(non_git), "HEAD")
            with self.assertRaisesRegex(RuntimeError, "git inspection failed"):
                compute_code_diff_sha256(non_git, config=cfg)
            with self.assertRaises(ValueError):
                resolve_git_merge_base(non_git, GIT_EMPTY_TREE_SHA)

            # 4. Corrupt detached HEAD inside a real Git repo MUST NOT fall back to empty tree
            corrupt_detached = _init_unborn_repo(base, profile="profile_a", name="corrupt_detached")
            (corrupt_detached / ".git" / "HEAD").write_text(
                "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef\n",
                encoding="utf-8",
            )
            self.assertEqual(resolve_git_head_or_empty_tree(corrupt_detached), "HEAD")
            with self.assertRaisesRegex(RuntimeError, "git inspection failed"):
                compute_code_diff_sha256(corrupt_detached, config=cfg)

            # 5. Corrupt branch ref pointing to a missing object MUST NOT fall back to empty tree
            corrupt_ref_repo = _init_unborn_repo(base, profile="profile_b", name="corrupt_ref")
            sym = subprocess.run(
                ["git", "-C", str(corrupt_ref_repo), "symbolic-ref", "--quiet", "HEAD"],
                capture_output=True,
                text=True,
                check=True,
                timeout=10.0,
            ).stdout.strip()
            ref_file = corrupt_ref_repo / ".git" / sym
            ref_file.parent.mkdir(parents=True, exist_ok=True)
            ref_file.write_text("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef\n", encoding="utf-8")
            self.assertEqual(resolve_git_head_or_empty_tree(corrupt_ref_repo), "HEAD")
            with self.assertRaisesRegex(RuntimeError, "git inspection failed"):
                compute_code_diff_sha256(corrupt_ref_repo, config=cfg)

    def test_unborn_head_sha256_repo_uses_sha256_empty_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_unborn_repo(Path(tmp), profile="profile_a", object_format="sha256")
            (repo / "src").mkdir()
            (repo / "src" / "ok.py").write_text("VALUE = 1\n", encoding="utf-8")
            (repo / "tests").mkdir()
            (repo / "tests" / "test_ok.py").write_text("def test_ok() -> None:\n    assert 1 == 1\n", encoding="utf-8")
            self.assertEqual(resolve_git_head_or_empty_tree(repo), GIT_EMPTY_TREE_SHA256)
            self.assertEqual(resolve_git_merge_base(repo, GIT_EMPTY_TREE_SHA256), GIT_EMPTY_TREE_SHA256)
            with self.assertRaises(ValueError):
                resolve_git_merge_base(repo, GIT_EMPTY_TREE_SHA)
            cfg = load_config(repo)
            self.assertEqual(len(compute_code_diff_sha256(repo, config=cfg)), 64)
            self.assertEqual(audit_diff_rule0_invariants(repo, config=cfg, staged=False), [])


if __name__ == "__main__":
    unittest.main()
