"""Unit tests for rule0.bootstrap worktree status & sync behavior."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from rule0.bootstrap import bootstrap_worktree_session


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True)


class TestSessionBootstrap(unittest.TestCase):
    def test_emits_inject_steps_with_configured_env_keys(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _git(root, "init", "-b", "main")
            _git(root, "config", "user.email", "t@e.com")
            _git(root, "config", "user.name", "T")
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "demo-repo",
                        "worktree": {"env_summary_keys": ["APP_ENV", "PORT"]},
                    }
                ),
                encoding="utf-8",
            )
            (root / ".env.local").write_text("APP_ENV=dev\nPORT=8012\n", encoding="utf-8")
            (root / "README.md").write_text("hi\n", encoding="utf-8")
            _git(root, "add", "-A")
            _git(root, "commit", "-m", "init")

            out = bootstrap_worktree_session({"workspacePaths": [str(root)]}, fetch=False)
            msg = out["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertEqual(out["summary"], msg)
            self.assertIn("repo=demo-repo", msg)
            self.assertIn("APP_ENV=dev PORT=8012", msg)
            self.assertIn("sandbox=existing_env", msg)

    def test_linked_worktree_without_env_local_skips_sync_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td).resolve()
            bare = base / "remote.git"
            main_wt = base / "main"
            linked_wt = base / "linked"
            subprocess.run(["git", "init", "--bare", "-b", "main", str(bare)], check=True, capture_output=True)
            _git(base, "clone", str(bare), str(main_wt))
            _git(main_wt, "config", "user.email", "t@e.com")
            _git(main_wt, "config", "user.name", "T")
            (main_wt / "README.md").write_text("v1\n", encoding="utf-8")
            _git(main_wt, "add", "-A")
            _git(main_wt, "commit", "-m", "v1")
            _git(main_wt, "push", "-u", "origin", "main")

            _git(main_wt, "worktree", "add", "-b", "feat/keep", str(linked_wt))
            (main_wt / "README.md").write_text("v2\n", encoding="utf-8")
            _git(main_wt, "add", "-A")
            _git(main_wt, "commit", "-m", "v2")
            _git(main_wt, "push", "origin", "main")
            before_sha = subprocess.run(
                ["git", "-C", str(linked_wt), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
            ).stdout.strip()

            out = bootstrap_worktree_session({"workspacePaths": [str(linked_wt)]}, main_repo=main_wt, fetch=False)
            self.assertIn("git=skipped_opt_in", out["summary"])
            after_sha = subprocess.run(
                ["git", "-C", str(linked_wt), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
            ).stdout.strip()
            self.assertEqual(before_sha, after_sha)

    def test_opt_in_auto_sync_uses_master_once_with_sentinel(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td).resolve()
            bare = base / "remote.git"
            main_wt = base / "main"
            linked_wt = base / "linked"
            subprocess.run(["git", "init", "--bare", "-b", "master", str(bare)], check=True, capture_output=True)
            _git(base, "clone", str(bare), str(main_wt))
            _git(main_wt, "config", "user.email", "t@e.com")
            _git(main_wt, "config", "user.name", "T")
            (main_wt / ".agents").mkdir()
            (main_wt / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "worktree": {"auto_sync_fresh_worktree": True, "default_branch": "master"},
                    }
                ),
                encoding="utf-8",
            )
            (main_wt / "README.md").write_text("v1\n", encoding="utf-8")
            _git(main_wt, "add", "-A")
            _git(main_wt, "commit", "-m", "v1")
            _git(main_wt, "push", "-u", "origin", "master")

            _git(main_wt, "worktree", "add", "-b", "feat/sync", str(linked_wt))
            (main_wt / "README.md").write_text("v2\n", encoding="utf-8")
            _git(main_wt, "add", "-A")
            _git(main_wt, "commit", "-m", "v2")
            _git(main_wt, "push", "origin", "master")
            target_sha = subprocess.run(
                ["git", "-C", str(main_wt), "rev-parse", "--short", "HEAD"], check=True, capture_output=True, text=True
            ).stdout.strip()

            out1 = bootstrap_worktree_session({"workspacePaths": [str(linked_wt)]}, main_repo=main_wt, fetch=False)
            self.assertIn(f"git=synced_to_{target_sha}", out1["summary"])

            out2 = bootstrap_worktree_session({"workspacePaths": [str(linked_wt)]}, main_repo=main_wt, fetch=False)
            self.assertIn("git=existing", out2["summary"])


if __name__ == "__main__":
    unittest.main()
