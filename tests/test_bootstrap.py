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


if __name__ == "__main__":
    unittest.main()
