"""Unit tests for rule0.hook_python candidate interpreter discovery."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from rule0.hook_python import candidate_python_paths, resolve_hook_repo_root


class TestHookPython(unittest.TestCase):
    def test_reads_venv_candidates_from_rule0_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "venv_candidates": [".custom_venv", "backend/.venv"]}),
                encoding="utf-8",
            )
            cands = candidate_python_paths(root)
            rendered = [p.as_posix() for p in cands]
            self.assertTrue(any(".custom_venv" in p for p in rendered))
            self.assertTrue(any("backend/.venv" in p for p in rendered))

    def test_resolve_hook_repo_root_handles_submodule_and_cli_override(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            consumer = Path(td).resolve()
            (consumer / ".agents").mkdir()
            (consumer / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "venv_candidates": [".consumer_venv"]}),
                encoding="utf-8",
            )
            sub_script = consumer / ".rule0" / "rule0" / "guard.py"
            sub_script.parent.mkdir(parents=True)
            sub_script.write_text("# stub\n", encoding="utf-8")

            resolved = resolve_hook_repo_root(str(sub_script), argv=[])
            self.assertEqual(resolved, consumer)
            cands = [p.as_posix() for p in candidate_python_paths(resolved)]
            self.assertTrue(any(".consumer_venv" in p for p in cands))

            other = consumer / "other_repo"
            other.mkdir()
            self.assertEqual(
                resolve_hook_repo_root(str(sub_script), argv=["--repo-root", str(other)]),
                other.resolve(),
            )
            self.assertEqual(
                resolve_hook_repo_root(str(sub_script), argv=[f"--repo-root={other}"]),
                other.resolve(),
            )


if __name__ == "__main__":
    unittest.main()
