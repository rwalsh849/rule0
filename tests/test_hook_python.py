"""Unit tests for rule0.hook_python candidate interpreter discovery."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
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

    def test_corrupt_or_non_utf8_rule0_json_logs_stderr_warning_and_returns_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            cfg_file = root / ".agents" / "rule0.json"

            # Malformed JSON -> explicit JSONDecodeError logged to stderr (stdout stays clean)
            cfg_file.write_text("{corrupt-json", encoding="utf-8")
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                cands = candidate_python_paths(root)
            self.assertEqual(out_buf.getvalue(), "")
            self.assertIn("WARNING: failed parsing", err_buf.getvalue())
            rendered = [p.as_posix() for p in cands]
            self.assertTrue(any(".venv/" in p or p.endswith(".venv/Scripts/python.exe") for p in rendered), rendered)

            # Non-UTF-8 bytes -> explicit UnicodeDecodeError logged to stderr
            cfg_file.write_bytes(b"\xff\xfe\x80\x81")
            err_utf8 = io.StringIO()
            with redirect_stderr(err_utf8):
                cands_utf8 = candidate_python_paths(root)
            self.assertIn("WARNING: failed parsing", err_utf8.getvalue())
            self.assertTrue(len(cands_utf8) >= 3)


if __name__ == "__main__":
    unittest.main()
