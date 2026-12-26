"""Pure-stdlib unit tests for release workflow, pre-commit hooks, composite action & packaging docs."""

from __future__ import annotations

import ast
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import tomllib
from typing import Dict, List, Tuple
import unittest
from unittest import mock

from rule0 import guard, test_audit
try:
    from poweruser import queue
except ImportError:
    queue = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parent.parent
RELEASE_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "release.yml"
RESOLVE_MAIN_WORKFLOW_PATH = REPO_ROOT / "enforcement" / "github-actions" / "rule0-resolve-main.yml"
REVIEW_PACK_WORKFLOW_PATH = REPO_ROOT / "enforcement" / "github-actions" / "rule0-review-pack.yml"
PRE_COMMIT_HOOKS_PATH = REPO_ROOT / ".pre-commit-hooks.yaml"
COMPOSITE_ACTION_PATH = REPO_ROOT / "action.yml"
HOMEBREW_FORMULA_PATH = REPO_ROOT / "docs" / "homebrew" / "rule0.rb"
DISTRIBUTION_DOC_PATH = REPO_ROOT / "docs" / "DISTRIBUTION.md"
PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"

_UNSAFE_RUN_EXPR_RE = re.compile(r"\$\{\{\s*(?:inputs|github|secrets)\.")
_SECRET_TOKEN_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("PyPI API token", re.compile(r"\bpypi-[A-Za-z0-9_-]{16,}")),
    ("GitHub PAT", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}")),
    ("GitHub fine-grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Private key PEM header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)


def _find_unsafe_run_interpolations(yaml_text: str) -> List[Tuple[int, str]]:
    """Return `(lineno, line)` pairs where a YAML `run:` command interpolates unsafe `${{ ... }}`."""
    hits: List[Tuple[int, str]] = []
    in_run_block = False
    run_indent = 0
    for lineno, line in enumerate(yaml_text.splitlines(), start=1):
        stripped = line.lstrip(" ")
        indent = len(line) - len(stripped)
        if in_run_block:
            if stripped and not stripped.startswith("#") and indent <= run_indent:
                in_run_block = False
            elif _UNSAFE_RUN_EXPR_RE.search(line):
                hits.append((lineno, line))
                continue
        run_match = re.match(r"^(?:-\s+)?run:\s*(.*)$", stripped)
        if run_match:
            rhs = run_match.group(1).strip()
            if rhs in ("|", ">", "|-", ">-", "|+", ">+"):
                in_run_block = True
                run_indent = indent
            elif _UNSAFE_RUN_EXPR_RE.search(rhs):
                hits.append((lineno, line))
    return hits


def _parse_pre_commit_hooks_yaml(text: str) -> List[Dict[str, object]]:
    """Minimal pure-stdlib parser for `.pre-commit-hooks.yaml` list-of-mappings format."""
    hooks: List[Dict[str, object]] = []
    current: Dict[str, object] | None = None
    multiline_key: str | None = None
    multiline_buf: List[str] = []

    def _flush_multiline() -> None:
        nonlocal multiline_key, multiline_buf
        if current is not None and multiline_key is not None:
            joined = re.sub(r",\s*\]$", "]", " ".join(multiline_buf).strip())
            current[multiline_key] = json.loads(joined)
        multiline_key = None
        multiline_buf = []

    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if multiline_key is not None:
            multiline_buf.append(stripped)
            if stripped.endswith("]"):
                _flush_multiline()
            continue
        if raw_line.startswith("- "):
            if current is not None:
                hooks.append(current)
            current = {}
            stripped = raw_line[2:].strip()
        if current is None:
            raise AssertionError(f"Unexpected line outside hook item: {raw_line!r}")
        key, sep, val = stripped.partition(":")
        if not sep:
            raise AssertionError(f"Malformed YAML key/value line: {raw_line!r}")
        key = key.strip()
        val = val.strip()
        if not val:
            multiline_key = key
            multiline_buf = []
            continue
        if val.startswith("[") and not val.endswith("]"):
            multiline_key = key
            multiline_buf = [val]
            continue
        if val.startswith("[") and val.endswith("]"):
            inner = val[1:-1].strip()
            if not inner:
                current[key] = []
            elif '"' in inner or "'" in inner:
                current[key] = json.loads(val.replace(",]", "]"))
            else:
                current[key] = [part.strip() for part in inner.split(",") if part.strip()]
        elif val in ("true", "false"):
            current[key] = val == "true"
        else:
            current[key] = val.strip('"').strip("'")

    _flush_multiline()
    if current is not None:
        hooks.append(current)
    return hooks


def _extract_release_meta_python_script(workflow_text: str) -> str:
    """Extract the inline `python3 - <<'PY' ... PY` script from `.github/workflows/release.yml`."""
    lines = workflow_text.splitlines()
    collecting = False
    script_indent = 0
    captured: List[str] = []
    for line in lines:
        stripped = line.lstrip(" ")
        if not collecting:
            if stripped == "python3 - <<'PY'":
                collecting = True
                script_indent = len(line) - len(stripped)
            continue
        if stripped == "PY" and (len(line) - len(stripped)) == script_indent:
            return "\n".join(captured) + "\n"
        captured.append(line[script_indent:] if len(line) >= script_indent else stripped)
    raise AssertionError("Failed to find inline `python3 - <<'PY' ... PY` script in release.yml")


class PackagingDeliverablesTests(unittest.TestCase):
    def test_all_packaging_files_exist_and_carry_no_secret_tokens(self) -> None:
        targets = (
            RELEASE_WORKFLOW_PATH,
            PRE_COMMIT_HOOKS_PATH,
            COMPOSITE_ACTION_PATH,
            HOMEBREW_FORMULA_PATH,
            DISTRIBUTION_DOC_PATH,
        )
        for path in targets:
            self.assertTrue(path.is_file(), f"Missing packaging deliverable: {path}")
            content = path.read_text(encoding="utf-8")
            self.assertGreater(len(content.strip()), 0, f"Empty packaging deliverable: {path}")
            for label, pattern in _SECRET_TOKEN_PATTERNS:
                self.assertIsNone(
                    pattern.search(content),
                    f"{path.relative_to(REPO_ROOT)} matched forbidden {label} pattern",
                )

    def test_run_block_scanner_catches_unsafe_interpolations_and_workflows_are_clean(self) -> None:
        bad_single = "steps:\n  - run: echo ${{ inputs.rule0-ref }}\n"
        bad_multi = "steps:\n  - run: |\n      echo ${{ github.ref_name }}\n"
        bad_secret = "steps:\n  - run: |\n      twine upload -p ${{ secrets.PYPI_TOKEN }}\n"
        self.assertEqual(len(_find_unsafe_run_interpolations(bad_single)), 1)
        self.assertEqual(len(_find_unsafe_run_interpolations(bad_multi)), 1)
        self.assertEqual(len(_find_unsafe_run_interpolations(bad_secret)), 1)

        for yaml_path in (RELEASE_WORKFLOW_PATH, COMPOSITE_ACTION_PATH, RESOLVE_MAIN_WORKFLOW_PATH):
            text = yaml_path.read_text(encoding="utf-8")
            hits = _find_unsafe_run_interpolations(text)
            self.assertEqual(
                hits,
                [],
                f"{yaml_path.relative_to(REPO_ROOT)} has unsafe ${{ inputs/github/secrets }} in run: {hits}",
            )

    def test_release_workflow_structure_oidc_and_cli_gate_flags(self) -> None:
        text = RELEASE_WORKFLOW_PATH.read_text(encoding="utf-8")
        self.assertIn('"v*"', text)
        self.assertIn("workflow_dispatch:", text)
        self.assertIn("needs: verify", text)
        self.assertIn("needs: release", text)
        self.assertIn("if: vars.ENABLE_PYPI_PUBLISH == 'true'", text)
        self.assertIn("name: pypi", text)
        self.assertIn("id-token: write", text)
        self.assertIn("attestations: write", text)
        self.assertIn("actions/attest-build-provenance@v4", text)
        self.assertIn("softprops/action-gh-release@v3", text)
        self.assertIn("pypa/gh-action-pypi-publish@release/v1", text)
        self.assertNotIn("actions/checkout@v4", text)
        self.assertNotIn("actions/setup-python@v5", text)
        self.assertNotIn("actions/upload-artifact@v4", text)
        self.assertNotIn("actions/download-artifact@v4", text)
        self.assertIn("SHA256SUMS.txt", text)
        self.assertNotIn("PYPI_API_TOKEN", text)
        self.assertNotIn("TWINE_PASSWORD", text)

        # Validate every first-party rule0 CLI invocation in `verify` against its actual argparse parser.
        parser_by_script = {
            "rule0/test_audit.py": test_audit.build_parser(),
            "rule0/guard.py": guard.build_parser(),
        }
        matched_scripts = set()
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped.startswith("run: python3 rule0/"):
                continue
            tokens = shlex.split(stripped[len("run: ") :])
            self.assertEqual(tokens[0], "python3")
            script_rel = tokens[1]
            self.assertIn(script_rel, parser_by_script)
            parser_by_script[script_rel].parse_args(tokens[2:])
            matched_scripts.add(script_rel)
        self.assertEqual(matched_scripts, set(parser_by_script.keys()))

    def test_release_workflow_inline_python_happy_path(self) -> None:
        script = _extract_release_meta_python_script(RELEASE_WORKFLOW_PATH.read_text(encoding="utf-8"))
        ast.parse(script, filename="release_meta.py")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "rule0").mkdir()
            (root / "adapters" / "antigravity").mkdir(parents=True)
            (root / "pyproject.toml").write_text('[project]\nname = "rule0"\nversion = "1.2.3"\n', encoding="utf-8")
            (root / "rule0" / "__init__.py").write_text('__version__ = "1.2.3"\n', encoding="utf-8")
            (root / "adapters" / "antigravity" / "plugin.json").write_text(
                json.dumps({"name": "rule0", "version": "1.2.3"}),
                encoding="utf-8",
            )
            (root / "CHANGELOG.md").write_text(
                "# Changelog\n\n"
                "## 1.2.3 (2026-12-21)\n\n"
                "- Shipped feature A.\n\n"
                "### Upgrade Notes\n"
                "- Drop-in compatible.\n\n"
                "## 1.2.2 (2026-12-01)\n\n"
                "- Older release.\n",
                encoding="utf-8",
            )
            out_file = root / "gh_output.txt"
            env = {
                **os.environ,
                "EVENT_NAME": "push",
                "REF_TYPE": "tag",
                "REF_NAME": "v1.2.3",
                "RUNNER_TEMP": str(root),
                "GITHUB_OUTPUT": str(out_file),
            }
            proc = subprocess.run(
                [sys.executable, "-c", script],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=15.0,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            outputs = dict(
                line.split("=", 1)
                for line in out_file.read_text(encoding="utf-8").splitlines()
                if "=" in line
            )
            self.assertEqual(outputs["release_tag"], "v1.2.3")
            self.assertEqual(outputs["version"], "1.2.3")
            notes = Path(outputs["notes_path"]).read_text(encoding="utf-8")
            self.assertIn("## 1.2.3", notes)
            self.assertIn("### Upgrade Notes", notes)
            self.assertNotIn("## 1.2.2", notes)

    def test_release_workflow_inline_python_fails_closed_on_drift(self) -> None:
        script = _extract_release_meta_python_script(RELEASE_WORKFLOW_PATH.read_text(encoding="utf-8"))
        compiled = compile(script, "release_meta.py", "exec")

        cases = (
            ("tag_mismatch", "v1.2.4", "1.2.3", "1.2.3", "### Upgrade Notes\n- Ok.\n"),
            ("init_mismatch", "v1.2.3", "1.2.0", "1.2.3", "### Upgrade Notes\n- Ok.\n"),
            ("plugin_mismatch", "v1.2.3", "1.2.3", "1.2.9", "### Upgrade Notes\n- Ok.\n"),
            ("missing_upgrade_notes", "v1.2.3", "1.2.3", "1.2.3", "- Missing upgrade notes heading.\n"),
            ("bad_tag_syntax", "1.2.3", "1.2.3", "1.2.3", "### Upgrade Notes\n- Ok.\n"),
        )
        saved_cwd = Path.cwd()
        for label, tag, init_ver, plugin_ver, changelog_tail in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "rule0").mkdir()
                (root / "adapters" / "antigravity").mkdir(parents=True)
                (root / "pyproject.toml").write_text(
                    '[project]\nname = "rule0"\nversion = "1.2.3"\n',
                    encoding="utf-8",
                )
                (root / "rule0" / "__init__.py").write_text(f'__version__ = "{init_ver}"\n', encoding="utf-8")
                (root / "adapters" / "antigravity" / "plugin.json").write_text(
                    json.dumps({"name": "rule0", "version": plugin_ver}),
                    encoding="utf-8",
                )
                (root / "CHANGELOG.md").write_text(
                    f"# Changelog\n\n## 1.2.3\n\n{changelog_tail}",
                    encoding="utf-8",
                )
                out_file = root / "gh_output.txt"
                env = {
                    "EVENT_NAME": "workflow_dispatch",
                    "DISPATCH_TAG": tag,
                    "RUNNER_TEMP": str(root),
                    "GITHUB_OUTPUT": str(out_file),
                }
                stderr_buf = io.StringIO()
                try:
                    os.chdir(root)
                    with mock.patch.dict(os.environ, env, clear=True), contextlib.redirect_stderr(stderr_buf):
                        with self.assertRaises(SystemExit) as ctx:
                            exec(compiled, {"__name__": "__main__"})
                    self.assertNotEqual(ctx.exception.code, 0, f"Expected fail-closed exit for {label}")
                    self.assertIn("ERROR:", stderr_buf.getvalue())
                finally:
                    os.chdir(saved_cwd)

    def test_pre_commit_hooks_reference_valid_entrypoints_and_cli_flags(self) -> None:
        pyproject = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))
        declared_scripts = pyproject["project"]["scripts"]
        hooks = _parse_pre_commit_hooks_yaml(PRE_COMMIT_HOOKS_PATH.read_text(encoding="utf-8"))

        hook_ids = [str(h["id"]) for h in hooks]
        self.assertEqual(
            hook_ids,
            ["rule0-guard", "rule0-guard-diff", "rule0-test-audit"],
        )

        parser_by_entry = {
            "rule0-guard": guard.build_parser(),
            "rule0-test-audit": test_audit.build_parser(),
        }
        for hook in hooks:
            entry = str(hook["entry"])
            self.assertIn(entry, declared_scripts, f"Hook {hook['id']} references unknown script {entry!r}")
            self.assertEqual(hook.get("language"), "python")
            self.assertIs(hook.get("pass_filenames"), False)
            args = hook.get("args")
            self.assertIsInstance(args, list)
            assert isinstance(args, list)
            parser_by_entry[entry].parse_args([str(a) for a in args])

    def test_composite_action_inputs_env_wiring_and_cli_flags(self) -> None:
        text = COMPOSITE_ACTION_PATH.read_text(encoding="utf-8")
        self.assertIn('using: "composite"', text)
        for input_name in ("python-version:", "base-ref:", "rule0-ref:", "check-diff:", "spec-check:"):
            self.assertIn(f"  {input_name}", text)
        for env_mapping in (
            "ACTION_PATH: ${{ github.action_path }}",
            "RULE0_REF: ${{ inputs.rule0-ref }}",
            "BASE_REF: ${{ inputs.base-ref }}",
            "PR_BASE_REF: ${{ github.base_ref }}",
            "CHECK_DIFF: ${{ inputs.check-diff }}",
            "SPEC_CHECK: ${{ inputs.spec-check }}",
        ):
            self.assertIn(env_mapping, text)

        guard.build_parser().parse_args(["--repo-root", ".", "--check", "--no-cache"])
        guard.build_parser().parse_args(["--repo-root", ".", "--check-diff", "--base-ref", "origin/main"])

        # Extract and execute the composite action bash block against invalid inputs (fail-closed)
        # and against a minimal clean repository using ACTION_PATH.
        lines = text.splitlines()
        run_idx = next(i for i, ln in enumerate(lines) if ln.strip() == "run: |")
        bash_indent = len(lines[run_idx + 1]) - len(lines[run_idx + 1].lstrip(" "))
        bash_script = "\n".join(
            ln[bash_indent:] if len(ln) >= bash_indent else ""
            for ln in lines[run_idx + 1 :]
        )

        with tempfile.TemporaryDirectory() as tmp:
            consumer = Path(tmp)
            (consumer / ".agents").mkdir()
            (consumer / "src").mkdir()
            (consumer / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["src"],
                            "strict_src_dirs": ["src"],
                            "required_governance_files": [],
                        },
                    }
                ),
                encoding="utf-8",
            )
            (consumer / "src" / "app.py").write_text("VALUE = 1\n", encoding="utf-8")

            ok_proc = subprocess.run(
                ["bash", "-c", bash_script],
                cwd=consumer,
                env={
                    **os.environ,
                    "ACTION_PATH": str(REPO_ROOT),
                    "RULE0_REF": "",
                    "BASE_REF": "",
                    "PR_BASE_REF": "",
                    "CHECK_DIFF": "false",
                    "SPEC_CHECK": "auto",
                },
                capture_output=True,
                text=True,
                check=False,
                timeout=15.0,
            )
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)

            bad_ref_proc = subprocess.run(
                ["bash", "-c", bash_script],
                cwd=consumer,
                env={
                    **os.environ,
                    "ACTION_PATH": str(REPO_ROOT),
                    "RULE0_REF": "--evil-option",
                    "BASE_REF": "",
                    "PR_BASE_REF": "",
                    "CHECK_DIFF": "false",
                    "SPEC_CHECK": "false",
                },
                capture_output=True,
                text=True,
                check=False,
                timeout=15.0,
            )
            self.assertNotEqual(bad_ref_proc.returncode, 0)
            self.assertIn("Invalid rule0-ref", bad_ref_proc.stderr)

            bad_base_proc = subprocess.run(
                ["bash", "-c", bash_script],
                cwd=consumer,
                env={
                    **os.environ,
                    "ACTION_PATH": str(REPO_ROOT),
                    "RULE0_REF": "",
                    "BASE_REF": "--help",
                    "PR_BASE_REF": "",
                    "CHECK_DIFF": "true",
                    "SPEC_CHECK": "false",
                },
                capture_output=True,
                text=True,
                check=False,
                timeout=15.0,
            )
            self.assertNotEqual(bad_base_proc.returncode, 0)
            self.assertIn("Invalid base-ref", bad_base_proc.stderr)

    def test_homebrew_formula_and_distribution_docs_and_self_checks_parity(self) -> None:
        formula = HOMEBREW_FORMULA_PATH.read_text(encoding="utf-8")
        self.assertIn("class Rule0 < Formula", formula)
        self.assertIn('depends_on "python@3.12"', formula)
        self.assertIn("virtualenv_install_with_resources", formula)
        self.assertIn('license "Apache-2.0"', formula)
        self.assertIn("#{bin}/rule0-guard --help", formula)
        self.assertIn("#{bin}/rule0 --help", formula)
        for lineno, line in enumerate(formula.splitlines(), start=1):
            if re.search(r"\bv\d+\.\d+\.\d+\b", line):
                self.assertIn(
                    "rule0-version-exempt",
                    line,
                    f"docs/homebrew/rule0.rb:{lineno} pins vX.Y.Z without rule0-version-exempt",
                )

        dist_doc = DISTRIBUTION_DOC_PATH.read_text(encoding="utf-8")
        for required_topic in (
            "2026-12-21",
            "404",
            "Option A",
            "ENABLE_PYPI_PUBLISH",
            "attest-build-provenance",
            "rwalsh849/homebrew-tap",
            "homebrew-core",
            ".pre-commit-hooks.yaml",
            "uses: rwalsh849/rule0@vX.Y.Z",
            "adapters/antigravity/plugin.json",
            "Claude Code",
            "Cursor",
            "Codex",
            "GHCR",
        ):
            self.assertIn(required_topic, dist_doc)

        spec_obj = importlib.util.spec_from_file_location(
            "rule0_self_checks_packaging_test",
            REPO_ROOT / "scripts" / "rule0_self_checks.py",
        )
        assert spec_obj is not None and spec_obj.loader is not None
        self_checks_mod = importlib.util.module_from_spec(spec_obj)
        spec_obj.loader.exec_module(self_checks_mod)
        self.assertEqual(self_checks_mod.audit_repo(REPO_ROOT, None), [])

    def test_resolve_main_workflow_uses_github_token_and_clean_run_blocks(self) -> None:
        self.assertTrue(RESOLVE_MAIN_WORKFLOW_PATH.is_file())
        text = RESOLVE_MAIN_WORKFLOW_PATH.read_text(encoding="utf-8")

        # workflow_call callers omit `secrets: inherit`, so GITHUB_TOKEN / GH_TOKEN MUST use github.token
        self.assertIn("GITHUB_TOKEN: ${{ github.token }}", text)
        self.assertIn("GH_TOKEN: ${{ github.token }}", text)
        self.assertNotIn("secrets.GITHUB_TOKEN", text)

        # Zero `${{ ... }}` interpolation of any kind inside `run:` blocks
        self.assertEqual(_find_unsafe_run_interpolations(text), [])
        any_expr_hits: List[Tuple[int, str]] = []
        in_run_block = False
        run_indent = 0
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.lstrip(" ")
            indent = len(line) - len(stripped)
            if in_run_block:
                if stripped and not stripped.startswith("#") and indent <= run_indent:
                    in_run_block = False
                elif "${{" in line:
                    any_expr_hits.append((lineno, line))
                    continue
            run_match = re.match(r"^(?:-\s+)?run:\s*(.*)$", stripped)
            if run_match:
                rhs = run_match.group(1).strip()
                if rhs in ("|", ">", "|-", ">-", "|+", ">+"):
                    in_run_block = True
                    run_indent = indent
                elif "${{" in rhs:
                    any_expr_hits.append((lineno, line))
        self.assertEqual(any_expr_hits, [], f"Found ${{{{ ... }}}} interpolation in run: block: {any_expr_hits}")

        # Validate embedded Python discovery snippet parses cleanly
        py_snippet = _extract_release_meta_python_script(
            text.replace('DISCOVERY_JSON="$(python3 - <<\'PY\'', "python3 - <<'PY'")
        )
        ast.parse(py_snippet, filename="resolve_main_discovery.py")

        # Validate poweruser queue resolve CLI seam against real argparse parser when installed
        if queue is not None:
            parsed_q = queue.build_parser().parse_args(
                [
                    "--repo",
                    "acme/demo",
                    "--repo-dir",
                    ".",
                    "resolve",
                    "101",
                    "--commit",
                    "abcdef123456",
                    "--verify-on-main",
                    "--base-ref",
                    "origin/main",
                    "--summary",
                    "Auto-resolved by rule0-resolve-main backstop on push to main",
                ]
            )
            self.assertEqual(parsed_q.command, "resolve")
            self.assertTrue(parsed_q.verify_on_main)
            self.assertEqual(parsed_q.commit, "abcdef123456")

        # Extract run: | bash block, verify bash syntax and safe early-skip behavior
        lines = text.splitlines()
        run_idx = next(i for i, ln in enumerate(lines) if ln.strip() == "run: |")
        bash_indent = len(lines[run_idx + 1]) - len(lines[run_idx + 1].lstrip(" "))
        bash_script = "\n".join(
            ln[bash_indent:] if len(ln) >= bash_indent else ""
            for ln in lines[run_idx + 1 :]
        )
        syntax_proc = subprocess.run(
            ["bash", "-n", "-c", bash_script],
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )
        self.assertEqual(syntax_proc.returncode, 0, syntax_proc.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            zero_proc = subprocess.run(
                ["bash", "-c", bash_script],
                cwd=tmp,
                env={
                    **os.environ,
                    "BEFORE_SHA": "0000000000000000000000000000000000000000",
                    "HEAD_SHA": "1111111111111111111111111111111111111111",
                    "RULE0_DIR": ".rule0",
                    "RULE0_REF": "v0.19.0",
                    "DEFAULT_BRANCH": "main",
                    "GITHUB_REPO": "acme/demo",
                },
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
            self.assertEqual(zero_proc.returncode, 0, zero_proc.stderr)
            self.assertIn("Skipping backstop", zero_proc.stdout)

            same_proc = subprocess.run(
                ["bash", "-c", bash_script],
                cwd=tmp,
                env={
                    **os.environ,
                    "BEFORE_SHA": "1111111111111111111111111111111111111111",
                    "HEAD_SHA": "1111111111111111111111111111111111111111",
                    "RULE0_DIR": ".rule0",
                    "RULE0_REF": "v0.19.0",
                    "DEFAULT_BRANCH": "main",
                    "GITHUB_REPO": "acme/demo",
                },
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
            self.assertEqual(same_proc.returncode, 0, same_proc.stderr)
            self.assertIn("BEFORE_SHA equals HEAD_SHA", same_proc.stdout)

    def test_review_pack_workflow_template_is_safe_and_valid_bash(self) -> None:
        self.assertTrue(REVIEW_PACK_WORKFLOW_PATH.is_file())
        text = REVIEW_PACK_WORKFLOW_PATH.read_text(encoding="utf-8")

        self.assertIn("GH_TOKEN: ${{ github.token }}", text)
        self.assertNotIn("secrets.GITHUB_TOKEN", text)
        self.assertIn("<!-- rule0-review-receipt:begin -->", text)
        self.assertIn("--verify-receipt", text)
        from rule0 import __version__

        self.assertIn(f"v{__version__}", text)
        self.assertEqual(_find_unsafe_run_interpolations(text), [])

        lines = text.splitlines()
        run_idx = next(i for i, ln in enumerate(lines) if ln.strip() == "run: |")
        bash_indent = len(lines[run_idx + 1]) - len(lines[run_idx + 1].lstrip(" "))
        bash_script = "\n".join(
            ln[bash_indent:] if len(ln) >= bash_indent else ""
            for ln in lines[run_idx + 1 :]
        )
        syntax_proc = subprocess.run(
            ["bash", "-n", "-c", bash_script],
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )
        self.assertEqual(syntax_proc.returncode, 0, syntax_proc.stderr)

    def test_reusable_workflow_templates_support_configurable_runs_on_json(self) -> None:
        wf_paths = (
            REPO_ROOT / ".github" / "workflows" / "rule0-ci.yml",
            REPO_ROOT / "enforcement" / "github-actions" / "rule0-ci.yml",
            REPO_ROOT / "enforcement" / "github-actions" / "rule0-issue-lifecycle.yml",
            REPO_ROOT / "enforcement" / "github-actions" / "rule0-resolve-main.yml",
            REPO_ROOT / "enforcement" / "github-actions" / "rule0-review-pack.yml",
        )
        for wf_path in wf_paths:
            text = wf_path.read_text(encoding="utf-8")
            self.assertIn("runs_on_json:", text, str(wf_path))
            self.assertIn("default: '\"ubuntu-latest\"'", text, str(wf_path))
            self.assertIn(
                "runs-on: ${{ fromJSON(inputs.runs_on_json || '\"ubuntu-latest\"') }}",
                text,
                str(wf_path),
            )
            self.assertNotIn("runs-on: ubuntu-latest", text, str(wf_path))
            self.assertEqual(_find_unsafe_run_interpolations(text), [], str(wf_path))
            self.assertEqual(json.loads('"ubuntu-latest"'), "ubuntu-latest")


if __name__ == "__main__":
    unittest.main()
