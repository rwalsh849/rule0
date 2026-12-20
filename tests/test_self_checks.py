"""Unit tests for scripts/rule0_self_checks.py (rule0 dogfooded invariants)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from rule0.guard import audit_repo_rule0_invariants
from rule0.spec import (
    audit_spec_graph_imports,
    audit_spec_module_coverage,
    check_index_fresh,
    query_spec_context,
    validate_spec,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_self_checks():
    mod_path = REPO_ROOT / "scripts" / "rule0_self_checks.py"
    spec = importlib.util.spec_from_file_location("test_rule0_self_checks_mod", mod_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _write_minimal_repo(
    root: Path,
    *,
    version: str = "0.11.0",
    init_version: str | None = None,
    pyproject_version: str | None = None,
    readme_pin: str = "v0.11.0",
    harness_pin: str = "v0.11.0",
    adopt_pin: str | None = None,
    include_changelog_entry: bool = True,
    include_upgrade_notes: bool = True,
) -> None:
    (root / "adapters" / "antigravity").mkdir(parents=True, exist_ok=True)
    (root / "rule0").mkdir(parents=True, exist_ok=True)
    (root / "examples" / "trackers").mkdir(parents=True, exist_ok=True)
    (root / "enforcement" / "github-actions").mkdir(parents=True, exist_ok=True)
    (root / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
    (root / "spec" / "schemas").mkdir(parents=True, exist_ok=True)
    (root / ".agents").mkdir(parents=True, exist_ok=True)
    (root / "docs" / "agents").mkdir(parents=True, exist_ok=True)
    (root / "skills" / "adopt-rule0").mkdir(parents=True, exist_ok=True)
    (root / "adapters" / "antigravity" / "plugin.json").write_text(
        json.dumps({"name": "rule0", "version": version}),
        encoding="utf-8",
    )
    eff_init_ver = version if init_version is None else init_version
    init_body = f'__version__ = "{eff_init_ver}"\n' if eff_init_ver else ""
    (root / "rule0" / "__init__.py").write_text(init_body, encoding="utf-8")
    eff_py_ver = version if pyproject_version is None else pyproject_version
    (root / "pyproject.toml").write_text(
        f'[project]\nname = "rule0"\nversion = "{eff_py_ver}"\n',
        encoding="utf-8",
    )
    changelog_body = "# Changelog\n\n"
    if include_changelog_entry:
        changelog_body += f"## {version} — Release\n\n- Something changed.\n"
        if include_upgrade_notes:
            changelog_body += "\n### Upgrade Notes\n- Drop-in compatible.\n"
    else:
        changelog_body += "## 0.0.1 — Old\n\n### Upgrade Notes\n- Old.\n"
    (root / "CHANGELOG.md").write_text(changelog_body, encoding="utf-8")
    (root / "rule0" / "guard.py").write_text("OK = True\n", encoding="utf-8")
    (root / "examples" / "trackers" / "linear_tracker.py").write_text("OK = True\n", encoding="utf-8")
    readme_line = f"Pin to `{readme_pin}`.\n" if readme_pin else "No pin here.\n"
    harness_line = f"Pin to `{harness_pin}`.\n" if harness_pin else "No pin here.\n"
    eff_adopt_pin = f"v{version}" if adopt_pin is None else adopt_pin
    wf_body = (
        "name: Rule 0 Gate (Reusable)\n"
        "permissions:\n"
        "  contents: read\n"
        "jobs:\n"
        "  check:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: Run\n"
        "        env:\n"
        "          RULE0_DIR: ${{ inputs.rule0_path }}\n"
        "        run: |\n"
        '          echo "$RULE0_DIR"\n'
    )
    (root / "enforcement" / "github-actions" / "rule0-ci.yml").write_text(
        f"# uses: rwalsh849/rule0/.github/workflows/rule0-ci.yml@v{version}\n{wf_body}",
        encoding="utf-8",
    )
    (root / ".github" / "workflows" / "rule0-ci.yml").write_text(wf_body, encoding="utf-8")
    (root / "spec" / "schemas" / "rule0_config.schema.json").write_text(
        (REPO_ROOT / "spec" / "schemas" / "rule0_config.schema.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (root / ".agents" / "rule0.json").write_text(
        json.dumps({"schema_version": "1.0"}),
        encoding="utf-8",
    )
    (root / "docs" / "agents" / "DOMAIN_PROBES.md").write_text(
        "# Domain Probes\n\n- Probe 1\n",
        encoding="utf-8",
    )
    (root / "skills" / "adopt-rule0" / "SKILL.md").write_text(
        f"uses: rwalsh849/rule0/.github/workflows/rule0-ci.yml@{eff_adopt_pin}\n",
        encoding="utf-8",
    )
    (root / "README.md").write_text(
        readme_line + "Modules: `guard.py`.\nExamples: `examples/trackers/` (`examples/trackers/linear_tracker.py`).\n",
        encoding="utf-8",
    )
    (root / "HARNESS_INTEGRATION.md").write_text(
        harness_line + "Templates: `examples/trackers/linear_tracker.py`.\n",
        encoding="utf-8",
    )


def _init_git(root: Path) -> None:
    subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "Test User"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "commit", "-m", "init"], check=True, capture_output=True)


class TestRule0SelfChecks(unittest.TestCase):
    def setUp(self) -> None:
        self.self_checks = _load_self_checks()

    def test_real_repo_passes_self_checks(self) -> None:
        self.assertEqual(audit_repo_rule0_invariants(REPO_ROOT, use_cache=False), [])

    def test_real_repo_sdid_spec_valid_fresh_and_covered(self) -> None:
        validated = validate_spec(REPO_ROOT)
        self.assertTrue(validated["ok"], validated["errors"])
        fresh = check_index_fresh(REPO_ROOT)
        self.assertTrue(fresh["ok"], fresh["errors"])
        self.assertEqual(audit_spec_graph_imports(REPO_ROOT), [])
        self.assertEqual(audit_spec_module_coverage(REPO_ROOT, check_ambiguous=True), [])
        ctx = query_spec_context(REPO_ROOT, ["rule0/guard.py"])
        self.assertTrue(ctx["ok"], ctx.get("errors"))
        self.assertIn("guard_engine", [n["id"] for n in ctx["nodes"]])

    def test_version_pin_mismatch_missing_and_corrupt_manifest_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root, version="0.11.0", readme_pin="v0.10.0", harness_pin="v0.11.0")
            viols = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckVersionPin]" in v and "README.md" in v for v in viols))

            _write_minimal_repo(root, version="0.11.0", readme_pin="v0.11.0", harness_pin="")
            viols_miss = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckVersionPin]" in v and "HARNESS_INTEGRATION.md" in v for v in viols_miss))

            (root / "adapters" / "antigravity" / "plugin.json").write_text("{bad json", encoding="utf-8")
            viols_bad = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckVersion]" in v for v in viols_bad))

    def test_head_tag_mismatch_and_version_downgrade_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root, version="0.11.0", readme_pin="v0.11.0", harness_pin="v0.11.0")
            _init_git(root)
            subprocess.run(["git", "-C", str(root), "tag", "v0.12.0"], check=True, capture_output=True)

            # HEAD tagged v0.12.0 while files say 0.11.0
            viols_head = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckReleaseTag]" in v and "v0.12.0" in v for v in viols_head))

            # New commit ahead of v0.12.0 while files are still 0.11.0 (downgrade)
            (root / "NOTES.md").write_text("next\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "NOTES.md"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "next"], check=True, capture_output=True)
            viols_down = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckReleaseTag]" in v and "older than" in v for v in viols_down))

            # Bumping all canonical files to 0.12.0 clears the gate
            _write_minimal_repo(root, version="0.12.0", readme_pin="v0.12.0", harness_pin="v0.12.0")
            self.assertEqual(self.self_checks.audit_repo(root, None), [])

    def test_layout_drift_catches_undocumented_module_profile_and_template(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root)
            (root / "rule0" / "new_mod.py").write_text("X = 1\n", encoding="utf-8")
            (root / "examples" / "new-profile").mkdir(parents=True)
            (root / "examples" / "trackers" / "jira_tracker.py").write_text("X = 1\n", encoding="utf-8")

            viols = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("rule0/new_mod.py" in v for v in viols))
            self.assertTrue(any("examples/new-profile/" in v for v in viols))
            self.assertTrue(any("examples/trackers/jira_tracker.py" in v and "README.md" in v for v in viols))
            self.assertTrue(
                any("examples/trackers/jira_tracker.py" in v and "HARNESS_INTEGRATION.md" in v for v in viols)
            )

    def test_pyproject_mismatch_and_changelog_upgrade_notes_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root, version="0.11.1", pyproject_version="0.10.0", readme_pin="v0.11.1", harness_pin="v0.11.1")
            viols_py = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckVersion]" in v and "pyproject.toml" in v for v in viols_py))

            _write_minimal_repo(root, version="0.11.1", readme_pin="v0.11.1", harness_pin="v0.11.1", include_changelog_entry=False)
            viols_cl_miss = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckChangelog]" in v and "## 0.11.1" in v for v in viols_cl_miss))

            _write_minimal_repo(root, version="0.11.1", readme_pin="v0.11.1", harness_pin="v0.11.1", include_upgrade_notes=False)
            viols_up_miss = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckChangelog]" in v and "### Upgrade Notes" in v for v in viols_up_miss))

            _write_minimal_repo(root, version="0.11.1", readme_pin="v0.11.1", harness_pin="v0.11.1")
            self.assertEqual(self.self_checks.audit_repo(root, None), [])

    def test_package_init_version_and_adopt_pin_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root, version="0.11.1", init_version="0.10.0", readme_pin="v0.11.1", harness_pin="v0.11.1")
            viols_stale = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckVersion]" in v and "rule0/__init__.py" in v for v in viols_stale))

            _write_minimal_repo(root, version="0.11.1", init_version="", readme_pin="v0.11.1", harness_pin="v0.11.1")
            viols_missing = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckVersion]" in v and "rule0/__init__.py" in v for v in viols_missing))

            _write_minimal_repo(root, version="0.11.1", readme_pin="v0.11.1", harness_pin="v0.11.1", adopt_pin="v0.10.0")
            viols_adopt = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckVersionPin]" in v and "skills/adopt-rule0/SKILL.md" in v for v in viols_adopt))

    def test_repo_wide_scan_catches_new_file_stale_pin_and_respects_exemptions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root, version="0.11.0", readme_pin="v0.11.0", harness_pin="v0.11.0")

            # 1. Brand-new file with stale pin fails closed
            new_skill = root / "skills" / "new-skill" / "SKILL.md"
            new_skill.parent.mkdir(parents=True, exist_ok=True)
            new_skill.write_text("uses: rwalsh849/rule0/.github/workflows/rule0-ci.yml@v0.10.0\n", encoding="utf-8")
            viols_stale = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckVersionPin]" in v and "skills/new-skill/SKILL.md" in v for v in viols_stale))

            # 2. Inline exemption clears the violation
            new_skill.write_text(
                "Historical note: v0.10.0 behavior. <!-- rule0-version-exempt -->\n",
                encoding="utf-8",
            )
            self.assertEqual(self.self_checks.audit_repo(root, None), [])

            # 3. Matching pin in a new file passes cleanly
            guide = root / "docs" / "guide.md"
            guide.parent.mkdir(parents=True, exist_ok=True)
            guide.write_text("Pin to @v0.11.0.\n", encoding="utf-8")
            self.assertEqual(self.self_checks.audit_repo(root, None), [])

            # 4. Historical mention in spec/decisions/ passes without an inline marker
            dec = root / "spec" / "decisions" / "DEC-001.md"
            dec.parent.mkdir(parents=True, exist_ok=True)
            dec.write_text("Caught at v0.10.0.\n", encoding="utf-8")
            self.assertEqual(self.self_checks.audit_repo(root, None), [])

    def test_config_schema_parity_and_instance_validation_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root)
            self.assertEqual(self.self_checks.audit_repo(root, None), [])

            # Unknown key in .agents/rule0.json fails closed
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "bogus_key": True}),
                encoding="utf-8",
            )
            viols_unknown = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckConfigSchema]" in v and "bogus_key" in v for v in viols_unknown))

            # Missing key in schema fails closed
            (root / ".agents" / "rule0.json").write_text(json.dumps({"schema_version": "1.0"}), encoding="utf-8")
            schema_path = root / "spec" / "schemas" / "rule0_config.schema.json"
            schema = json.loads(schema_path.read_text(encoding="utf-8"))
            del schema["properties"]["ledger"]["properties"]["mlflow_uri_env_var"]
            schema_path.write_text(json.dumps(schema), encoding="utf-8")
            viols_missing = self.self_checks.audit_repo(root, None)
            self.assertTrue(
                any("[SelfCheckConfigSchema]" in v and "mlflow_uri_env_var" in v for v in viols_missing)
            )

    def test_ci_workflow_parity_and_input_injection_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root)

            # Drifted workflow body fails closed
            hosted = root / ".github" / "workflows" / "rule0-ci.yml"
            orig_body = hosted.read_text(encoding="utf-8")
            hosted.write_text(orig_body.replace("permissions:\n  contents: read\n", ""), encoding="utf-8")
            viols_drift = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckCIWorkflow]" in v and "drifted" in v for v in viols_drift))

            # Direct ${{ inputs.* }} interpolation inside run: fails closed
            injected = orig_body.replace('echo "$RULE0_DIR"', 'echo "${{ inputs.rule0_path }}"')
            hosted.write_text(injected, encoding="utf-8")
            (root / "enforcement" / "github-actions" / "rule0-ci.yml").write_text(
                f"# uses: rwalsh849/rule0/.github/workflows/rule0-ci.yml@v0.11.0\n{injected}",
                encoding="utf-8",
            )
            viols_inj = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckCIWorkflow]" in v and "inputs.*/github.*" in v for v in viols_inj))

            # Direct ${{ github.base_ref }} interpolation inside ci.yml run: fails closed
            hosted.write_text(orig_body, encoding="utf-8")
            (root / "enforcement" / "github-actions" / "rule0-ci.yml").write_text(
                f"# uses: rwalsh849/rule0/.github/workflows/rule0-ci.yml@v0.11.0\n{orig_body}",
                encoding="utf-8",
            )
            (root / ".github" / "workflows" / "ci.yml").write_text(
                "name: CI\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
                '      - run: echo "origin/${{ github.base_ref }}"\n',
                encoding="utf-8",
            )
            viols_gh = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckCIWorkflow]" in v and "ci.yml" in v for v in viols_gh))

    def test_missing_domain_probes_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root)
            (root / "docs" / "agents" / "DOMAIN_PROBES.md").unlink()
            viols = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckDomainProbes]" in v and "DOMAIN_PROBES.md" in v for v in viols))

    def test_unregistered_cli_script_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root)
            (root / "rule0" / "guard.py").write_text("def main():\n    return 0\n", encoding="utf-8")
            viols = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckCLIScripts]" in v and "rule0.guard:main" in v for v in viols))

            (root / "pyproject.toml").write_text(
                '[project]\nname = "rule0"\nversion = "0.11.0"\n\n[project.scripts]\nrule0-guard = "rule0.guard:main"\n',
                encoding="utf-8",
            )
            self.assertEqual(self.self_checks.audit_repo(root, None), [])

    def test_cli_script_sys_path_bootstrap_and_real_clis_run_direct(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root)
            (root / "rule0" / "guard.py").write_text(
                "from rule0.config import load_config\n\ndef main():\n    return 0\n",
                encoding="utf-8",
            )
            (root / "pyproject.toml").write_text(
                '[project]\nname = "rule0"\nversion = "0.11.0"\n\n[project.scripts]\nrule0-guard = "rule0.guard:main"\n',
                encoding="utf-8",
            )
            viols = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckCLIBootstrap]" in v and "guard.py" in v for v in viols))

        # Every real rule0 CLI with `def main(` must run directly as `python3 rule0/<mod>.py --help`
        import os
        import sys

        clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        for cli_name in ("guard.py", "spec.py", "ledger.py", "split_audit.py", "queue.py", "train.py", "worktree.py"):
            cli_path = REPO_ROOT / "rule0" / cli_name
            proc = subprocess.run(
                [sys.executable, str(cli_path), "--help"],
                cwd=str(REPO_ROOT / "tests"),
                env=clean_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"{cli_name} --help failed: {proc.stderr}")


if __name__ == "__main__":
    unittest.main()
