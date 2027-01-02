"""Unit tests for scripts/rule0_self_checks.py (rule0 dogfooded invariants)."""

from __future__ import annotations

import ast
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from rule0.guard import audit_repo_rule0_invariants
from tests._sdid_test_helper import require_sdid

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
    (root / "rule0" / "_config_models.py").write_text(
        (REPO_ROOT / "rule0" / "_config_models.py").read_text(encoding="utf-8"),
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
        require_sdid(self)
        from sdid.spec import (
            audit_spec_graph_imports,
            audit_spec_module_coverage,
            check_index_fresh,
            query_spec_context,
            validate_spec,
        )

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

            # Pre-commit forward bump (0.12.1 staged on top of valid v0.12.0-tagged HEAD) passes without false positive
            subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "release 0.12.0"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "tag", "-f", "v0.12.0"], check=True, capture_output=True)
            _write_minimal_repo(root, version="0.12.1", readme_pin="v0.12.1", harness_pin="v0.12.1")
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

    def test_config_schema_parity_live_repo_and_no_site_packages_import(self) -> None:
        violations: list[str] = []
        self.self_checks._check_config_schema_parity(REPO_ROOT, violations)
        self.assertEqual(violations, [])

        # Guard against regressing back to importing installed `rule0.*` from site-packages
        src_path = REPO_ROOT / "scripts" / "rule0_self_checks.py"
        tree = ast.parse(src_path.read_text(encoding="utf-8"), filename=str(src_path))
        rule0_imports: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "rule0" or alias.name.startswith("rule0."):
                        rule0_imports.append(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module == "rule0" or node.module.startswith("rule0."):
                    rule0_imports.append(node.module)
        self.assertEqual(rule0_imports, [], f"scripts/rule0_self_checks.py must not import rule0: {rule0_imports}")

    def test_config_schema_parity_version_skew_uses_target_repo_models(self) -> None:
        from rule0.config import Rule0Config

        self.assertFalse(hasattr(Rule0Config, "brand_new_skew_flag"))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root)

            # Simulate version skew: target repo adds a new Rule0Config key, new local
            # inherited section dataclasses (including skip-level inheritance through a mixin,
            # Annotated/Union/pipe/whitespace string forward-ref annotations, @dataclasses.dataclass,
            # and ClassVar/InitVar/KW_ONLY non-fields) not present in host Rule0Config.
            models_path = root / "rule0" / "_config_models.py"
            models_src = models_path.read_text(encoding="utf-8")
            models_src = models_src.replace(
                "    layer_gravity: Optional[LayerGravityConfig] = None\n",
                "    layer_gravity: Optional[LayerGravityConfig] = None\n"
                "    brand_new_skew_flag: bool = False\n"
                "    _NON_FIELD_CLASSVAR: ClassVar[int] = 1\n"
                "    _NON_FIELD_INITVAR: InitVar[str] = ''\n"
                "    _: KW_ONLY\n"
                "    _kw_sentinel: ' dataclasses.KW_ONLY '\n",
                1,
            )
            models_src = models_src.replace(
                "    scorecard: ScorecardConfig = field(default_factory=ScorecardConfig)\n",
                "    scorecard: ScorecardConfig = field(default_factory=ScorecardConfig)\n"
                "    future_section: Annotated[' FutureSectionConfig ', 'meta'] = field(default_factory=FutureSectionConfig)\n"
                "    pipe_section: PipeSectionConfig | None = None\n"
                "    union_section: Union[UnionSectionConfig, None] = None\n",
                1,
            )
            models_src += (
                "\n\n@dataclasses.dataclass(frozen=True)\n"
                "class _FutureGrandBase:\n"
                "    inherited_key: str = ''\n"
                "\n\nclass _NonDataclassMixin(_FutureGrandBase):\n"
                "    mixin_ignored_attr: int = 0\n"
                "\n\n@dataclass(frozen=True)\n"
                "class FutureSectionConfig(_NonDataclassMixin):\n"
                "    section_flag: bool = False\n"
                "\n\n@dataclasses.dataclass\n"
                "class PipeSectionConfig:\n"
                "    pipe_key: bool = True\n"
                "\n\n@dataclass(frozen=True)\n"
                "class UnionSectionConfig:\n"
                "    union_key: int = 1\n"
            )
            models_path.write_text(models_src, encoding="utf-8")

            schema_path = root / "spec" / "schemas" / "rule0_config.schema.json"
            schema = json.loads(schema_path.read_text(encoding="utf-8"))
            schema["properties"]["rule0"]["properties"]["brand_new_skew_flag"] = {
                "type": "boolean",
                "default": False,
            }
            schema["properties"]["future_section"] = {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "inherited_key": {"type": "string", "default": ""},
                    "section_flag": {"type": "boolean", "default": False},
                },
            }
            schema["properties"]["pipe_section"] = {
                "type": ["object", "null"],
                "additionalProperties": False,
                "properties": {
                    "pipe_key": {"type": "boolean", "default": True},
                },
            }
            schema["properties"]["union_section"] = {
                "type": ["object", "null"],
                "additionalProperties": False,
                "properties": {
                    "union_key": {"type": "integer", "default": 1},
                },
            }
            schema_path.write_text(json.dumps(schema), encoding="utf-8")

            viols: list[str] = []
            self.self_checks._check_config_schema_parity(root, viols)
            self.assertEqual(viols, [])
            self.assertEqual(self.self_checks.audit_repo(root, None), [])

    def test_config_schema_parity_negative_and_malformed_local_models_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root)
            models_path = root / "rule0" / "_config_models.py"
            schema_path = root / "spec" / "schemas" / "rule0_config.schema.json"
            orig_models = models_path.read_text(encoding="utf-8")
            orig_schema = schema_path.read_text(encoding="utf-8")

            # 1. Local model adds a field missing from schema -> fails closed
            models_path.write_text(
                orig_models.replace(
                    "    layer_gravity: Optional[LayerGravityConfig] = None\n",
                    "    layer_gravity: Optional[LayerGravityConfig] = None\n    undocumented_flag: bool = False\n",
                    1,
                ),
                encoding="utf-8",
            )
            viols_missing_schema: list[str] = []
            self.self_checks._check_config_schema_parity(root, viols_missing_schema)
            self.assertTrue(
                any("[SelfCheckConfigSchema]" in v and "undocumented_flag" in v for v in viols_missing_schema),
                viols_missing_schema,
            )

            # 2. Schema has an extra key not in local ScorecardConfig -> fails closed
            models_path.write_text(orig_models, encoding="utf-8")
            schema_extra = json.loads(orig_schema)
            schema_extra["properties"]["scorecard"]["properties"]["phantom_key"] = {"type": "boolean"}
            schema_path.write_text(json.dumps(schema_extra), encoding="utf-8")
            viols_extra_schema: list[str] = []
            self.self_checks._check_config_schema_parity(root, viols_extra_schema)
            self.assertTrue(
                any(
                    "[SelfCheckConfigSchema]" in v and "scorecard" in v and "phantom_key" in v
                    for v in viols_extra_schema
                ),
                viols_extra_schema,
            )
            schema_path.write_text(orig_schema, encoding="utf-8")

            # 3. Missing rule0/_config_models.py -> fails closed cleanly
            models_path.unlink()
            viols_missing_file: list[str] = []
            self.self_checks._check_config_schema_parity(root, viols_missing_file)
            self.assertTrue(
                any("[SelfCheckConfigSchema]" in v and "Missing rule0/_config_models.py" in v for v in viols_missing_file),
                viols_missing_file,
            )

            # 4. Unparseable syntax in rule0/_config_models.py -> fails closed cleanly
            models_path.write_text("class Rule0Config(:\n    pass\n", encoding="utf-8")
            viols_syntax: list[str] = []
            self.self_checks._check_config_schema_parity(root, viols_syntax)
            self.assertTrue(
                any("[SelfCheckConfigSchema]" in v and "Failed parsing rule0/_config_models.py" in v for v in viols_syntax),
                viols_syntax,
            )

            # 5. External base class on a config dataclass -> fails closed cleanly
            models_path.write_text(
                orig_models.replace("class ScorecardConfig:\n", "class ScorecardConfig(ExternalBase):\n", 1),
                encoding="utf-8",
            )
            viols_ext_base: list[str] = []
            self.self_checks._check_config_schema_parity(root, viols_ext_base)
            self.assertTrue(
                any("[SelfCheckConfigSchema]" in v and "ExternalBase" in v for v in viols_ext_base),
                viols_ext_base,
            )

            # 6. Missing @dataclass decorator -> fails closed cleanly
            models_path.write_text(
                orig_models.replace("@dataclass(frozen=True)\nclass ScorecardConfig:\n", "class ScorecardConfig:\n", 1),
                encoding="utf-8",
            )
            viols_no_dc: list[str] = []
            self.self_checks._check_config_schema_parity(root, viols_no_dc)
            self.assertTrue(
                any("[SelfCheckConfigSchema]" in v and "not decorated with @dataclass" in v for v in viols_no_dc),
                viols_no_dc,
            )

            # 7. Duplicate class definition -> fails closed cleanly
            models_path.write_text(
                orig_models + "\n\n@dataclass(frozen=True)\nclass ScorecardConfig:\n    dup_key: bool = False\n",
                encoding="utf-8",
            )
            viols_dup: list[str] = []
            self.self_checks._check_config_schema_parity(root, viols_dup)
            self.assertTrue(
                any("[SelfCheckConfigSchema]" in v and "Duplicate class definition 'ScorecardConfig'" in v for v in viols_dup),
                viols_dup,
            )

            # 8. Cyclic inheritance (routed through a non-dataclass mixin) -> fails closed cleanly
            models_path.write_text(
                orig_models.replace(
                    "class ScorecardConfig:\n",
                    "class _CycleMixin(ScorecardConfig):\n    pass\n\n@dataclass(frozen=True)\nclass ScorecardConfig(_CycleMixin):\n",
                    1,
                ).replace("@dataclass(frozen=True)\nclass _CycleMixin", "class _CycleMixin", 1),
                encoding="utf-8",
            )
            viols_cycle: list[str] = []
            self.self_checks._check_config_schema_parity(root, viols_cycle)
            self.assertTrue(
                any("[SelfCheckConfigSchema]" in v and "Cyclic inheritance" in v for v in viols_cycle),
                viols_cycle,
            )

            # 9. External base wrapped inside a local non-dataclass mixin -> fails closed cleanly
            models_path.write_text(
                orig_models.replace(
                    "@dataclass(frozen=True)\nclass ScorecardConfig:\n",
                    "class _LocalExtMixin(ExternalBase):\n    pass\n\n@dataclass(frozen=True)\nclass ScorecardConfig(_LocalExtMixin):\n",
                    1,
                ),
                encoding="utf-8",
            )
            viols_wrapped_ext: list[str] = []
            self.self_checks._check_config_schema_parity(root, viols_wrapped_ext)
            self.assertTrue(
                any("[SelfCheckConfigSchema]" in v and "ExternalBase" in v for v in viols_wrapped_ext),
                viols_wrapped_ext,
            )

            # 10. Dynamically discovered local section missing @dataclass -> fails closed cleanly
            models_non_dc_sec = orig_models.replace(
                "    scorecard: ScorecardConfig = field(default_factory=ScorecardConfig)\n",
                "    scorecard: ScorecardConfig = field(default_factory=ScorecardConfig)\n"
                "    extra_sec: ExtraSectionModel = field(default_factory=ExtraSectionModel)\n",
                1,
            ) + "\n\nclass ExtraSectionModel:\n    flag: bool = False\n"
            models_path.write_text(models_non_dc_sec, encoding="utf-8")
            schema_extra_sec = json.loads(orig_schema)
            schema_extra_sec["properties"]["extra_sec"] = {
                "type": "object",
                "properties": {"flag": {"type": "boolean"}},
            }
            schema_path.write_text(json.dumps(schema_extra_sec), encoding="utf-8")
            viols_non_dc_sec: list[str] = []
            self.self_checks._check_config_schema_parity(root, viols_non_dc_sec)
            self.assertTrue(
                any(
                    "[SelfCheckConfigSchema]" in v and "ExtraSectionModel" in v and "not decorated with @dataclass" in v
                    for v in viols_non_dc_sec
                ),
                viols_non_dc_sec,
            )

            # 11. Schema object section whose ProjectConfig field points to an external type -> fails closed cleanly
            models_ext_sec = orig_models.replace(
                "    scorecard: ScorecardConfig = field(default_factory=ScorecardConfig)\n",
                "    scorecard: ScorecardConfig = field(default_factory=ScorecardConfig)\n"
                "    extra_sec: ExternalSectionType = field(default_factory=ExternalSectionType)\n",
                1,
            )
            models_path.write_text(models_ext_sec, encoding="utf-8")
            viols_ext_sec: list[str] = []
            self.self_checks._check_config_schema_parity(root, viols_ext_sec)
            self.assertTrue(
                any(
                    "[SelfCheckConfigSchema]" in v
                    and "section 'extra_sec'" in v
                    and "does not resolve to a local dataclass" in v
                    for v in viols_ext_sec
                ),
                viols_ext_sec,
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

            # Direct ${{ secrets.* }} interpolation inside workflow run: fails closed
            (root / ".github" / "workflows" / "ci.yml").write_text(
                "name: CI\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - name: Deploy\n"
                "        run: |\n"
                '          curl -H "Authorization: Bearer ${{ secrets.API_TOKEN }}" https://example.com\n',
                encoding="utf-8",
            )
            viols_sec_wf = self.self_checks.audit_repo(root, None)
            self.assertTrue(
                any("[SelfCheckCIWorkflow]" in v and "ci.yml" in v and "secrets.*" in v for v in viols_sec_wf),
                viols_sec_wf,
            )
            (root / ".github" / "workflows" / "ci.yml").unlink()

            # Root action.yml & action.yaml interpolating ${{ inputs.* }} or ${{ secrets.* }} in run: fail closed
            (root / "action.yml").write_text(
                "name: Composite\ndescription: Test\nruns:\n  using: composite\n  steps:\n"
                "    - shell: bash\n"
                "      run: |\n"
                '        echo "${{ inputs.rule0-ref }}"\n',
                encoding="utf-8",
            )
            viols_action_in = self.self_checks.audit_repo(root, None)
            self.assertTrue(
                any("[SelfCheckCIWorkflow]" in v and "action.yml" in v for v in viols_action_in),
                viols_action_in,
            )
            (root / "action.yml").unlink()

            (root / "action.yaml").write_text(
                "name: Composite\ndescription: Test\nruns:\n  using: composite\n  steps:\n"
                "    - shell: bash\n"
                "      run:\n"
                '        echo "${{ secrets.PUBLISH_TOKEN }}"\n',
                encoding="utf-8",
            )
            viols_action_sec = self.self_checks.audit_repo(root, None)
            self.assertTrue(
                any("[SelfCheckCIWorkflow]" in v and "action.yaml" in v and "secrets.*" in v for v in viols_action_sec),
                viols_action_sec,
            )

            # Passing ${{ inputs.* }} and ${{ secrets.* }} via step env: in action.yml passes cleanly
            (root / "action.yaml").unlink()
            (root / "action.yml").write_text(
                "name: Composite\ndescription: Safe\nruns:\n  using: composite\n  steps:\n"
                "    - run: |\n"
                '        echo "$SAFE_INPUT $SAFE_SECRET"\n'
                "      shell: bash\n"
                "      env:\n"
                "        SAFE_INPUT: ${{ inputs.rule0-ref }}\n"
                "        SAFE_SECRET: ${{ secrets.PUBLISH_TOKEN }}\n",
                encoding="utf-8",
            )
            self.assertEqual(self.self_checks.audit_repo(root, None), [])

    def test_missing_domain_probes_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root)
            (root / "docs" / "agents" / "DOMAIN_PROBES.md").unlink()
            viols = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckDomainProbes]" in v and "DOMAIN_PROBES.md" in v for v in viols))

    def test_domain_probes_includes_cold_audit_regression_probes(self) -> None:
        probes_text = (REPO_ROOT / "docs" / "agents" / "DOMAIN_PROBES.md").read_text(encoding="utf-8")
        for expected in (
            "## Probe 8",
            "review_receipt.schema.json",
            "additionalProperties: false",
            "## Probe 9",
            "OverflowError",
            "## Probe 10",
            "parse_yaml_subset_frontmatter",
            "DEC_FLAT_MAPPING_KEYS",
        ):
            self.assertIn(expected, probes_text)

    def test_unregistered_cli_script_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root)
            (root / "rule0" / "guard.py").write_text(
                "import argparse, sys\n"
                "from pathlib import Path\n"
                "if __package__ in (None, ''):\n"
                "    _THIS_DIR = str(Path(__file__).resolve().parent)\n"
                "    sys.path[:] = [p for p in sys.path if p and str(Path(p).resolve()) != _THIS_DIR]\n"
                "def build_parser():\n    return argparse.ArgumentParser()\n"
                "def main():\n    build_parser().parse_args()\n    return 0\n",
                encoding="utf-8",
            )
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
                "import argparse\nfrom rule0.config import load_config\n\ndef main():\n    argparse.ArgumentParser()\n    return 0\n",
                encoding="utf-8",
            )
            (root / "pyproject.toml").write_text(
                '[project]\nname = "rule0"\nversion = "0.11.0"\n\n[project.scripts]\nrule0-guard = "rule0.guard:main"\n',
                encoding="utf-8",
            )
            viols = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckCLIBootstrap]" in v and "guard.py" in v for v in viols))

        # Dynamically discover EVERY public rule0/*.py CLI defining top-level `def main(`
        # so new CLIs (like bootstrap.py and test_audit.py) can never be omitted from a hardcoded tuple.
        import ast
        from concurrent.futures import ThreadPoolExecutor
        import os
        import sys

        discovered = []
        for py_file in sorted((REPO_ROOT / "rule0").glob("*.py")):
            if py_file.name == "__init__.py" or py_file.name.startswith("_"):
                continue
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=py_file.name)
            if any(isinstance(node, ast.FunctionDef) and node.name == "main" for node in tree.body):
                discovered.append(py_file)
        discovered_names = {p.name for p in discovered}
        self.assertTrue(discovered_names)
        self.assertIn("guard.py", discovered_names)
        self.assertIn("test_audit.py", discovered_names)

        clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}

        def _probe_cli(cli_path: Path) -> tuple[str, subprocess.CompletedProcess[str]]:
            proc = subprocess.run(
                [sys.executable, str(cli_path), "--help"],
                cwd=str(REPO_ROOT / "tests"),
                env=clean_env,
                capture_output=True,
                text=True,
                check=False,
            )
            return cli_path.name, proc

        with ThreadPoolExecutor(max_workers=min(8, len(discovered))) as pool:
            results = list(pool.map(_probe_cli, discovered))
        for cli_name, proc in results:
            self.assertEqual(proc.returncode, 0, f"{cli_name} --help failed: {proc.stderr}")
            self.assertIn("usage:", proc.stdout.lower(), f"{cli_name} --help did not print usage: {proc.stdout!r}")

    def test_cli_uses_argparse_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root)
            (root / "rule0" / "guard.py").write_text("def main():\n    return 0\n", encoding="utf-8")
            (root / "pyproject.toml").write_text(
                '[project]\nname = "rule0"\nversion = "0.11.0"\n\n[project.scripts]\nrule0-guard = "rule0.guard:main"\n',
                encoding="utf-8",
            )
            viols = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckCLIHelp]" in v and "guard.py" in v for v in viols), viols)

            # Inline ArgumentParser without top-level build_parser() must fail closed
            (root / "rule0" / "guard.py").write_text(
                "import argparse, sys\n"
                "from pathlib import Path\n"
                "if __package__ in (None, ''):\n"
                "    _THIS_DIR = str(Path(__file__).resolve().parent)\n"
                "    sys.path[:] = [p for p in sys.path if p and str(Path(p).resolve()) != _THIS_DIR]\n"
                "def main():\n    argparse.ArgumentParser().parse_args()\n    return 0\n",
                encoding="utf-8",
            )
            viols_no_bp = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckCLIHelp]" in v and "build_parser" in v for v in viols_no_bp), viols_no_bp)

            # Top-level build_parser() + _THIS_DIR strip clears all CLI checks
            (root / "rule0" / "guard.py").write_text(
                "import argparse, sys\n"
                "from pathlib import Path\n"
                "if __package__ in (None, ''):\n"
                "    _THIS_DIR = str(Path(__file__).resolve().parent)\n"
                "    sys.path[:] = [p for p in sys.path if p and str(Path(p).resolve()) != _THIS_DIR]\n"
                "def build_parser():\n    return argparse.ArgumentParser()\n"
                "def main():\n    build_parser().parse_args()\n    return 0\n",
                encoding="utf-8",
            )
            self.assertEqual(self.self_checks.audit_repo(root, None), [])

    def test_no_hardcoded_origin_main_fails_closed_unless_fallback_chain(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root)
            (root / "rule0" / "guard.py").write_text(
                'def f():\n    return "origin/main"\n',
                encoding="utf-8",
            )
            viols = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckDefaultBranch]" in v and "guard.py" in v for v in viols), viols)

            (root / "rule0" / "guard.py").write_text(
                'def f():\n    for c in ("origin/main", "origin/master"):\n        pass\n    return "origin/main"\n',
                encoding="utf-8",
            )
            self.assertEqual(self.self_checks.audit_repo(root, None), [])

    def test_cli_bootstrap_strips_this_dir_and_prevents_stdlib_queue_shadowing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root)
            (root / "rule0" / "guard.py").write_text(
                "import sys\n"
                "from pathlib import Path\n"
                "if __package__ in (None, ''):\n"
                "    _THIS_ROOT = str(Path(__file__).resolve().parent.parent)\n"
                "    sys.path.insert(0, _THIS_ROOT)\n"
                "from rule0.config import load_config\n"
                "import argparse\n"
                "def main():\n    argparse.ArgumentParser()\n    return 0\n",
                encoding="utf-8",
            )
            (root / "pyproject.toml").write_text(
                '[project]\nname = "rule0"\nversion = "0.11.0"\n\n[project.scripts]\nrule0-guard = "rule0.guard:main"\n',
                encoding="utf-8",
            )
            viols = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckCLIBootstrap]" in v and "guard.py" in v for v in viols), viols)

        # Live check: executing EVERY public rule0 CLI directly as a script must NOT shadow stdlib modules
        cli_files = []
        for py_file in sorted((REPO_ROOT / "rule0").glob("*.py")):
            if py_file.name == "__init__.py" or py_file.name.startswith("_"):
                continue
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=py_file.name)
            if any(isinstance(node, ast.FunctionDef) and node.name == "main" for node in tree.body):
                cli_files.append(py_file)
        colliding_stdlib = sorted(
            set(sys.stdlib_module_names) & {p.stem for p in (REPO_ROOT / "rule0").glob("*.py")}
        )
        self.assertNotIn("queue", colliding_stdlib)
        rule0_dir_resolved = str((REPO_ROOT / "rule0").resolve())

        def _probe_shadowing(cli_path: Path) -> tuple[str, subprocess.CompletedProcess[str]]:
            probe = (
                "import importlib, pathlib, runpy, sys\n"
                f"rule0_dir = {rule0_dir_resolved!r}\n"
                f"colliding = {colliding_stdlib!r}\n"
                f"sys.argv = [{str(cli_path)!r}, '--help']\n"
                "sys.path.insert(0, rule0_dir)\n"
                f"runpy.run_path({str(cli_path)!r}, run_name='__not_main__')\n"
                "import queue as _q\n"
                "assert hasattr(_q, 'SimpleQueue'), _q.__file__\n"
                "for mod_name in colliding:\n"
                "    sys.modules.pop(mod_name, None)\n"
                "    m = importlib.import_module(mod_name)\n"
                "    mfile = getattr(m, '__file__', '') or ''\n"
                "    assert rule0_dir not in mfile, f'{mod_name} shadowed by {mfile}'\n"
            )
            proc = subprocess.run(
                [sys.executable, "-c", probe],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
            return cli_path.name, proc

        with ThreadPoolExecutor(max_workers=min(8, len(cli_files))) as pool:
            results = list(pool.map(_probe_shadowing, cli_files))
        for cli_name, proc in results:
            self.assertEqual(proc.returncode, 0, f"{cli_name}: {proc.stderr}")

    def test_reusable_ci_workflow_bash_logic_executes_submodule_broken_and_pip_modes(self) -> None:
        import shutil
        import stat

        bash = shutil.which("bash")
        if bash is None:
            self.skipTest("bash not available")

        wf_text = (REPO_ROOT / ".github" / "workflows" / "rule0-ci.yml").read_text(encoding="utf-8")
        lines = wf_text.splitlines()
        run_idx = next(i for i, ln in enumerate(lines) if ln.strip() == "run: |")
        base_indent = len(lines[run_idx]) - len(lines[run_idx].lstrip(" "))
        script_lines: list[str] = []
        for ln in lines[run_idx + 1 :]:
            if ln.strip() and (len(ln) - len(ln.lstrip(" "))) <= base_indent:
                break
            script_lines.append(ln[base_indent + 2 :] if len(ln) >= base_indent + 2 else ln.lstrip(" "))
        script = "\n".join(script_lines) + "\n"

        def _make_stub_bin(bin_dir: Path, log_path: Path) -> None:
            bin_dir.mkdir(parents=True, exist_ok=True)
            py_stub = bin_dir / "python3"
            py_stub.write_text(
                "#!/bin/sh\n"
                f"echo \"python3 $*\" >> {str(log_path)!r}\n"
                "exit 0\n",
                encoding="utf-8",
            )
            py_stub.chmod(py_stub.stat().st_mode | stat.S_IXUSR)
            rg_stub = bin_dir / "rule0-guard"
            rg_stub.write_text(
                "#!/bin/sh\n"
                f"echo \"rule0-guard $*\" >> {str(log_path)!r}\n"
                "exit 0\n",
                encoding="utf-8",
            )
            rg_stub.chmod(rg_stub.stat().st_mode | stat.S_IXUSR)

        def _run_wf(repo_dir: Path, bin_dir: Path, *, rule0_dir: str, rule0_ref: str = "v0.16.2") -> subprocess.CompletedProcess[str]:
            env = {
                "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
                "RULE0_DIR": rule0_dir,
                "RULE0_REF": rule0_ref,
                "BASE_REF": "HEAD",
                "PR_BASE_REF": "",
            }
            return subprocess.run([bash, "-c", script], cwd=str(repo_dir), env=env, capture_output=True, text=True, check=False, timeout=10.0)

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            # Case A: submodule present
            r_sub = base / "sub"
            (r_sub / ".rule0" / "rule0").mkdir(parents=True)
            (r_sub / ".rule0" / "rule0" / "guard.py").write_text("# stub\n", encoding="utf-8")
            b_sub, l_sub = base / "bin_sub", base / "log_sub.txt"
            _make_stub_bin(b_sub, l_sub)
            p_sub = _run_wf(r_sub, b_sub, rule0_dir=".rule0")
            self.assertEqual(p_sub.returncode, 0, p_sub.stderr)
            calls_sub = l_sub.read_text(encoding="utf-8")
            self.assertIn("python3 .rule0/rule0/guard.py --repo-root . --check --no-cache", calls_sub)
            self.assertNotIn("pip install", calls_sub)

            # Case B: broken submodule declared in .gitmodules
            r_brk = base / "brk"
            r_brk.mkdir()
            (r_brk / ".gitmodules").write_text('[submodule ".rule0"]\n\tpath = .rule0\n\turl = https://example.com/r.git\n', encoding="utf-8")
            b_brk, l_brk = base / "bin_brk", base / "log_brk.txt"
            _make_stub_bin(b_brk, l_brk)
            p_brk = _run_wf(r_brk, b_brk, rule0_dir=".rule0")
            self.assertNotEqual(p_brk.returncode, 0)
            self.assertIn("missing rule0/guard.py", p_brk.stderr)
            self.assertFalse(l_brk.exists())

            # Case C: non-submodule pip mode
            r_pip = base / "pip_mode"
            r_pip.mkdir()
            b_pip, l_pip = base / "bin_pip", base / "log_pip.txt"
            _make_stub_bin(b_pip, l_pip)
            p_pip = _run_wf(r_pip, b_pip, rule0_dir="", rule0_ref="v0.16.2")
            self.assertEqual(p_pip.returncode, 0, p_pip.stderr)
            calls_pip = l_pip.read_text(encoding="utf-8")
            self.assertIn("pip install --no-cache-dir --quiet git+https://github.com/rwalsh849/rule0.git@v0.16.2", calls_pip)
            self.assertIn("rule0-guard --repo-root . --check --no-cache", calls_pip)

            # Case D: unsafe RULE0_REF rejected before pip
            for bad_ref in ("../evil", "-e foo", ""):
                b_bad, l_bad = base / f"bin_bad_{abs(hash(bad_ref))}", base / f"log_bad_{abs(hash(bad_ref))}.txt"
                _make_stub_bin(b_bad, l_bad)
                p_bad = _run_wf(r_pip, b_bad, rule0_dir="", rule0_ref=bad_ref)
                self.assertNotEqual(p_bad.returncode, 0, bad_ref)
                self.assertIn("Invalid rule0_ref", p_bad.stderr, bad_ref)
                self.assertFalse(l_bad.exists(), bad_ref)

    def test_mocked_cli_seam_self_check_catches_unparsed_mock_runner(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root)
            (root / "tests").mkdir()
            (root / "rule0" / "guard.py").write_text(
                "import argparse, sys\n"
                "from pathlib import Path\n"
                "if __package__ in (None, ''):\n"
                "    _THIS_DIR = str(Path(__file__).resolve().parent)\n"
                "    sys.path[:] = [p for p in sys.path if p and str(Path(p).resolve()) != _THIS_DIR]\n"
                "def build_parser():\n    return argparse.ArgumentParser()\n"
                "def main():\n    build_parser().parse_args()\n    return 0\n",
                encoding="utf-8",
            )
            (root / "pyproject.toml").write_text(
                '[project]\nname = "rule0"\nversion = "0.11.0"\n\n[project.scripts]\nrule0-guard = "rule0.guard:main"\n',
                encoding="utf-8",
            )
            (root / "tests" / "test_seam.py").write_text(
                "def fake_runner(cmd):\n    return cmd == ['python3', 'guard.py']\n",
                encoding="utf-8",
            )
            viols = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckCLISeamTest]" in v and "test_seam.py" in v for v in viols), viols)

    def test_unused_config_field_self_check_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root)
            # Mirror the real rule0/_config_models.py + rule0/config.py re-export split (#286)
            (root / "rule0" / "_config_models.py").write_text(
                "from dataclasses import dataclass\n"
                "@dataclass(frozen=True)\n"
                "class Rule0Config:\n"
                "    used_key: bool = True\n"
                "    str_only_key: bool = False\n"
                "    kw_only_key: bool = False\n"
                "    dead_key: bool = False\n",
                encoding="utf-8",
            )
            (root / "rule0" / "config.py").write_text(
                "from rule0._config_models import Rule0Config as Rule0Config\n",
                encoding="utf-8",
            )
            (root / "rule0" / "guard.py").write_text(
                "def check(cfg, *, kw_only_key=False):\n"
                "    label = 'str_only_key'\n"
                "    return cfg.used_key, label, kw_only_key\n",
                encoding="utf-8",
            )
            viols = self.self_checks.audit_repo(root, None)
            self.assertTrue(
                any("[SelfCheckUnusedConfigField]" in v and "Rule0Config.dead_key" in v for v in viols),
                viols,
            )
            self.assertTrue(
                any("[SelfCheckUnusedConfigField]" in v and "Rule0Config.str_only_key" in v for v in viols),
                viols,
            )
            self.assertTrue(
                any("[SelfCheckUnusedConfigField]" in v and "Rule0Config.kw_only_key" in v for v in viols),
                viols,
            )
            unused_viols = [v for v in viols if "[SelfCheckUnusedConfigField]" in v]
            self.assertFalse(any("used_key" in v for v in unused_viols), unused_viols)

            # Fail closed if config dataclasses move out of tracked files (0 fields discovered)
            (root / "rule0" / "_config_models.py").unlink()
            viols_empty = self.self_checks.audit_repo(root, None)
            self.assertTrue(
                any("[SelfCheckUnusedConfigField]" in v and "Discovered 0 config fields" in v for v in viols_empty),
                viols_empty,
            )

    def test_canonical_git_diff_and_workflow_standalone_self_checks_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root)
            (root / "rule0" / "guard.py").write_text(
                "BAD_CMD = ['git', '-C', '.', 'diff', '--unified=0']\n",
                encoding="utf-8",
            )
            (root / "enforcement" / "github-actions" / "rule0-review-pack.yml").write_text(
                "name: Review Pack\n"
                "jobs:\n"
                "  j:\n"
                "    steps:\n"
                "      - uses: actions/setup-python@v7\n"
                "        with:\n"
                "          python-version: ${{ inputs.python_version }}\n"
                "      - run: |\n"
                "          RULE0_DIR=\"${RULE0_DIR-.rule0}\"\n",
                encoding="utf-8",
            )
            viols = self.self_checks.audit_repo(root, None)
            self.assertTrue(
                any("[SelfCheckCanonicalGitDiff]" in v and "rule0/guard.py" in v for v in viols),
                viols,
            )
            self.assertTrue(
                any("[SelfCheckWorkflowStandalone]" in v and "inputs.python_version" in v for v in viols),
                viols,
            )
            self.assertTrue(
                any("[SelfCheckWorkflowStandalone]" in v and "RULE0_DIR" in v for v in viols),
                viols,
            )

    def test_unannotated_git_dir_self_check_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root)
            (root / "rule0" / "guard.py").write_text(
                "CMD_BAD = ['git', 'rev-parse', '--git-dir']\n"
                "CMD_COMMON = ['git', 'rev-parse', '--git-common-dir']\n"
                "CMD_LOCAL = ['git', 'rev-parse', '--git-dir']  # rule0-worktree-local-gitdir\n",
                encoding="utf-8",
            )
            (root / "rule0" / "_guard_hooks.py").write_text(
                "FLAGS = {'--git-dir', '--work-tree'}\n",
                encoding="utf-8",
            )
            (root / "README.md").write_text(
                (root / "README.md").read_text(encoding="utf-8") + "Helper: `_guard_hooks.py`.\n",
                encoding="utf-8",
            )
            viols = self.self_checks.audit_repo(root, None)
            gitdir_viols = [v for v in viols if "[SelfCheckGitCommonDir]" in v]
            self.assertEqual(len(gitdir_viols), 1, viols)
            self.assertIn("rule0/guard.py:L1", gitdir_viols[0])

    def test_readme_pypi_links_and_pypi_eq_pin_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root, version="0.11.0", readme_pin="v0.11.0", harness_pin="v0.11.0")
            base_readme = (root / "README.md").read_text(encoding="utf-8")

            # 1. Relative file link in README.md breaks on PyPI and fails closed
            (root / "README.md").write_text(
                base_readme + "See [`HARNESS_INTEGRATION.md`](HARNESS_INTEGRATION.md).\n",
                encoding="utf-8",
            )
            viols_rel = self.self_checks.audit_repo(root, None)
            self.assertTrue(
                any("[SelfCheckReadmeLinks]" in v and "'HARNESS_INTEGRATION.md'" in v for v in viols_rel),
                viols_rel,
            )

            # 2. Unpinned main ref, missing file, or blob->directory mismatch fails closed
            (root / "README.md").write_text(
                base_readme
                + "Unpinned: [doc](https://github.com/rwalsh849/rule0/blob/main/HARNESS_INTEGRATION.md)\n"
                + "Missing: [gone](https://github.com/rwalsh849/rule0/blob/v0.11.0/missing.md)\n"
                + "DirAsBlob: [ex](https://github.com/rwalsh849/rule0/blob/v0.11.0/examples)\n",
                encoding="utf-8",
            )
            viols_gh = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckReadmeLinks]" in v and "'main'" in v for v in viols_gh), viols_gh)
            self.assertTrue(any("[SelfCheckReadmeLinks]" in v and "'missing.md'" in v for v in viols_gh), viols_gh)
            self.assertTrue(any("[SelfCheckReadmeLinks]" in v and "'examples'" in v for v in viols_gh), viols_gh)

            # 3. Stale rule0==X.Y.Z PyPI pin fails closed
            (root / "README.md").write_text(
                base_readme + 'Install: `pip install "rule0==0.10.0"`\n',
                encoding="utf-8",
            )
            viols_eq = self.self_checks.audit_repo(root, None)
            self.assertTrue(
                any("[SelfCheckVersionPin]" in v and "rule0==0.10.0" in v for v in viols_eq),
                viols_eq,
            )

            # 4. Tag-pinned HTTPS blob/tree links, same-page #anchors, and fenced code blocks pass cleanly
            (root / "README.md").write_text(
                base_readme
                + 'Install: `pip install "rule0==0.11.0"`\n'
                + "Anchor: [Section](#overview)\n"
                + "File: [`HARNESS_INTEGRATION.md`](https://github.com/rwalsh849/rule0/blob/v0.11.0/HARNESS_INTEGRATION.md)\n"
                + "Dir: [`examples/`](https://github.com/rwalsh849/rule0/tree/v0.11.0/examples)\n"
                + "```markdown\n[example](relative/in/codeblock.md)\n```\n",
                encoding="utf-8",
            )
            self.assertEqual(self.self_checks.audit_repo(root, None), [])

    def test_pyproject_rejects_pypi_disallowed_direct_url_dependencies(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root, version="1.0.1", readme_pin="v1.0.1", harness_pin="v1.0.1")

            # Direct URL inside optional-dependencies fails closed with [SelfCheckPyPI]
            (root / "pyproject.toml").write_text(
                '[project]\nname = "rule0"\nversion = "1.0.1"\n'
                '[project.optional-dependencies]\n'
                'sdid = ["rule0-sdid @ git+https://github.com/rwalsh849/rule0-sdid.git"]\n',
                encoding="utf-8",
            )
            viols_opt = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckPyPI]" in v and "optional-dependencies" in v for v in viols_opt), viols_opt)

            # Direct URL inside core dependencies also fails closed
            (root / "pyproject.toml").write_text(
                '[project]\nname = "rule0"\nversion = "1.0.1"\n'
                'dependencies = ["pkg @ https://example.com/pkg.whl"]\n',
                encoding="utf-8",
            )
            viols_core = self.self_checks.audit_repo(root, None)
            self.assertTrue(any("[SelfCheckPyPI]" in v and "[project].dependencies" in v for v in viols_core), viols_core)

            # Standard PyPI version specifier passes cleanly
            (root / "pyproject.toml").write_text(
                '[project]\nname = "rule0"\nversion = "1.0.1"\n'
                '[project.optional-dependencies]\n'
                'sdid = ["rule0-sdid>=0.1.1"]\n',
                encoding="utf-8",
            )
            self.assertEqual(self.self_checks.audit_repo(root, None), [])

    def test_companion_poweruser_cli_invocation_parity_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_minimal_repo(root)
            skill_md = root / "skills" / "session-shutdown-check" / "SKILL.md"
            skill_md.parent.mkdir(parents=True, exist_ok=True)

            # Invalid fenced + inline `poweruser worktree --repo-root . audit` fails closed (#341)
            skill_md.write_text(
                "# SSC\n\n```bash\npoweruser worktree --repo-root . audit\n```\n\n"
                "- Check via `poweruser worktree --repo-root . audit`\n",
                encoding="utf-8",
            )
            viols_bad = self.self_checks.audit_repo(root, None)
            cli_viols = [v for v in viols_bad if "[SelfCheckCompanionCli]" in v]
            self.assertEqual(len(cli_viols), 2, viols_bad)

            # Valid invocations (`poweruser worktree --primary-repo .`, `poweruser quota-audit --hours 5`) pass cleanly
            skill_md.write_text(
                "# SSC\n\n```bash\npoweruser worktree --primary-repo .\npoweruser quota-audit --hours 5\n```\n\n"
                "- Check via `poweruser worktree --primary-repo .` and `poweruser quota-audit --include-children`\n",
                encoding="utf-8",
            )
            self.assertEqual(self.self_checks.audit_repo(root, None), [])

            # Slash-delimited subcommand shorthand: valid choices pass, invalid choices & bad flags fail closed
            import argparse
            from types import SimpleNamespace

            fake_queue_parser = argparse.ArgumentParser(prog="poweruser queue")
            sub = fake_queue_parser.add_subparsers(dest="command", required=True)
            p_list = sub.add_parser("list")
            p_list.add_argument("--state", default="open")
            p_claim = sub.add_parser("claim")
            p_claim.add_argument("issue")
            fake_mod = SimpleNamespace(build_parser=lambda: fake_queue_parser)
            real_import = self.self_checks.importlib.import_module

            def _fake_import(name: str, package: str | None = None) -> object:
                if name == "poweruser.queue":
                    return fake_mod
                return real_import(name, package)

            with patch.object(self.self_checks.importlib, "import_module", side_effect=_fake_import):
                # Valid slash shorthand `list/claim` passes even though `claim` requires positional `issue`
                skill_md.write_text(
                    "# Queue\n\n- Use `poweruser queue list/claim` and `poweruser queue list --state open`\n",
                    encoding="utf-8",
                )
                self.assertEqual(self.self_checks.audit_repo(root, None), [])

                # Invalid subcommand inside slash shorthand (`next`) fails closed
                skill_md.write_text(
                    "# Queue\n\n- Use `poweruser queue list/next/claim`\n",
                    encoding="utf-8",
                )
                viols_bad_sub = self.self_checks.audit_repo(root, None)
                self.assertTrue(
                    any("[SelfCheckCompanionCli]" in v and "next" in v for v in viols_bad_sub),
                    viols_bad_sub,
                )

                # Bad flag trailing valid slash shorthand still fails closed
                skill_md.write_text(
                    "# Queue\n\n- Use `poweruser queue list/claim --nonexistent-flag`\n",
                    encoding="utf-8",
                )
                viols_bad_flag = self.self_checks.audit_repo(root, None)
                self.assertTrue(
                    any("[SelfCheckCompanionCli]" in v and "--nonexistent-flag" in v for v in viols_bad_flag),
                    viols_bad_flag,
                )


if __name__ == "__main__":
    unittest.main()
