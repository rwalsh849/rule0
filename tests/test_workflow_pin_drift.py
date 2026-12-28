"""Unit tests for pyproject.toml vs .github/workflows/rule0-*.yml version-pin drift (#336)."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import unittest

from rule0._guard_advise import build_adoption_advice
from rule0._guard_assets import audit_workflow_version_pin_drift
from rule0.config import ConfigError, load_config
from rule0.guard import audit_repo_rule0_invariants, main as guard_main


def _write_repo(
    root: Path,
    *,
    pyproject_text: str | None = None,
    workflows: dict[str, str] | None = None,
    rule0_cfg: dict | None = None,
) -> None:
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "src" / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    cfg_doc = {
        "schema_version": "1.0",
        "rule0": {
            "scan_dirs": ["src"],
            "strict_src_dirs": ["src"],
            "check_unsafe_path_strip": True,
            **(rule0_cfg or {}),
        },
    }
    cfg_path = root / ".agents" / "rule0.json"
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(json.dumps(cfg_doc, indent=2) + "\n", encoding="utf-8")
    if pyproject_text is not None:
        (root / "pyproject.toml").write_text(pyproject_text, encoding="utf-8")
    if workflows:
        wf_dir = root / ".github" / "workflows"
        wf_dir.mkdir(parents=True, exist_ok=True)
        for name, body in workflows.items():
            (wf_dir / name).write_text(body, encoding="utf-8")


class TestWorkflowVersionPinDrift(unittest.TestCase):
    def test_exact_match_produces_zero_drifts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _write_repo(
                root,
                pyproject_text=(
                    '[project]\nname = "demo"\nversion = "0.1.0"\n'
                    'dependencies = []\n'
                    '[project.optional-dependencies]\n'
                    'dev = ["rule0==2.3.5", "rule0-poweruser==0.2.6; python_version >= \'3.12\'"]\n'
                ),
                workflows={
                    "rule0-ci.yml": (
                        "name: Rule 0 CI\n"
                        "on:\n"
                        "  workflow_call:\n"
                        "    inputs:\n"
                        "      rule0_ref:\n"
                        '        default: "v2.3.5"\n'
                        "        type: string\n"
                        "jobs:\n"
                        "  check:\n"
                        "    steps:\n"
                        "      - env:\n"
                        "          RULE0_REF: ${{ inputs.rule0_ref }}\n"
                        "        run: |\n"
                        '          RULE0_REF="${RULE0_REF:-v2.3.5}"\n'
                    ),
                    "rule0-issue-lifecycle.yml": (
                        "name: Rule 0 Lifecycle\n"
                        "# poweruser_ref: \"v0.1.0\" comment examples are ignored\n"
                        "on:\n"
                        "  workflow_call:\n"
                        "    inputs:\n"
                        "      poweruser_ref:\n"
                        '        default: ""\n'
                        "        type: string\n"
                        "env:\n"
                        '  DEFAULT_POWERUSER_REF: "v0.2.6"\n'
                        "jobs:\n"
                        "  sync:\n"
                        "    steps:\n"
                        "      - env:\n"
                        "          POWERUSER_REF: ${{ inputs.poweruser_ref }}\n"
                        "        run: |\n"
                        '          POWERUSER_REF="${POWERUSER_REF:-$DEFAULT_POWERUSER_REF}"\n'
                    ),
                },
                rule0_cfg={"check_workflow_version_pins": True},
            )
            self.assertEqual(audit_workflow_version_pin_drift(root), [])
            self.assertEqual(audit_repo_rule0_invariants(root, use_cache=False), [])
            advice = build_adoption_advice(root)
            rec_ids = [r["id"] for r in advice["recommendations"]]
            self.assertNotIn("workflow_version_pin_drift", rec_ids)

    def test_drifted_input_default_and_shell_fallback_and_env_default(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _write_repo(
                root,
                pyproject_text=(
                    '[project]\nname = "demo"\nversion = "0.1.0"\n'
                    'dependencies = ["rule0==2.3.5"]\n'
                    '[dependency-groups]\n'
                    'dev = ["rule0_poweruser == 0.2.6"]\n'
                ),
                workflows={
                    "rule0-review-pack.yml": (
                        "name: Review Pack\n"
                        "on:\n"
                        "  workflow_call:\n"
                        "    inputs:\n"
                        "      rule0_ref:\n"
                        '        default: "v2.3.4"\n'
                        "        type: string\n"
                        "jobs:\n"
                        "  pack:\n"
                        "    steps:\n"
                        "      - run: |\n"
                        '          RULE0_REF="${RULE0_REF:-v2.3.3}"\n'
                    ),
                    "rule0-issue-lifecycle.yml": (
                        "name: Lifecycle\n"
                        "env:\n"
                        '  DEFAULT_POWERUSER_REF: "v0.2.5"\n'
                        "jobs:\n"
                        "  sync:\n"
                        "    steps:\n"
                        "      - env:\n"
                        "          POWERUSER_REF: ${{ inputs.poweruser_ref || 'v0.2.4' }}\n"
                        "        run: |\n"
                        '          POWERUSER_REF="${POWERUSER_REF:-v0.2.3}"\n'
                    ),
                },
            )
            drifts = audit_workflow_version_pin_drift(root)
            summary = [(d["file"], d["package"], d["kind"], d["actual_ref"], d["expected_ref"]) for d in drifts]
            self.assertEqual(
                summary,
                [
                    (".github/workflows/rule0-issue-lifecycle.yml", "rule0-poweruser", "env_default", "v0.2.5", "v0.2.6"),
                    (".github/workflows/rule0-issue-lifecycle.yml", "rule0-poweruser", "env_default", "v0.2.4", "v0.2.6"),
                    (".github/workflows/rule0-issue-lifecycle.yml", "rule0-poweruser", "shell_fallback", "v0.2.3", "v0.2.6"),
                    (".github/workflows/rule0-review-pack.yml", "rule0", "input_default", "v2.3.4", "v2.3.5"),
                    (".github/workflows/rule0-review-pack.yml", "rule0", "shell_fallback", "v2.3.3", "v2.3.5"),
                ],
            )

            # `--advise` surfaces drift automatically as high-priority actionable_followup
            out_json = io.StringIO()
            with redirect_stdout(out_json):
                rc = guard_main(["--repo-root", str(root), "--advise", "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(out_json.getvalue())
            drift_recs = [r for r in payload["recommendations"] if r["id"] == "workflow_version_pin_drift"]
            self.assertEqual(len(drift_recs), 1)
            self.assertEqual(drift_recs[0]["priority"], "high")
            self.assertEqual(drift_recs[0]["category"], "actionable_followup")
            self.assertEqual(len(drift_recs[0]["drifts"]), 5)

            # Text `--advise` prints indented drift lines
            out_txt = io.StringIO()
            with redirect_stdout(out_txt):
                rc_txt = guard_main(["--repo-root", str(root), "--advise"])
            self.assertEqual(rc_txt, 0)
            self.assertIn("[WorkflowVersionPinDrift]", out_txt.getvalue())
            self.assertIn("rule0-review-pack.yml:L6", out_txt.getvalue())

            # `--check` is non-breaking by default (`check_workflow_version_pins: false`)
            self.assertEqual(audit_repo_rule0_invariants(root, use_cache=False), [])

            # Opting into `check_workflow_version_pins: true` fails closed on `--check`
            cfg_path = root / ".agents" / "rule0.json"
            doc = json.loads(cfg_path.read_text(encoding="utf-8"))
            doc["rule0"]["check_workflow_version_pins"] = True
            cfg_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
            violations = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertEqual(len(violations), 5)
            self.assertTrue(all(v.startswith("[WorkflowVersionPinDrift]") for v in violations))

    def test_caller_with_input_and_uses_ref_and_poetry_pins(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _write_repo(
                root,
                pyproject_text=(
                    "[tool.poetry.group.dev.dependencies]\n"
                    'rule0 = "==2.3.5"\n'
                    'rule0-poweruser = { version = "==0.2.6" }\n'
                ),
                workflows={
                    "rule0-ci.yml": (
                        "name: Caller\n"
                        "jobs:\n"
                        "  gate:\n"
                        "    uses: rwalsh849/rule0/.github/workflows/rule0-ci.yml@v2.3.4\n"
                        "    with:\n"
                        '      rule0_ref: "v2.3.4"\n'
                        '      poweruser_ref: "v0.2.5"\n'
                    ),
                },
            )
            drifts = audit_workflow_version_pin_drift(root)
            kinds = [(d["package"], d["kind"], d["actual_ref"]) for d in drifts]
            self.assertEqual(
                kinds,
                [
                    ("rule0", "uses_ref", "v2.3.4"),
                    ("rule0", "with_input", "v2.3.4"),
                    ("rule0-poweruser", "with_input", "v0.2.5"),
                ],
            )

    def test_sha_pinned_refs_and_explicit_exemptions_are_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            full_sha = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
            short_sha = "deadbeef"
            _write_repo(
                root,
                pyproject_text=(
                    '[project]\nname = "demo"\nversion = "0.1.0"\n'
                    'dependencies = ["rule0==2.3.5", "rule0-poweruser==0.2.6"]\n'
                ),
                workflows={
                    "rule0-ci.yml": (
                        "name: SHA Pinned\n"
                        "on:\n"
                        "  workflow_call:\n"
                        "    inputs:\n"
                        "      rule0_ref:\n"
                        f'        default: "{full_sha}"\n'
                        "      poweruser_ref:\n"
                        '        default: "v0.2.0" # rule0-version-exempt (pinned for migration)\n'
                        "jobs:\n"
                        "  gate:\n"
                        f"    uses: rwalsh849/rule0/.github/workflows/rule0-ci.yml@{full_sha}\n"
                        "    steps:\n"
                        "      - run: |\n"
                        f'          RULE0_REF="${{RULE0_REF:-{short_sha}}}"\n'
                        '          POWERUSER_REF="${POWERUSER_REF:-v0.1.9}" # rule0-version-exempt\n'
                    ),
                },
                rule0_cfg={"check_workflow_version_pins": True},
            )
            self.assertEqual(audit_workflow_version_pin_drift(root), [])
            self.assertEqual(audit_repo_rule0_invariants(root, use_cache=False), [])

    def test_non_exact_specs_and_repos_without_copied_workflows_are_clean_noops(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            # 1. No .github/workflows/rule0-*.yml at all (only non-rule0 workflow)
            _write_repo(
                root,
                pyproject_text='[project]\nname = "demo"\nversion = "0.1.0"\ndependencies = ["rule0==2.3.5"]\n',
                workflows={
                    "ci.yml": 'name: CI\nenv:\n  RULE0_REF: "v1.0.0"\n',
                },
                rule0_cfg={"check_workflow_version_pins": True},
            )
            self.assertEqual(audit_workflow_version_pin_drift(root), [])

            # 2. Range/compatible/wildcard/URL specs in pyproject.toml are ignored cleanly
            _write_repo(
                root,
                pyproject_text=(
                    '[project]\nname = "demo"\nversion = "0.1.0"\n'
                    'dependencies = ["rule0>=2.3.0", "rule0~=2.3.5", "rule0-poweruser==0.2.*"]\n'
                ),
                workflows={
                    "rule0-ci.yml": (
                        "name: Rule 0 CI\n"
                        "on:\n"
                        "  workflow_call:\n"
                        "    inputs:\n"
                        "      rule0_ref:\n"
                        '        default: "v2.0.0"\n'
                    ),
                },
                rule0_cfg={"check_workflow_version_pins": True},
            )
            self.assertEqual(audit_workflow_version_pin_drift(root), [])

            # 3. No pyproject.toml at all
            (root / "pyproject.toml").unlink()
            self.assertEqual(audit_workflow_version_pin_drift(root), [])

    def test_config_rejects_non_bool_check_workflow_version_pins_and_skips_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _write_repo(root, rule0_cfg={"check_workflow_version_pins": "yes"})
            with self.assertRaises(ConfigError):
                load_config(root)

        if os.name != "nt":
            with tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                _write_repo(
                    root,
                    pyproject_text='[project]\nname = "demo"\nversion = "0.1.0"\ndependencies = ["rule0==2.3.5"]\n',
                )
                outside = root / "outside.yml"
                outside.write_text('env:\n  RULE0_REF: "v1.0.0"\n', encoding="utf-8")
                wf_dir = root / ".github" / "workflows"
                wf_dir.mkdir(parents=True, exist_ok=True)
                (wf_dir / "rule0-symlink.yml").symlink_to(outside)
                self.assertEqual(audit_workflow_version_pin_drift(root), [])


if __name__ == "__main__":
    unittest.main()
