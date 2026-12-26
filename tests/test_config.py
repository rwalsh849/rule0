"""Unit tests for rule0.config fail-closed loading and validation."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from rule0.config import ConfigError, load_config

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestConfig(unittest.TestCase):
    def test_loads_self_and_reference_examples(self) -> None:
        self_cfg = load_config(REPO_ROOT, require_config=True)
        self.assertEqual(self_cfg.repo_name, "rule0")
        self.assertIn("rule0", self_cfg.rule0.scan_dirs)

        minimal_cfg = load_config(
            REPO_ROOT,
            config_path=REPO_ROOT / "examples" / "minimal" / "rule0.json",
        )
        self.assertEqual(minimal_cfg.repo_name, "my-service")
        self.assertFalse(minimal_cfg.rule0.enforce_dependabot_gate)
        self.assertEqual(minimal_cfg.queue.extra, {})
        self.assertFalse(minimal_cfg.spec.enforce_module_coverage)

        single_cfg = load_config(
            REPO_ROOT,
            config_path=REPO_ROOT / "examples" / "single-package" / "rule0.json",
        )
        self.assertEqual(single_cfg.github_repo, "acme/sample-service")
        self.assertEqual(single_cfg.venv_candidates[0], ".local_env/venv")
        self.assertFalse(single_cfg.rule0.enforce_dependabot_gate)
        self.assertEqual(single_cfg.rule0.extra_checks_module, "scripts/rule0_repo_checks.py")

        mono_cfg = load_config(
            REPO_ROOT,
            config_path=REPO_ROOT / "examples" / "monorepo" / "rule0.json",
        )
        self.assertEqual(mono_cfg.github_repo, "acme/web-platform")
        self.assertTrue(mono_cfg.rule0.check_inline_vocab_in_diff)
        self.assertTrue(mono_cfg.rule0.enforce_dependabot_gate)
        self.assertIn("area:api", mono_cfg.queue.extra["area_labels"])

    def test_fail_closed_on_unknown_keys_and_bad_schema(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / ".agents" / "rule0.json"
            cfg_path.parent.mkdir(parents=True)

            cfg_path.write_text(json.dumps({"schema_version": "1.0", "bogus": 1}), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(root)

            cfg_path.write_text(json.dumps({"schema_version": "2.0"}), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(root)

            cfg_path.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(root)

    def test_require_config_fails_closed_when_absent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            default_cfg = load_config(root, require_config=False)
            self.assertEqual(default_cfg.repo_name, root.name)
            with self.assertRaises(ConfigError):
                load_config(root, require_config=True)

    def test_v031_airgap_and_min_python_version_parsing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / ".agents" / "rule0.json"
            cfg_path.parent.mkdir(parents=True)

            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "min_python_version": [3, 14],
                            "check_runtime_airgap": True,
                            "check_dockerignore_airgap": True,
                            "forbidden_runtime_prefixes": [".rule0/", ".agents/", "internal/"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_config(root, require_config=True)
            self.assertEqual(cfg.rule0.min_python_version, (3, 14))
            self.assertTrue(cfg.rule0.check_runtime_airgap)
            self.assertTrue(cfg.rule0.check_dockerignore_airgap)
            self.assertIn("internal/", cfg.rule0.forbidden_runtime_prefixes)

            # Fail-closed on invalid min_python_version values
            for bad_val in ([3], [3, "14"], [2, 7], [True, 12], "3.14"):
                cfg_path.write_text(
                    json.dumps({"schema_version": "1.0", "rule0": {"min_python_version": bad_val}}),
                    encoding="utf-8",
                )
                with self.assertRaises(ConfigError):
                    load_config(root, require_config=True)

    def test_v040_ratchet_caps_locked_clean_paths_and_domain_probes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / ".agents" / "rule0.json"
            cfg_path.parent.mkdir(parents=True)

            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "domain_probes_doc": "docs/PROBES.md",
                            "locked_clean_paths": ["src/core", "src/auth.py"],
                            "ratchet_caps": {"broad_except": 5, "private_import": 0},
                        },
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_config(root, require_config=True)
            self.assertEqual(cfg.rule0.domain_probes_doc, "docs/PROBES.md")
            self.assertEqual(cfg.rule0.locked_clean_paths, ("src/core", "src/auth.py"))
            self.assertEqual(cfg.rule0.ratchet_caps, {"broad_except": 5, "private_import": 0})

            for bad_caps in (
                {"unknown_cat": 1},
                {"broad_except": -1},
                {"broad_except": True},
                {"broad_except": "2"},
                ["broad_except"],
            ):
                cfg_path.write_text(
                    json.dumps({"schema_version": "1.0", "rule0": {"ratchet_caps": bad_caps}}),
                    encoding="utf-8",
                )
                with self.assertRaises(ConfigError):
                    load_config(root, require_config=True)

    def test_v050_spec_section_parsing_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / ".agents" / "rule0.json"
            cfg_path.parent.mkdir(parents=True)

            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "spec": {
                            "spec_dir": "custom_spec",
                            "ledger_paths": ["data/eval/*/experiment_ledger.jsonl", "experiments/ledger.jsonl"],
                            "enforce_graph_imports": True,
                        },
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_config(root, require_config=True)
            self.assertEqual(cfg.spec.spec_dir, "custom_spec")
            self.assertEqual(
                cfg.spec.ledger_paths,
                ("data/eval/*/experiment_ledger.jsonl", "experiments/ledger.jsonl"),
            )
            self.assertTrue(cfg.spec.enforce_graph_imports)

            for bad_spec in (
                {"unknown_key": 1},
                {"enforce_graph_imports": "yes"},
                {"ledger_paths": "not-a-list"},
                {"spec_dir": ""},
            ):
                cfg_path.write_text(json.dumps({"schema_version": "1.0", "spec": bad_spec}), encoding="utf-8")
                with self.assertRaises(ConfigError):
                    load_config(root, require_config=True)

    def test_sdid_drift_prevention_spec_config_defaults_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / ".agents" / "rule0.json"
            cfg_path.parent.mkdir(parents=True)

            # Brownfield-safe defaults when omitted
            cfg_path.write_text(json.dumps({"schema_version": "1.0", "spec": {}}), encoding="utf-8")
            default_cfg = load_config(root, require_config=True)
            self.assertFalse(default_cfg.spec.enforce_module_coverage)
            self.assertFalse(default_cfg.spec.enforce_unique_module_ownership)
            self.assertEqual(default_cfg.spec.module_coverage_ignore_globs, ("**/__init__.py",))
            self.assertFalse(default_cfg.spec.require_spec_touch_on_new_module)

            # Explicit values including empty ignore list
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "spec": {
                            "enforce_module_coverage": True,
                            "enforce_unique_module_ownership": True,
                            "module_coverage_ignore_globs": [],
                            "require_spec_touch_on_new_module": True,
                        },
                    }
                ),
                encoding="utf-8",
            )
            explicit_cfg = load_config(root, require_config=True)
            self.assertTrue(explicit_cfg.spec.enforce_module_coverage)
            self.assertTrue(explicit_cfg.spec.enforce_unique_module_ownership)
            self.assertEqual(explicit_cfg.spec.module_coverage_ignore_globs, ())
            self.assertTrue(explicit_cfg.spec.require_spec_touch_on_new_module)

            # Fail-closed validation on bad types
            for bad_spec in (
                {"enforce_module_coverage": "yes"},
                {"enforce_unique_module_ownership": 1},
                {"module_coverage_ignore_globs": "not-a-list"},
                {"module_coverage_ignore_globs": ["", "src/__init__.py"]},
                {"require_spec_touch_on_new_module": "true"},
            ):
                cfg_path.write_text(json.dumps({"schema_version": "1.0", "spec": bad_spec}), encoding="utf-8")
                with self.assertRaises(ConfigError):
                    load_config(root, require_config=True)

    def test_multi_lang_and_pluggable_tracker_config_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / ".agents" / "rule0.json"
            cfg_path.parent.mkdir(parents=True)

            # Defaults
            cfg_path.write_text(json.dumps({"schema_version": "1.0"}), encoding="utf-8")
            default_cfg = load_config(root, require_config=True)
            self.assertEqual(default_cfg.rule0.extra_check_commands, ())
            self.assertEqual(default_cfg.spec.source_extensions, (".py",))
            self.assertEqual(default_cfg.queue.tracker_backend, "github")
            self.assertEqual(default_cfg.queue.integration_branch, "integrate/train")
            self.assertFalse(default_cfg.queue.enforce_issue_claim_on_push)
            self.assertEqual(default_cfg.queue.extra, {})

            # Valid custom values with normalization & deduplication
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "extra_check_commands": [["npx", "tsc", "--noEmit"], ["golangci-lint", "run"]],
                        },
                        "spec": {
                            "source_extensions": [".TS", ".tsx", ".ts", ".Go"],
                        },
                        "queue": {
                            "tracker_backend": "custom",
                            "local_queue_relpath": ".agents/tasks.jsonl",
                            "tracker_module": "scripts/linear_tracker.py",
                        },
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_config(root, require_config=True)
            self.assertEqual(
                cfg.rule0.extra_check_commands,
                (("npx", "tsc", "--noEmit"), ("golangci-lint", "run")),
            )
            self.assertEqual(cfg.spec.source_extensions, (".ts", ".tsx", ".go"))
            self.assertEqual(cfg.queue.tracker_backend, "custom")
            self.assertEqual(cfg.queue.extra["local_queue_relpath"], ".agents/tasks.jsonl")
            self.assertEqual(cfg.queue.extra["tracker_module"], "scripts/linear_tracker.py")

            # Valid local backend without tracker_module
            cfg_path.write_text(
                json.dumps({"schema_version": "1.0", "queue": {"tracker_backend": "local"}}),
                encoding="utf-8",
            )
            self.assertEqual(load_config(root, require_config=True).queue.tracker_backend, "local")

            # Fail-closed rejections
            bad_docs = [
                {"schema_version": "1.0", "rule0": {"extra_check_commands": "eslint ."}},
                {"schema_version": "1.0", "rule0": {"extra_check_commands": [[]]}},
                {"schema_version": "1.0", "rule0": {"extra_check_commands": [["eslint", " "]]}},
                {"schema_version": "1.0", "rule0": {"extra_check_commands": [["eslint", 123]]}},
                {"schema_version": "1.0", "spec": {"source_extensions": []}},
                {"schema_version": "1.0", "spec": {"source_extensions": ["ts"]}},
                {"schema_version": "1.0", "spec": {"source_extensions": ["."]}},
                {"schema_version": "1.0", "spec": {"source_extensions": ["./ts"]}},
                {"schema_version": "1.0", "spec": {"source_extensions": [".t s"]}},
                {"schema_version": "1.0", "spec": {"source_extensions": [123]}},
                {"schema_version": "1.0", "queue": {"tracker_backend": "jira"}},
                {"schema_version": "1.0", "queue": {"unknown_queue_typo": True}},
            ]
            for bad in bad_docs:
                cfg_path.write_text(json.dumps(bad), encoding="utf-8")
                with self.assertRaises(ConfigError, msg=f"Expected ConfigError for {bad!r}"):
                    load_config(root, require_config=True)

    def test_level3_hardening_config_fields_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir = root / ".agents"
            cfg_dir.mkdir()
            cfg_path = cfg_dir / "rule0.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"extra_check_command_timeout_seconds": 30},
                        "train": {
                            "test_command": ["npm", "test"],
                            "extra_validation_commands": [["npm", "run", "lint"], "echo ok"],
                        },
                        "worktree": {"auto_sync_fresh_worktree": True, "default_branch": "master"},
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_config(root, require_config=True)
            self.assertEqual(cfg.rule0.extra_check_command_timeout_seconds, 30)
            self.assertEqual(cfg.train.extra["test_command"], ["npm", "test"])
            self.assertEqual(cfg.train.extra["extra_validation_commands"], [["npm", "run", "lint"], "echo ok"])
            self.assertTrue(cfg.worktree.extra["auto_sync_fresh_worktree"])
            self.assertEqual(cfg.worktree.default_branch, "master")

            # plugins.poweruser overlay populates core queue/train/worktree fields when top-level omits them
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "plugins": {
                            "poweruser": {
                                "queue": {"integration_branch": "integrate/next", "enforce_issue_claim_on_push": True},
                                "train": {"base_branch": "integrate/next", "worker_verify_mode": "targeted"},
                                "worktree": {"default_branch": "trunk", "protected_branches": ["trunk", "release"]},
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            pu_cfg = load_config(root, require_config=True)
            self.assertEqual(pu_cfg.queue.integration_branch, "integrate/next")
            self.assertTrue(pu_cfg.queue.enforce_issue_claim_on_push)
            self.assertEqual(pu_cfg.train.base_branch, "integrate/next")
            self.assertEqual(pu_cfg.train.worker_verify_mode, "targeted")
            self.assertEqual(pu_cfg.worktree.default_branch, "trunk")
            self.assertEqual(pu_cfg.worktree.protected_branches, ("trunk", "release"))

            bad_docs = [
                {"schema_version": "1.0", "rule0": {"extra_check_command_timeout_seconds": 0}},
                {"schema_version": "1.0", "train": {"worker_verify_mode": "invalid"}},
                {"schema_version": "1.0", "train": {"unknown_train_typo": 1}},
                {"schema_version": "1.0", "worktree": {"unknown_worktree_typo": True}},
                {"schema_version": "1.0", "worktree": {"default_branch": ""}},
                {"schema_version": "1.0", "ledger": {"require_split_audit_for_promoted": "yes"}},
                {"schema_version": "1.0", "ledger": {"check_prf1_consistency": "no"}},
                {"schema_version": "1.0", "ledger": {"jump_warning_pp": 0}},
                {"schema_version": "1.0", "ledger": {"jump_warning_pp": True}},
            ]
            for bad in bad_docs:
                cfg_path.write_text(json.dumps(bad), encoding="utf-8")
                with self.assertRaises(ConfigError, msg=f"Expected ConfigError for {bad!r}"):
                    load_config(root, require_config=True)

            # Valid ledger split_audit settings
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "ledger": {
                            "require_split_audit_for_promoted": True,
                            "check_prf1_consistency": False,
                            "split_audit_legacy_run_ids": ["old-run-1"],
                            "jump_warning_pp": 15.0,
                        },
                    }
                ),
                encoding="utf-8",
            )
            lcfg = load_config(root, require_config=True).ledger
            self.assertTrue(lcfg.require_split_audit_for_promoted)
            self.assertFalse(lcfg.check_prf1_consistency)
            self.assertEqual(lcfg.split_audit_legacy_run_ids, ("old-run-1",))
            self.assertEqual(lcfg.jump_warning_pp, 15.0)

            # Non-finite JSON constants (NaN / Infinity) fail closed
            for raw_bad in (
                '{"schema_version": "1.0", "ledger": {"jump_warning_pp": NaN}}',
                '{"schema_version": "1.0", "ledger": {"jump_warning_pp": Infinity}}',
            ):
                cfg_path.write_text(raw_bad, encoding="utf-8")
                with self.assertRaises(ConfigError, msg=f"Expected ConfigError for {raw_bad}"):
                    load_config(root, require_config=True)

    def test_test_audit_section_parsing_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / ".agents" / "rule0.json"
            cfg_path.parent.mkdir(parents=True)

            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "test_audit": {
                            "test_dirs": ["tests", "integration_tests"],
                            "max_total_seconds": 15.0,
                            "max_test_seconds": 2.0,
                            "top_n": 5,
                            "check_sleep_calls": False,
                            "max_sleep_seconds": 0.5,
                            "max_subprocesses_per_test": 8,
                            "junit_xml_paths": ["reports/junit.xml"],
                            "baseline_path": "reports/timing_baseline.json",
                            "max_regression_pct": 20.0,
                            "min_regression_delta_seconds": 0.3,
                            "exempt_tests": ["tests.test_slow.TestSlow.test_big"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            tcfg = load_config(root, require_config=True).test_audit
            self.assertEqual(tcfg.test_dirs, ("tests", "integration_tests"))
            self.assertEqual(tcfg.max_total_seconds, 15.0)
            self.assertEqual(tcfg.max_test_seconds, 2.0)
            self.assertEqual(tcfg.top_n, 5)
            self.assertFalse(tcfg.check_sleep_calls)
            self.assertEqual(tcfg.max_subprocesses_per_test, 8)
            self.assertEqual(tcfg.junit_xml_paths, ("reports/junit.xml",))
            self.assertEqual(tcfg.baseline_path, "reports/timing_baseline.json")

            for bad in (
                {"schema_version": "1.0", "test_audit": {"unknown_key": 1}},
                {"schema_version": "1.0", "test_audit": {"max_total_seconds": -1}},
                {"schema_version": "1.0", "test_audit": {"max_total_seconds": True}},
                {"schema_version": "1.0", "test_audit": {"max_test_seconds": 0}},
                {"schema_version": "1.0", "test_audit": {"top_n": 0}},
                {"schema_version": "1.0", "test_audit": {"max_subprocesses_per_test": False}},
                {"schema_version": "1.0", "test_audit": {"max_regression_pct": -5}},
                {"schema_version": "1.0", "worktree": {"default_branch": "origin/"}},
                {"schema_version": "1.0", "worktree": {"default_branch": "refs/heads/"}},
                {"schema_version": "1.0", "spec": {"hazards_dir": ""}},
                {"schema_version": "1.0", "spec": {"hazards_dir": 123}},
            ):
                cfg_path.write_text(json.dumps(bad), encoding="utf-8")
                with self.assertRaises(ConfigError, msg=f"Expected ConfigError for {bad!r}"):
                    load_config(root, require_config=True)

            cfg_path.write_text(
                json.dumps({"schema_version": "1.0", "spec": {"hazards_dir": "spec/hazards"}}),
                encoding="utf-8",
            )
            self.assertEqual(load_config(root, require_config=True).spec.hazards_dir, "spec/hazards")

    def test_pr_refspec_template_subprocess_timeout_and_max_module_lines(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / ".agents" / "rule0.json"
            cfg_path.parent.mkdir(parents=True)
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"check_subprocess_timeout": True, "max_module_lines": 1500},
                        "train": {"pr_refspec_template": "merge-requests/{pr}/head"},
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_config(root, require_config=True)
            self.assertTrue(cfg.rule0.check_subprocess_timeout)
            self.assertEqual(cfg.rule0.max_module_lines, 1500)
            self.assertEqual(cfg.train.extra["pr_refspec_template"], "merge-requests/{pr}/head")

            for bad in (
                {"schema_version": "1.0", "rule0": {"check_subprocess_timeout": "yes"}},
                {"schema_version": "1.0", "rule0": {"max_module_lines": 10}},
                {"schema_version": "1.0", "rule0": {"max_module_lines": True}},
            ):
                cfg_path.write_text(json.dumps(bad), encoding="utf-8")
                with self.assertRaises(ConfigError, msg=f"Expected ConfigError for {bad!r}"):
                    load_config(root, require_config=True)

    def test_allow_intra_package_private_imports_parsing_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / ".agents" / "rule0.json"
            cfg_path.parent.mkdir(parents=True)

            # Default is False
            self.assertFalse(load_config(root).rule0.allow_intra_package_private_imports)

            cfg_path.write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"allow_intra_package_private_imports": True}}),
                encoding="utf-8",
            )
            self.assertTrue(load_config(root, require_config=True).rule0.allow_intra_package_private_imports)

            cfg_path.write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"allow_intra_package_private_imports": "yes"}}),
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError):
                load_config(root, require_config=True)

    def test_ledger_split_audit_scoping_parsing_and_overlap_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / ".agents" / "rule0.json"
            cfg_path.parent.mkdir(parents=True)

            # Defaults are empty tuples (backwards-compatible: all promoted rows enforced)
            default_ledger = load_config(root).ledger
            self.assertEqual(default_ledger.split_audit_required_phases, ())
            self.assertEqual(default_ledger.split_audit_exempt_phases, ())
            self.assertEqual(default_ledger.split_audit_required_run_kinds, ())
            self.assertEqual(default_ledger.split_audit_exempt_run_kinds, ())

            # Valid disjoint configuration with whitespace trimming
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "ledger": {
                            "require_split_audit_for_promoted": True,
                            "split_audit_required_phases": [" ml_train ", "ml_eval"],
                            "split_audit_exempt_phases": ["physics_sim"],
                            "split_audit_required_run_kinds": ["ml_eval"],
                            "split_audit_exempt_run_kinds": ["system_bench", "fault_matrix"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            lcfg = load_config(root, require_config=True).ledger
            self.assertEqual(lcfg.split_audit_required_phases, ("ml_train", "ml_eval"))
            self.assertEqual(lcfg.split_audit_exempt_phases, ("physics_sim",))
            self.assertEqual(lcfg.split_audit_required_run_kinds, ("ml_eval",))
            self.assertEqual(lcfg.split_audit_exempt_run_kinds, ("system_bench", "fault_matrix"))

            # Fail-closed on contradictory overlaps and bad types
            bad_ledger_configs = [
                {
                    "split_audit_required_phases": ["ml_eval", "ml_train"],
                    "split_audit_exempt_phases": [" ml_eval "],
                },
                {
                    "split_audit_required_run_kinds": ["ml_eval"],
                    "split_audit_exempt_run_kinds": ["system_bench", "ml_eval"],
                },
                {"split_audit_required_phases": "ml_eval"},
                {"split_audit_exempt_phases": [""]},
                {"split_audit_required_run_kinds": [123]},
                {"split_audit_exempt_run_kinds": ["   "]},
            ]
            for bad in bad_ledger_configs:
                cfg_path.write_text(
                    json.dumps({"schema_version": "1.0", "ledger": bad}),
                    encoding="utf-8",
                )
                with self.assertRaises(ConfigError, msg=f"Expected ConfigError for {bad!r}"):
                    load_config(root, require_config=True)

    def test_cross_repo_leak_guard_config_parsing_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / ".agents" / "rule0.json"
            cfg_path.parent.mkdir(parents=True)

            # Fail-closed defaults when omitted
            default_cfg = load_config(root).rule0
            self.assertTrue(default_cfg.enforce_cross_repo_leak_guard)
            self.assertEqual(default_cfg.private_repo_tokens, ())

            # Valid explicit values including trimmed tokens
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "enforce_cross_repo_leak_guard": False,
                            "private_repo_tokens": [" ProjectOrion ", "internal.acme.corp"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_config(root, require_config=True).rule0
            self.assertFalse(cfg.enforce_cross_repo_leak_guard)
            self.assertEqual(cfg.private_repo_tokens, ("ProjectOrion", "internal.acme.corp"))

            # Explicit empty token list is valid
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"enforce_cross_repo_leak_guard": True, "private_repo_tokens": []},
                    }
                ),
                encoding="utf-8",
            )
            cfg_empty = load_config(root, require_config=True).rule0
            self.assertTrue(cfg_empty.enforce_cross_repo_leak_guard)
            self.assertEqual(cfg_empty.private_repo_tokens, ())

            # Fail-closed on invalid types/values
            for bad_rule0 in (
                {"enforce_cross_repo_leak_guard": "yes"},
                {"enforce_cross_repo_leak_guard": 1},
                {"private_repo_tokens": "ProjectOrion"},
                {"private_repo_tokens": [""]},
                {"private_repo_tokens": ["   "]},
                {"private_repo_tokens": [123]},
            ):
                cfg_path.write_text(
                    json.dumps({"schema_version": "1.0", "rule0": bad_rule0}),
                    encoding="utf-8",
                )
                with self.assertRaises(ConfigError, msg=f"Expected ConfigError for {bad_rule0!r}"):
                    load_config(root, require_config=True)

    def test_sdid_pending_and_promotion_gate_config_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / ".agents" / "rule0.json"
            cfg_path.parent.mkdir(parents=True)

            # Conservative defaults when omitted
            cfg_path.write_text(json.dumps({"schema_version": "1.0", "spec": {}}), encoding="utf-8")
            default_spec = load_config(root, require_config=True).spec
            self.assertEqual(default_spec.pending_dir, "spec/pending")
            self.assertFalse(default_spec.enforce_declared_depends_on)
            self.assertFalse(default_spec.enforce_polyglot_roots)
            self.assertFalse(default_spec.enforce_promotion_sdid_gate)

            # Explicit valid values
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "spec": {
                            "pending_dir": "spec/fragments",
                            "enforce_declared_depends_on": True,
                            "enforce_polyglot_roots": True,
                            "enforce_promotion_sdid_gate": True,
                        },
                    }
                ),
                encoding="utf-8",
            )
            explicit_spec = load_config(root, require_config=True).spec
            self.assertEqual(explicit_spec.pending_dir, "spec/fragments")
            self.assertTrue(explicit_spec.enforce_declared_depends_on)
            self.assertTrue(explicit_spec.enforce_polyglot_roots)
            self.assertTrue(explicit_spec.enforce_promotion_sdid_gate)

            # Fail-closed validation on bad types/values
            for bad_spec in (
                {"pending_dir": ""},
                {"pending_dir": "   "},
                {"pending_dir": 42},
                {"enforce_declared_depends_on": "true"},
                {"enforce_polyglot_roots": 1},
                {"enforce_promotion_sdid_gate": "yes"},
            ):
                cfg_path.write_text(json.dumps({"schema_version": "1.0", "spec": bad_spec}), encoding="utf-8")
                with self.assertRaises(ConfigError, msg=f"Expected ConfigError for {bad_spec!r}"):
                    load_config(root, require_config=True)

    def test_spec_workflow_mode_and_spec_first_tiers_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / ".agents" / "rule0.json"
            cfg_path.parent.mkdir(parents=True)

            # Backwards-compatible defaults when omitted
            cfg_path.write_text(json.dumps({"schema_version": "1.0", "spec": {}}), encoding="utf-8")
            default_spec = load_config(root, require_config=True).spec
            self.assertEqual(default_spec.workflow_mode, "iterative")
            self.assertEqual(default_spec.spec_first_tiers, ())

            # Explicit valid spec_first with tiers and whitespace trimming
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "spec": {
                            "workflow_mode": "spec_first",
                            "spec_first_tiers": [" core ", "runtime"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            sf_spec = load_config(root, require_config=True).spec
            self.assertEqual(sf_spec.workflow_mode, "spec_first")
            self.assertEqual(sf_spec.spec_first_tiers, ("core", "runtime"))

            # Explicit empty spec_first_tiers is valid (means all tiers)
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "spec": {"workflow_mode": "spec_first", "spec_first_tiers": []},
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(load_config(root, require_config=True).spec.spec_first_tiers, ())

            # Fail-closed on invalid workflow_mode or spec_first_tiers
            for bad_spec in (
                {"workflow_mode": "strict"},
                {"workflow_mode": ""},
                {"workflow_mode": 123},
                {"workflow_mode": True},
                {"workflow_mode": None},
                {"spec_first_tiers": "core"},
                {"spec_first_tiers": [""]},
                {"spec_first_tiers": ["   "]},
                {"spec_first_tiers": [123]},
            ):
                cfg_path.write_text(json.dumps({"schema_version": "1.0", "spec": bad_spec}), encoding="utf-8")
                with self.assertRaises(ConfigError, msg=f"Expected ConfigError for {bad_spec!r}"):
                    load_config(root, require_config=True)

    def test_poweruser_overlay_precedence_and_deprecated_attr_compat(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "queue": {
                            "integration_branch": "legacy/branch",
                            "local_queue_relpath": ".agents/legacy_q.jsonl",
                            "drift_cap_prs": 5,
                        },
                        "plugins": {
                            "poweruser": {
                                "queue": {
                                    "integration_branch": "new/branch",
                                    "local_queue_relpath": ".agents/new_q.jsonl",
                                }
                            }
                        },
                        "rule0": {
                            "ratchet_caps": {"unsafe_path_strip": 2},
                        },
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_config(root, require_config=True)
            # plugins.poweruser takes precedence over legacy top-level section
            self.assertEqual(cfg.queue.integration_branch, "new/branch")
            self.assertEqual(cfg.queue.local_queue_relpath, ".agents/new_q.jsonl")
            self.assertEqual(cfg.queue.drift_cap_prs, 5)
            # Historical defaults remain accessible on thinned dataclasses
            self.assertEqual(cfg.queue.seam_files, ())
            self.assertEqual(cfg.train.pr_refspec_template, "pull/{pr}/head")
            self.assertFalse(cfg.worktree.auto_sync_fresh_worktree)
            self.assertEqual(cfg.rule0.ratchet_caps, {"unsafe_path_strip": 2})
            with self.assertRaises(AttributeError):
                _ = cfg.queue.nonexistent_field_xyz


if __name__ == "__main__":
    unittest.main()
