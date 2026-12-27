"""Dual-profile unit tests for `rule0/plugins.py` and `plugins` / `rule0.plugin_modules` config (`DEC-021`)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest

from rule0.config import ConfigError, ProjectConfig, load_config
from rule0.plugins import (
    PLUGIN_ENTRY_POINT_GROUP,
    PluginLoadError,
    Rule0Plugin,
    clear_builtin_plugin_factories,
    load_plugins,
    register_builtin_plugin_factory,
    resolve_plugin_spec_cli,
    run_plugin_advise,
    run_plugin_checks,
    run_plugin_diff_checks,
    run_plugin_mutation_tests,
    run_plugin_pre_tool_use,
    run_plugin_review_pack,
    run_plugin_verify,
    unregister_builtin_plugin_factory,
)


class _FakeEntryPoint:
    def __init__(self, name: str, target: object, value: str = "fake:create_plugin") -> None:
        self.name = name
        self._target = target
        self.value = value

    def load(self) -> object:
        if isinstance(self._target, BaseException):
            raise self._target
        return self._target


class _DemoEntryPlugin(Rule0Plugin):
    name = "demo_ep"

    def on_check(self, repo_root: Path, config: ProjectConfig, *, use_cache: bool = True) -> list[str]:
        return [f"[DemoCheck] checked:{config.repo_name}:cache={use_cache}"]

    def on_check_diff(
        self,
        repo_root: Path,
        config: ProjectConfig,
        *,
        staged: bool,
        base_ref: str | None,
        resolved_base: str | None,
        diff_files: list[str] | tuple[str, ...],
        diff_entries: list[tuple[str, str]] | tuple[tuple[str, str], ...],
        pr_body: str | None = None,
        pr_title: str | None = None,
        use_cache: bool = True,
    ) -> list[str]:
        return [f"[DemoDiff] files={len(diff_files)} staged={staged}"]

    def on_pre_tool_use(self, repo_root: Path, config: ProjectConfig, payload: dict) -> dict | None:
        if payload.get("trigger_block"):
            return {"decision": "deny", "reason": "[DemoPreToolUse] blocked"}
        return None

    def on_advise(self, repo_root: Path, config: ProjectConfig) -> list[dict]:
        return [{"id": "demo-advise", "severity": "info", "message": "ok"}]

    def on_discover_mutation_tests(
        self, repo_root: Path, config: ProjectConfig, changed_files: list[str] | tuple[str, ...]
    ) -> list[str]:
        return ["tests/test_alpha.py::test_guard"]

    def on_verify(
        self,
        repo_root: Path,
        config: ProjectConfig,
        *,
        staged: bool,
        base_ref: str | None,
        use_cache: bool = True,
    ) -> dict | None:
        return {"slot": "demo", "applicable": True, "ok": True, "status": "ok", "violations": []}

    def on_review_pack(self, repo_root: Path, config: ProjectConfig, context: dict) -> dict | None:
        return {"pillar": "demo", "status": "pass", "head": context.get("git_head_sha")}

    def resolve_spec_cli(self, repo_root: Path, config: ProjectConfig) -> tuple[str, ...] | None:
        return ("demo-sdid", "spec")


def _write_repo_plugin(path: Path, plugin_name: str, *, extra_body: str = "") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "from rule0.plugins import Rule0Plugin\n\n"
        "class RepoPlugin(Rule0Plugin):\n"
        f"    name = {plugin_name!r}\n"
        "    def on_check(self, repo_root, config, *, use_cache=True):\n"
        "        mode = config.plugins.get(self.name, {}).get('mode', 'default')\n"
        "        return [f'[RepoPlugin] {self.name}:{mode}']\n"
        f"{extra_body}\n"
        "def create_plugin(repo_root, config):\n"
        "    return RepoPlugin()\n",
        encoding="utf-8",
    )


class TestPluginConfigAndDiscovery(unittest.TestCase):
    def setUp(self) -> None:
        from rule0 import plugins as plugins_mod

        self._saved_builtins = dict(plugins_mod._BUILTIN_PLUGIN_FACTORIES)
        clear_builtin_plugin_factories()

    def tearDown(self) -> None:
        clear_builtin_plugin_factories()
        for bname, factory in self._saved_builtins.items():
            register_builtin_plugin_factory(bname, factory)

    def test_plugins_config_passthrough_and_plugin_modules_dual_profile(self) -> None:
        # Profile A: single-package src/ + scripts/
        # Profile B: monorepo backend/ + frontend/
        for profile_name, scan_dirs, plugin_rel in (
            ("profile_a", ["src", "scripts"], "scripts/custom_plugin.py"),
            ("profile_b", ["backend", "frontend"], ".sdid/plugin_bridge.py"),
        ):
            with self.subTest(profile=profile_name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / ".agents").mkdir(parents=True)
                _write_repo_plugin(root / plugin_rel, "sdid_ext")
                manifest = {
                    "schema_version": "1.0",
                    "repo_name": profile_name,
                    "rule0": {
                        "scan_dirs": scan_dirs,
                        "plugin_modules": [plugin_rel, plugin_rel],
                    },
                    "plugins": {
                        "sdid_ext": {"evals_dir": "spec/evals", "mode": "strict", "nested": {"k": 1}},
                    },
                }
                (root / ".agents" / "rule0.json").write_text(json.dumps(manifest), encoding="utf-8")
                cfg = load_config(root, require_config=True)
                self.assertEqual(cfg.rule0.plugin_modules, (plugin_rel,))
                self.assertEqual(cfg.plugins["sdid_ext"]["evals_dir"], "spec/evals")
                self.assertEqual(cfg.plugins["sdid_ext"]["nested"], {"k": 1})

                loaded = load_plugins(root, cfg, include_builtins=False, include_entry_points=False)
                self.assertEqual([p.name for p in loaded], ["sdid_ext"])
                checks = run_plugin_checks(root, cfg, plugins=loaded)
                self.assertEqual(checks, ["[RepoPlugin] sdid_ext:strict"])

    def test_entry_point_and_plugin_module_discovery_and_dispatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".agents").mkdir(parents=True)
            _write_repo_plugin(root / "scripts" / "local_mod.py", "alpha_mod")
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "dispatch_repo",
                        "rule0": {"plugin_modules": ["scripts/local_mod.py"]},
                        "plugins": {"alpha_mod": {"mode": "enabled"}},
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_config(root, require_config=True)
            eps = [_FakeEntryPoint("demo_ep", lambda _r, _c: _DemoEntryPlugin())]
            loaded = load_plugins(root, cfg, include_builtins=False, entry_points_override=eps)
            self.assertEqual([p.name for p in loaded], ["alpha_mod", "demo_ep"])
            self.assertEqual(PLUGIN_ENTRY_POINT_GROUP, "rule0.plugins")

            checks = run_plugin_checks(root, cfg, use_cache=False, plugins=loaded)
            self.assertEqual(
                checks,
                ["[RepoPlugin] alpha_mod:enabled", "[DemoCheck] checked:dispatch_repo:cache=False"],
            )
            diff_v = run_plugin_diff_checks(
                root,
                cfg,
                staged=True,
                base_ref=None,
                resolved_base=None,
                diff_files=["src/a.py"],
                diff_entries=[("M", "src/a.py")],
                plugins=loaded,
            )
            self.assertEqual(diff_v, ["[DemoDiff] files=1 staged=True"])
            self.assertIsNone(run_plugin_pre_tool_use(root, cfg, {"trigger_block": False}, plugins=loaded))
            self.assertEqual(
                run_plugin_pre_tool_use(root, cfg, {"trigger_block": True}, plugins=loaded),
                {"decision": "deny", "reason": "[DemoPreToolUse] blocked"},
            )
            self.assertEqual(run_plugin_advise(root, cfg, plugins=loaded), [{"id": "demo-advise", "severity": "info", "message": "ok"}])
            self.assertEqual(
                run_plugin_mutation_tests(root, cfg, ["src/a.py"], plugins=loaded),
                ["tests/test_alpha.py::test_guard"],
            )
            verify_res = run_plugin_verify(root, cfg, staged=False, base_ref="main", plugins=loaded)
            self.assertEqual(verify_res[0]["plugin"], "demo_ep")
            self.assertEqual(verify_res[0]["slot"], "demo")
            rp_res = run_plugin_review_pack(root, cfg, {"git_head_sha": "a" * 40}, plugins=loaded)
            self.assertEqual(rp_res[0]["pillar"], "demo")
            self.assertEqual(resolve_plugin_spec_cli(root, cfg, plugins=loaded), ("demo-sdid", "spec"))

    def test_explicit_plugin_shadows_builtin_factory_cleanly(self) -> None:
        class _BuiltinSdid(Rule0Plugin):
            name = "sdid"

            def on_check(self, repo_root: Path, config: ProjectConfig, *, use_cache: bool = True) -> list[str]:
                return ["[Builtin]"]

        class _ExternalSdid(Rule0Plugin):
            name = "sdid"

            def on_check(self, repo_root: Path, config: ProjectConfig, *, use_cache: bool = True) -> list[str]:
                return ["[External]"]

        register_builtin_plugin_factory("sdid", lambda: _BuiltinSdid())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = ProjectConfig(repo_name="shadow_test")
            builtin_only = load_plugins(root, cfg, include_builtins=True, entry_points_override=[])
            self.assertEqual(run_plugin_checks(root, cfg, plugins=builtin_only), ["[Builtin]"])

            shadowed = load_plugins(
                root,
                cfg,
                include_builtins=True,
                entry_points_override=[_FakeEntryPoint("sdid", _ExternalSdid())],
            )
            self.assertEqual(run_plugin_checks(root, cfg, plugins=shadowed), ["[External]"])
        unregister_builtin_plugin_factory("sdid")

    def test_invalid_plugins_config_and_plugin_modules_fail_closed(self) -> None:
        bad_manifests = [
            {"schema_version": "1.0", "plugins": ["not-a-dict"]},
            {"schema_version": "1.0", "plugins": {"BadUpper": {}}},
            {"schema_version": "1.0", "plugins": {"sdid": "not-an-object"}},
            {"schema_version": "1.0", "rule0": {"plugin_modules": [""]}},
            {"schema_version": "1.0", "rule0": {"plugin_modules": ["scripts/a\x00b.py"]}},
            {"schema_version": "1.0", "rule0": {"plugin_modules": "scripts/not_a_list.py"}},
        ]
        for idx, manifest in enumerate(bad_manifests):
            with self.subTest(case=idx), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / ".agents").mkdir(parents=True)
                (root / ".agents" / "rule0.json").write_text(json.dumps(manifest), encoding="utf-8")
                with self.assertRaises(ConfigError):
                    load_config(root, require_config=True)

    def test_plugin_path_escape_and_symlink_escape_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            outer_dir = Path(outer)
            outside_plugin = outer_dir / "outside_plugin.py"
            _write_repo_plugin(outside_plugin, "escaped")
            root = outer_dir / "repo"
            (root / ".agents").mkdir(parents=True)
            (root / "scripts").mkdir(parents=True)

            # 1. Parent traversal '..' escape
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"plugin_modules": ["../outside_plugin.py"]}}),
                encoding="utf-8",
            )
            cfg_dotdot = load_config(root, require_config=True)
            with self.assertRaisesRegex(PluginLoadError, "escapes repository root"):
                load_plugins(root, cfg_dotdot, include_builtins=False, include_entry_points=False)

            # 2. Absolute path rejection
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"plugin_modules": [str(outside_plugin)]}}),
                encoding="utf-8",
            )
            cfg_abs = load_config(root, require_config=True)
            with self.assertRaisesRegex(PluginLoadError, "repo-relative"):
                load_plugins(root, cfg_abs, include_builtins=False, include_entry_points=False)

            # 3. Symlink escape
            symlink_path = root / "scripts" / "escape_link.py"
            os.symlink(outside_plugin, symlink_path)
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"plugin_modules": ["scripts/escape_link.py"]}}),
                encoding="utf-8",
            )
            cfg_sym = load_config(root, require_config=True)
            with self.assertRaisesRegex(PluginLoadError, "escapes repository root"):
                load_plugins(root, cfg_sym, include_builtins=False, include_entry_points=False)

    def test_duplicate_plugin_names_and_broken_factories_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".agents").mkdir(parents=True)
            _write_repo_plugin(root / "scripts" / "p1.py", "dup_name")
            _write_repo_plugin(root / "scripts" / "p2.py", "dup_name")
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"plugin_modules": ["scripts/p1.py", "scripts/p2.py"]}}),
                encoding="utf-8",
            )
            cfg_dup = load_config(root, require_config=True)
            with self.assertRaisesRegex(PluginLoadError, "Duplicate plugin name"):
                load_plugins(root, cfg_dup, include_builtins=False, include_entry_points=False)

            # Missing create_plugin factory
            bad_mod = root / "scripts" / "missing_factory.py"
            bad_mod.write_text("X = 1\n", encoding="utf-8")
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"plugin_modules": ["scripts/missing_factory.py"]}}),
                encoding="utf-8",
            )
            cfg_missing = load_config(root, require_config=True)
            with self.assertRaisesRegex(PluginLoadError, "create_plugin"):
                load_plugins(root, cfg_missing, include_builtins=False, include_entry_points=False)

            # Entry point returning non-Rule0Plugin object
            cfg_clean = ProjectConfig(repo_name="broken_ep")
            with self.assertRaisesRegex(PluginLoadError, "Rule0Plugin instance"):
                load_plugins(
                    root,
                    cfg_clean,
                    include_builtins=False,
                    entry_points_override=[_FakeEntryPoint("bad", lambda: object())],
                )

    def test_builtin_sdid_plugin_discovers_and_guard_verify_work_without_plugins(self) -> None:
        from unittest.mock import patch

        from rule0._cli_verify import run_verify
        from rule0.guard import audit_repo_rule0_invariants

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "ok.py").write_text("VALUE = 1\n", encoding="utf-8")
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]}}),
                encoding="utf-8",
            )
            cfg = load_config(root, require_config=True)

            # Lean rule0 ships zero built-in sibling plugins by default; standalone Level-1 guard + verify run cleanly
            loaded = load_plugins(root, cfg, include_builtins=True, entry_points_override=[])
            self.assertEqual(loaded, ())
            self.assertIsNone(resolve_plugin_spec_cli(root, cfg, plugins=loaded))

            with patch("rule0.plugins.load_plugins", return_value=()):
                self.assertEqual(audit_repo_rule0_invariants(root, config=cfg, use_cache=False), [])
                ver = run_verify(root, use_cache=False)
                self.assertTrue(ver["ok"], ver)
                self.assertTrue(ver["guard"]["ok"])
                self.assertEqual(ver["guard"]["violation_count"], 0)
                self.assertFalse(ver["spec"]["applicable"])
                self.assertEqual(ver["spec"]["status"], "n/a")

    def test_review_pack_runs_standalone_without_plugins_and_fails_closed_on_require_eval(self) -> None:
        import subprocess
        from unittest.mock import patch

        from rule0.review_pack import build_review_receipt

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }
            subprocess.run(["git", "init", "-b", "main"], cwd=root, check=True, capture_output=True, timeout=15)
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "src" / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
            (root / "tests" / "test_calc.py").write_text(
                "import unittest\nfrom src.calc import add\n\n"
                "class TestCalc(unittest.TestCase):\n"
                "    def test_add(self):\n"
                "        self.assertEqual(add(1, 2), 3)\n",
                encoding="utf-8",
            )
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]}}),
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=root, check=True, capture_output=True, timeout=15)
            subprocess.run(["git", "commit", "-m", "base"], cwd=root, env=env, check=True, capture_output=True, timeout=15)
            subprocess.run(["git", "checkout", "-b", "feat/standalone"], cwd=root, check=True, capture_output=True, timeout=15)
            (root / "src" / "calc.py").write_text("def add(a, b):\n    return int(a) + int(b)\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=root, check=True, capture_output=True, timeout=15)
            subprocess.run(["git", "commit", "-m", "change"], cwd=root, env=env, check=True, capture_output=True, timeout=15)

            with patch("rule0.plugins.load_plugins", return_value=()):
                receipt = build_review_receipt(root, base_ref="main")
                self.assertEqual(receipt["risk_tier"], 0)
                self.assertTrue(receipt["pillar_design"]["ok"])
                self.assertTrue(receipt["pillar_testing"]["ok"])
                self.assertEqual(receipt["pillar_evaluation"]["status"], "NOT_APPLICABLE")
                with self.assertRaisesRegex(ValueError, "EvalPluginMissing"):
                    build_review_receipt(root, base_ref="main", require_eval=True)

    def test_plugin_external_contracts_receipt_schema_verify_and_spec_config_hint(self) -> None:
        import subprocess
        from unittest.mock import patch

        from rule0._review_render import (
            compute_receipt_sha256,
            render_review_receipt_markdown,
            validate_review_receipt_schema,
        )
        from rule0.review_pack import build_review_receipt, verify_review_receipt

        canonical_schema = json.loads(
            (Path(__file__).resolve().parent.parent / "spec" / "schemas" / "review_receipt.schema.json").read_text(
                encoding="utf-8"
            )
        )
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as out_tmp:
            root = Path(tmp).resolve()
            out_dir = Path(out_tmp).resolve()
            env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }
            subprocess.run(["git", "init", "-b", "main"], cwd=root, check=True, capture_output=True, timeout=15)
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "scripts").mkdir()
            (root / ".agents").mkdir()
            (root / "src" / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
            (root / "tests" / "test_calc.py").write_text(
                "import unittest\nfrom src.calc import add\n\n"
                "class TestCalc(unittest.TestCase):\n"
                "    def test_add(self):\n"
                "        self.assertEqual(add(1, 2), 3)\n",
                encoding="utf-8",
            )
            (root / "scripts" / "ext_plugin.py").write_text(
                "from rule0.plugins import Rule0Plugin\n\n"
                "class _ExtPlugin(Rule0Plugin):\n"
                "    name = 'z-ext-contracts-ci'\n"
                "    def on_review_pack(self, repo_root, config, context):\n"
                "        return {\n"
                "            'pillar_design': {\n"
                "                'ok': True,\n"
                "                'workflow_mode': 'iterative',\n"
                "                'lineage': [],\n"
                "                'boundaries': {'ok': True, 'graph_import_violations': [], 'module_coverage_violations': [], 'polyglot_root_violations': []},\n"
                "                'api_drift': {'ok': True, 'changed_symbols': [], 'changed_schemas': [], 'no_spec_change_ack': False, 'violations': []},\n"
                "                'tamper_alerts': {'amended_accepted_specs': [], 'anti_spec_or_trigger_edits': [], 'touched_hazards': []},\n"
                "                'index_hygiene': {'ok': True, 'index_fresh': True, 'pending_fragments': [], 'violations': []},\n"
                "                'external_contracts': {'ok': True, 'lock_path': 'spec/external_contracts.lock.json', 'verified_contracts': 1, 'violations': []},\n"
                "                'violations': [],\n"
                "            }\n"
                "        }\n\n"
                "def create_plugin(repo_root, config):\n"
                "    return _ExtPlugin()\n",
                encoding="utf-8",
            )
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["src"],
                            "strict_src_dirs": ["src"],
                            "plugin_modules": ["scripts/ext_plugin.py"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=root, check=True, capture_output=True, timeout=15)
            subprocess.run(["git", "commit", "-m", "base"], cwd=root, env=env, check=True, capture_output=True, timeout=15)
            subprocess.run(["git", "checkout", "-b", "feat/ext"], cwd=root, check=True, capture_output=True, timeout=15)
            (root / "src" / "calc.py").write_text("def add(a, b):\n    return int(a) + int(b)\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=root, check=True, capture_output=True, timeout=15)
            subprocess.run(["git", "commit", "-m", "change"], cwd=root, env=env, check=True, capture_output=True, timeout=15)

            with patch("rule0.plugins._iter_entry_points", return_value=()):
                rec = build_review_receipt(root, base_ref="main")
                self.assertEqual(validate_review_receipt_schema(rec), [])
                self.assertEqual(validate_review_receipt_schema(rec, schema=canonical_schema), [])
                md = render_review_receipt_markdown(rec)
                self.assertIn("external_contracts=`OK` (1 lock(s))", md)

                md_path = out_dir / "receipt.md"
                md_path.write_text(md, encoding="utf-8")
                ver = verify_review_receipt(root, receipt_path=md_path)
                self.assertTrue(ver["ok"], ver["errors"])

                tampered = json.loads(json.dumps(rec))
                tampered["pillar_design"]["external_contracts"]["verified_contracts"] = 5
                tampered["receipt_sha256"] = compute_receipt_sha256(tampered)
                t_path = out_dir / "tampered.json"
                t_path.write_text(json.dumps(tampered), encoding="utf-8")
                ver_bad = verify_review_receipt(root, receipt_path=t_path)
                self.assertFalse(ver_bad["ok"])
                self.assertTrue(any("pillar_design.external_contracts" in e for e in ver_bad["errors"]))

            # Negative schema checks
            bad_rec = json.loads(json.dumps(rec))
            bad_rec["pillar_design"]["external_contracts"]["bogus"] = True
            self.assertTrue(validate_review_receipt_schema(bad_rec))
            self.assertTrue(validate_review_receipt_schema(bad_rec, schema=canonical_schema))

            # Actionable ConfigError hint for plugin-owned SDID keys under top-level spec/ledger
            for sec, key in (("spec", "external_contracts_lock"), ("ledger", "custom_sdid_key")):
                (root / ".agents" / "rule0.json").write_text(json.dumps({sec: {key: "val"}}), encoding="utf-8")
                with self.assertRaises(ConfigError) as ctx:
                    load_config(root, require_config=True)
                self.assertIn(f"plugins.sdid.{sec}", str(ctx.exception))
                self.assertIn(".agents/sdid.json", str(ctx.exception))

    def test_plugin_co_amendment_prompts_hotspot_and_fallback_schema_parity(self) -> None:
        import subprocess
        from unittest.mock import patch

        from rule0._review_render import (
            FALLBACK_REVIEW_RECEIPT_SCHEMA,
            compute_receipt_sha256,
            render_review_receipt_markdown,
            validate_review_receipt_schema,
        )
        from rule0.review_pack import build_review_receipt, verify_review_receipt

        canonical_schema = json.loads(
            (Path(__file__).resolve().parent.parent / "spec" / "schemas" / "review_receipt.schema.json").read_text(
                encoding="utf-8"
            )
        )
        # Ensure embedded fallback schema matches canonical JSON schema for co-amendment fields & hotspot kinds (#328)
        self.assertEqual(
            FALLBACK_REVIEW_RECEIPT_SCHEMA["properties"]["attention_hotspots"]["items"]["properties"]["kind"]["enum"],
            canonical_schema["properties"]["attention_hotspots"]["items"]["properties"]["kind"]["enum"],
        )
        canonical_co = dict(canonical_schema["properties"]["pillar_design"]["properties"]["co_amendment_prompts"])
        canonical_co.pop("description", None)
        self.assertEqual(
            FALLBACK_REVIEW_RECEIPT_SCHEMA["properties"]["pillar_design"]["properties"]["co_amendment_prompts"],
            canonical_co,
        )

        # Profile B (monorepo backend/ + frontend/) standalone plugin test without requiring installed sdid
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as out_tmp:
            root = Path(tmp).resolve()
            out_dir = Path(out_tmp).resolve()
            env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }
            subprocess.run(["git", "init", "-b", "main"], cwd=root, check=True, capture_output=True, timeout=15)
            (root / "backend" / "src").mkdir(parents=True)
            (root / "frontend" / "src").mkdir(parents=True)
            (root / "tests").mkdir()
            (root / "scripts").mkdir()
            (root / ".agents").mkdir()
            (root / "backend" / "src" / "api.py").write_text("def score(x):\n    return x * 2\n", encoding="utf-8")
            (root / "frontend" / "src" / "app.ts").write_text("export const version = 1;\n", encoding="utf-8")
            (root / "tests" / "test_api.py").write_text(
                "import unittest\nfrom backend.src.api import score\n\n"
                "class TestApi(unittest.TestCase):\n"
                "    def test_score(self):\n"
                "        self.assertEqual(score(3), 6)\n",
                encoding="utf-8",
            )
            (root / "scripts" / "co_amend_plugin.py").write_text(
                "from rule0.plugins import Rule0Plugin\n\n"
                "class _CoAmendPlugin(Rule0Plugin):\n"
                "    name = 'z-co-amend-ci'\n"
                "    def on_review_pack(self, repo_root, config, context):\n"
                "        msg = 'Modified DEC-001 (spec/decisions/DEC-001.md) without co-verifying linked spec doc(s)'\n"
                "        return {\n"
                "            'pillar_design': {\n"
                "                'ok': True,\n"
                "                'workflow_mode': 'iterative',\n"
                "                'lineage': [],\n"
                "                'boundaries': {'ok': True, 'graph_import_violations': [], 'module_coverage_violations': [], 'polyglot_root_violations': []},\n"
                "                'api_drift': {'ok': True, 'changed_symbols': [], 'changed_schemas': [], 'no_spec_change_ack': False, 'violations': []},\n"
                "                'tamper_alerts': {'amended_accepted_specs': [], 'anti_spec_or_trigger_edits': [], 'touched_hazards': []},\n"
                "                'index_hygiene': {'ok': True, 'index_fresh': True, 'pending_fragments': [], 'violations': []},\n"
                "                'co_amendment_prompts': [{\n"
                "                    'decision_id': 'DEC-001',\n"
                "                    'decision_path': 'spec/decisions/DEC-001.md',\n"
                "                    'untouched_capabilities': [{'id': 'CAP-001', 'path': 'spec/capabilities/CAP-001.md'}],\n"
                "                    'untouched_companion_refs': ['spec/references/DEC-001-REF.md'],\n"
                "                    'message': msg,\n"
                "                }],\n"
                "                'violations': [],\n"
                "            },\n"
                "            'design_hotspots': [{\n"
                "                'kind': 'decision_co_amendment_check',\n"
                "                'path': 'spec/decisions/DEC-001.md',\n"
                "                'line': 1,\n"
                "                'symbol': 'DEC-001',\n"
                "                'detail': msg,\n"
                "            }],\n"
                "        }\n\n"
                "def create_plugin(repo_root, config):\n"
                "    return _CoAmendPlugin()\n",
                encoding="utf-8",
            )
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["backend/src"],
                            "strict_src_dirs": ["backend/src"],
                            "plugin_modules": ["scripts/co_amend_plugin.py"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=root, check=True, capture_output=True, timeout=15)
            subprocess.run(["git", "commit", "-m", "base"], cwd=root, env=env, check=True, capture_output=True, timeout=15)
            subprocess.run(["git", "checkout", "-b", "feat/co-amend"], cwd=root, check=True, capture_output=True, timeout=15)
            (root / "backend" / "src" / "api.py").write_text("def score(x):\n    return int(x) * 2\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=root, check=True, capture_output=True, timeout=15)
            subprocess.run(["git", "commit", "-m", "change"], cwd=root, env=env, check=True, capture_output=True, timeout=15)

            with patch("rule0.plugins._iter_entry_points", return_value=()):
                rec = build_review_receipt(root, base_ref="main")
                self.assertEqual(validate_review_receipt_schema(rec, schema=canonical_schema), [])
                self.assertEqual(validate_review_receipt_schema(rec, schema=FALLBACK_REVIEW_RECEIPT_SCHEMA), [])
                md = render_review_receipt_markdown(rec)
                self.assertIn("co_amendment_prompts=`1`", md)
                self.assertIn("Decision Co-Amendment Prompts (Advisory)", md)
                self.assertIn("`decision_co_amendment_check`", md)

                md_path = out_dir / "receipt.md"
                md_path.write_text(md, encoding="utf-8")
                ver = verify_review_receipt(root, receipt_path=md_path)
                self.assertTrue(ver["ok"], ver["errors"])

                tampered = json.loads(json.dumps(rec))
                tampered["pillar_design"]["co_amendment_prompts"] = []
                tampered["receipt_sha256"] = compute_receipt_sha256(tampered)
                t_path = out_dir / "tampered.json"
                t_path.write_text(json.dumps(tampered), encoding="utf-8")
                ver_bad = verify_review_receipt(root, receipt_path=t_path)
                self.assertFalse(ver_bad["ok"])
                self.assertTrue(any("pillar_design.co_amendment_prompts" in e for e in ver_bad["errors"]))


if __name__ == "__main__":
    unittest.main()
