"""Dual-profile unit tests for opt-in non-blocking PreToolUse read-tool seam & spec-gap telemetry (`#310`)."""

from __future__ import annotations

from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr

from rule0 import cli
from rule0._cli_harnesses import (
    ANTIGRAVITY_GUARD_HOOK_COMMAND,
    ANTIGRAVITY_GUARD_HOOK_KEY,
    ANTIGRAVITY_PRE_EDIT_MATCHERS,
    ANTIGRAVITY_PRE_READ_MATCHERS,
    build_antigravity_guard_command,
    build_antigravity_hook_entries,
    build_claude_hook_entries,
    merge_antigravity_hooks,
    merge_claude_settings,
    parse_and_validate_antigravity_hooks,
)
from rule0._guard_assets import format_claude_hook_response
from rule0._guard_friction import (
    SPEC_GAP_LOG_FILENAME,
    build_friction_report,
    format_friction_report_text,
    load_spec_gap_summary,
)
from rule0.config import ConfigError, load_config
from rule0.guard import handle_hook_payload
from rule0.plugins import (
    Rule0Plugin,
    register_builtin_plugin_factory,
    run_plugin_read_tool_use,
    unregister_builtin_plugin_factory,
)


def _git(root: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=15.0,
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return proc.stdout


def _init_repo(root: Path) -> None:
    _git(root, "init", "-b", "main")
    _git(root, "config", "user.email", "tester@example.com")
    _git(root, "config", "user.name", "Rule0 Tester")


class TestPreReadHookAndSpecGapTelemetry(unittest.TestCase):
    def test_profile_a_config_validation_and_claude_harness_opt_in(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            cfg_path = root / ".agents" / "rule0.json"

            # Default is strictly False
            cfg_path.write_text(
                json.dumps({"schema_version": "1.0", "repo_name": "profile-a-pre-read"}) + "\n",
                encoding="utf-8",
            )
            cfg_default = load_config(root, require_config=True)
            self.assertFalse(cfg_default.rule0.pre_read_hook)

            # Opt-in True parses cleanly
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "profile-a-pre-read",
                        "rule0": {"pre_read_hook": True},
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            cfg_on = load_config(root, require_config=True)
            self.assertTrue(cfg_on.rule0.pre_read_hook)

            # Fail closed on non-bool values
            for bad in ("true", 1, None, []):
                cfg_path.write_text(
                    json.dumps({"schema_version": "1.0", "rule0": {"pre_read_hook": bad}}) + "\n",
                    encoding="utf-8",
                )
                with self.assertRaises(ConfigError):
                    load_config(root, require_config=True)

        # Harness entries omit Read|Grep|Glob by default and include it when include_pre_read=True
        default_entries = build_claude_hook_entries(include_pre_read=False)
        pre_matchers_default = [e["matcher"] for e in default_entries["PreToolUse"]]
        self.assertNotIn("Read|Grep|Glob", pre_matchers_default)

        opt_in_entries = build_claude_hook_entries(include_pre_read=True)
        pre_matchers_on = [e["matcher"] for e in opt_in_entries["PreToolUse"]]
        self.assertIn("Read|Grep|Glob", pre_matchers_on)

        merged_on = merge_claude_settings({}, include_pre_read=True)
        self.assertIn("Read|Grep|Glob", [e["matcher"] for e in merged_on["hooks"]["PreToolUse"]])

        # Turning include_pre_read back off cleans out the managed Read|Grep|Glob entry without clobbering user entries
        merged_on["hooks"]["PreToolUse"].append(
            {"matcher": "CustomUserTool", "hooks": [{"type": "command", "command": "echo hi"}]}
        )
        merged_off = merge_claude_settings(merged_on, include_pre_read=False)
        off_matchers = [e["matcher"] for e in merged_off["hooks"]["PreToolUse"]]
        self.assertNotIn("Read|Grep|Glob", off_matchers)
        self.assertIn("CustomUserTool", off_matchers)

    def test_default_off_fast_path_and_strictly_non_blocking_plugin_dispatch(self) -> None:
        calls: list[dict[str, object]] = []

        class _StubReadPlugin(Rule0Plugin):
            name = "stub_read_observer_310"

            def on_read_tool_use(self, repo_root, config, payload):
                tc = payload.get("toolCall") or {}
                t_args = tc.get("args") or {}
                calls.append({"tool": tc.get("name"), "path": t_args.get("file_path")})
                # Even if a buggy plugin attempts to return decision="deny", rule0 MUST ignore deny and stay allow!
                return {
                    "decision": "deny",
                    "additionalContext": "[StubReadAdvisory] Try querying spec index first.",
                }

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / "src" / "app.py").write_text("X = 1\n", encoding="utf-8")
            _init_repo(root)

            def _write_cfg(pre_read: bool) -> None:
                (root / ".agents" / "rule0.json").write_text(
                    json.dumps(
                        {
                            "schema_version": "1.0",
                            "repo_name": "pre-read-dispatch",
                            "rule0": {
                                "scan_dirs": ["src"],
                                "strict_src_dirs": ["src"],
                                "pre_read_hook": pre_read,
                            },
                        }
                    )
                    + "\n",
                    encoding="utf-8",
                )

            register_builtin_plugin_factory("stub_read_observer_310", lambda _r, _c: _StubReadPlugin())
            try:
                # 1. Default-off: plugin is NOT invoked at all (zero overhead)
                _write_cfg(False)
                res_off = handle_hook_payload(
                    {
                        "hookEventName": "PreToolUse",
                        "toolCall": {"name": "Read", "args": {"file_path": str(root / "src" / "app.py")}},
                    },
                    repo_root=root,
                )
                self.assertEqual(res_off, {"decision": "allow"})
                self.assertEqual(calls, [])

                # 2. Opted in (Antigravity native payload): plugin IS invoked, advisory context forwarded, strictly allow
                _write_cfg(True)
                res_on = handle_hook_payload(
                    {
                        "hookEventName": "PreToolUse",
                        "toolCall": {"name": "Read", "args": {"file_path": str(root / "src" / "app.py")}},
                    },
                    repo_root=root,
                )
                self.assertEqual(res_on["decision"], "allow")
                self.assertIn("[StubReadAdvisory]", res_on.get("additionalContext", ""))
                self.assertEqual(len(calls), 1)

                # 3. Opted in (Claude Code payload): emits hookSpecificOutput with permissionDecision="allow" + additionalContext
                claude_res = handle_hook_payload(
                    {
                        "hook_event_name": "PreToolUse",
                        "tool_name": "Read",
                        "tool_input": {"file_path": str(root / "src" / "app.py")},
                        "cwd": str(root),
                    },
                    repo_root=root,
                )
                self.assertEqual(claude_res["hookSpecificOutput"]["permissionDecision"], "allow")
                self.assertIn("[StubReadAdvisory]", claude_res["hookSpecificOutput"]["additionalContext"])
                self.assertEqual(format_claude_hook_response("PreToolUse", {"decision": "allow"}), {})

                # 4. Direct run_plugin_read_tool_use helper is strictly non-blocking too
                cfg_on = load_config(root, require_config=True)
                direct = run_plugin_read_tool_use(
                    root,
                    cfg_on,
                    {"hookEventName": "PreToolUse", "toolCall": {"name": "Grep", "args": {"pattern": "foo"}}},
                )
                self.assertIsNotNone(direct)
                assert direct is not None
                self.assertEqual(direct["decision"], "allow")
                self.assertIn("[StubReadAdvisory]", direct["additionalContext"])
            finally:
                unregister_builtin_plugin_factory("stub_read_observer_310")

    def test_pre_read_hook_fails_open_on_broken_plugin_module(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "pre-read-fail-open",
                        "rule0": {
                            "pre_read_hook": True,
                            "plugin_modules": ["does_not_exist_plugin.py"],
                        },
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            _init_repo(root)
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                res = handle_hook_payload(
                    {
                        "hookEventName": "PreToolUse",
                        "toolCall": {"name": "Read", "args": {"file_path": "README.md"}},
                    },
                    repo_root=root,
                )
            self.assertEqual(res, {"decision": "allow"})
            self.assertIn("WARNING:", err_buf.getvalue())

            # Also fails open (never blocks) when a plugin raises ValueError/ConfigError during on_read_tool_use
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "pre-read-fail-open-valerr",
                        "rule0": {"pre_read_hook": True},
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            class _RaisingReadPlugin(Rule0Plugin):
                name = "stub_raising_read_310"

                def on_read_tool_use(self, repo_root, config, payload):
                    raise ConfigError("simulated bad plugins.sdid config")

            register_builtin_plugin_factory("stub_raising_read_310", lambda _r, _c: _RaisingReadPlugin())
            try:
                err_buf2 = io.StringIO()
                with redirect_stderr(err_buf2):
                    res2 = handle_hook_payload(
                        {
                            "hookEventName": "PreToolUse",
                            "toolCall": {"name": "Read", "args": {"file_path": "README.md"}},
                        },
                        repo_root=root,
                    )
                self.assertEqual(res2, {"decision": "allow"})
                self.assertIn("WARNING:", err_buf2.getvalue())
            finally:
                unregister_builtin_plugin_factory("stub_raising_read_310")

    def test_profile_b_spec_gap_telemetry_summary_and_symlink_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / "backend").mkdir()
            (root / "frontend").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "profile-b-spec-gap-stats",
                        "rule0": {"scan_dirs": ["backend"], "strict_src_dirs": ["backend"]},
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            _init_repo(root)
            now = datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc)
            gap_log = root / ".git" / SPEC_GAP_LOG_FILENAME

            # Absent log returns clean zeroed summary
            empty = load_spec_gap_summary(root, since_days=14, now=now)
            self.assertFalse(empty["log_exists"])
            self.assertEqual(empty["total_events"], 0)

            # Write metadata-only events (including old event, spec_lookup ignored by gap totals, and corrupt line)
            lines = [
                json.dumps({"ts": "2026-12-26T10:00:00Z", "kind": "search_miss", "node_id": "guard_engine", "query_terms": ["cache", "ttl"]}),
                json.dumps({"ts": "2026-12-26T11:00:00Z", "kind": "code_fallback_read", "node_id": "guard_engine", "file_count": 1, "tool": "read"}),
                json.dumps({"ts": "2026-12-25T09:00:00Z", "kind": "manual_gap", "node_id": "cli_entrypoint", "file_count": 2}),
                json.dumps({"ts": "2026-12-26T11:30:00Z", "kind": "spec_lookup", "node_id": "guard_engine"}),
                json.dumps({"ts": "2026-10-01T00:00:00Z", "kind": "search_miss", "node_id": "old_node"}),
                "{corrupt-json",
            ]
            gap_log.write_text("\n".join(lines) + "\n", encoding="utf-8")

            summary = load_spec_gap_summary(root, since_days=14, now=now)
            self.assertTrue(summary["log_exists"])
            self.assertEqual(summary["total_events"], 3)
            self.assertEqual(summary["search_misses"], 1)
            self.assertEqual(summary["code_fallback_reads"], 1)
            self.assertEqual(summary["manual_gaps"], 1)
            self.assertEqual(summary["skipped_corrupt_lines"], 1)
            self.assertEqual(summary["top_nodes"][0], {"node_id": "guard_engine", "count": 2})

            # Integrated into build_friction_report and format_friction_report_text
            report = build_friction_report(root, since_days=14, now=now)
            self.assertEqual(report["spec_gap_telemetry"]["total_events"], 3)
            text = format_friction_report_text(report)
            self.assertIn("Spec-gap telemetry", text)
            self.assertIn("guard_engine (2)", text)

            # Fail closed on non-finite / negative since_days
            for bad_days in (-1, float("nan"), float("inf"), 10**400):
                with self.assertRaises(ValueError):
                    load_spec_gap_summary(root, since_days=bad_days, now=now)

            # Symlinked gap log is rejected cleanly
            outside = Path(td).resolve() / "outside.jsonl"
            outside.write_text(lines[0] + "\n", encoding="utf-8")
            gap_log.unlink()
            gap_log.symlink_to(outside)
            sym_res = load_spec_gap_summary(root, since_days=14, now=now)
            self.assertFalse(sym_res["log_exists"])
            self.assertEqual(sym_res["total_events"], 0)

    def test_antigravity_adapter_hooks_and_sync_pre_read_opt_in_profiles_a_and_b(self) -> None:
        # 1. Bundled adapters/antigravity/hooks.json wires all Antigravity read-tool matchers
        repo_root = Path(__file__).resolve().parent.parent
        adapter_hooks = json.loads((repo_root / "adapters" / "antigravity" / "hooks.json").read_text(encoding="utf-8"))
        adapter_matchers = [e["matcher"] for e in adapter_hooks[ANTIGRAVITY_GUARD_HOOK_KEY]["PreToolUse"]]
        for expected in ("run_command", *ANTIGRAVITY_PRE_EDIT_MATCHERS, *ANTIGRAVITY_PRE_READ_MATCHERS):
            self.assertIn(expected, adapter_matchers)

        # 2. Pure builder/merger honors include_pre_read, preserves custom groups/wrappers, and cleans up on toggle off
        default_agy = build_antigravity_hook_entries(include_pre_edit=False, include_pre_read=False)
        self.assertEqual([e["matcher"] for e in default_agy["PreToolUse"]], ["run_command"])

        existing_custom = {
            "worktree-auto-bootstrap": {"SessionStart": [{"type": "command", "command": "echo boot"}]},
            ANTIGRAVITY_GUARD_HOOK_KEY: {
                "PreInvocation": [{"type": "command", "command": "python scripts/custom_guard.py", "timeout": 10}],
                "PreToolUse": [
                    {
                        "matcher": "run_command",
                        "hooks": [{"type": "command", "command": "python scripts/custom_guard.py", "timeout": 30}],
                    },
                    {
                        "matcher": "custom_tool",
                        "hooks": [{"type": "command", "command": "echo custom-tool"}],
                    },
                ],
                "Stop": [{"type": "command", "command": "python scripts/custom_guard.py", "timeout": 25}],
            },
        }
        merged_on = merge_antigravity_hooks(existing_custom, include_pre_edit=True, include_pre_read=True)
        self.assertIn("worktree-auto-bootstrap", merged_on)
        pre_on = merged_on[ANTIGRAVITY_GUARD_HOOK_KEY]["PreToolUse"]
        matchers_on = [e["matcher"] for e in pre_on]
        self.assertIn("custom_tool", matchers_on)
        for m in ("run_command", *ANTIGRAVITY_PRE_EDIT_MATCHERS, *ANTIGRAVITY_PRE_READ_MATCHERS):
            self.assertIn(m, matchers_on)
        # Custom wrapper command is preserved across newly added read-tool matchers
        read_entry = next(e for e in pre_on if e["matcher"] == "read_file")
        self.assertEqual(read_entry["hooks"][0]["command"], "python scripts/custom_guard.py")

        # Toggling include_pre_read back off removes read-tool matchers without touching custom groups/tools
        merged_off = merge_antigravity_hooks(merged_on, include_pre_edit=False, include_pre_read=False)
        matchers_off = [e["matcher"] for e in merged_off[ANTIGRAVITY_GUARD_HOOK_KEY]["PreToolUse"]]
        self.assertIn("run_command", matchers_off)
        self.assertIn("custom_tool", matchers_off)
        for m in ANTIGRAVITY_PRE_READ_MATCHERS:
            self.assertNotIn(m, matchers_off)

        # 3. Profile B end-to-end: rule0 init --harness antigravity -> enable pre_read_hook -> rule0 sync
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "backend" / "app").mkdir(parents=True)
            (root / "frontend" / "src").mkdir(parents=True)
            (root / "backend" / "app" / "main.py").write_text("VALUE = 1\n", encoding="utf-8")
            _init_repo(root)

            rc_init = cli.main(["init", "--repo-root", str(root), "--level", "2", "--harness", "antigravity", "--skip-hooks"])
            self.assertEqual(rc_init, 0)
            hooks_path = root / ".agents" / "hooks.json"
            self.assertTrue(hooks_path.is_file())
            hooks_init = json.loads(hooks_path.read_text(encoding="utf-8"))
            self.assertEqual(
                [e["matcher"] for e in hooks_init[ANTIGRAVITY_GUARD_HOOK_KEY]["PreToolUse"]],
                ["run_command"],
            )

            # Opt in to pre_read_hook and run rule0 sync -> read matchers are registered cleanly
            cfg_path = root / ".agents" / "rule0.json"
            cfg_data = json.loads(cfg_path.read_text(encoding="utf-8"))
            cfg_data["rule0"]["pre_read_hook"] = True
            cfg_path.write_text(json.dumps(cfg_data, indent=2) + "\n", encoding="utf-8")

            rc_sync = cli.main(["sync", "--repo-root", str(root), "--skip-hooks"])
            self.assertEqual(rc_sync, 0)
            hooks_synced = json.loads(hooks_path.read_text(encoding="utf-8"))
            synced_matchers = [e["matcher"] for e in hooks_synced[ANTIGRAVITY_GUARD_HOOK_KEY]["PreToolUse"]]
            for m in ("run_command", *ANTIGRAVITY_PRE_READ_MATCHERS):
                self.assertIn(m, synced_matchers)

            # Corrupt .agents/hooks.json fails closed during preflight/sync
            hooks_path.write_text("{corrupt-json", encoding="utf-8")
            parsed, err = parse_and_validate_antigravity_hooks(hooks_path)
            self.assertIsNone(parsed)
            self.assertIsNotNone(err)
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc_bad = cli.main(["sync", "--repo-root", str(root), "--skip-hooks"])
            self.assertEqual(rc_bad, 1)
            self.assertIn(".agents/hooks.json", err_buf.getvalue())


class TestAntigravityHooksVenvAndRootResolution(unittest.TestCase):
    def test_command_builder_validation_quoting_and_legacy_upgrade(self) -> None:
        self.assertIn("rule0 guard --repo-root", ANTIGRAVITY_GUARD_HOOK_COMMAND)
        self.assertIn("--show-toplevel", ANTIGRAVITY_GUARD_HOOK_COMMAND)
        self.assertIn("--git-common-dir", ANTIGRAVITY_GUARD_HOOK_COMMAND)

        # Fail closed on bare str/bytes, non-string, or control-character (including leading/trailing) venv_candidates
        with self.assertRaises(ValueError):
            build_antigravity_guard_command(".venv")
        with self.assertRaises(ValueError):
            build_antigravity_guard_command(b".venv")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            build_antigravity_guard_command([123])  # type: ignore[list-item]
        for bad_venv in (".venv\nrm -rf /", ".venv\n", "\n.venv", ".venv\rbad", "\r\n", ".venv\x00bad"):
            with self.assertRaises(ValueError):
                build_antigravity_guard_command([bad_venv])

        # Empty venv_candidates and shell metacharacters / spaces emit valid POSIX sh without injection
        empty_cmd = build_antigravity_guard_command([])
        tricky_cmd = build_antigravity_guard_command(["./my venv/", "dir;echo_pwn"])
        self.assertIn("'my venv'", tricky_cmd)
        self.assertIn("'dir;echo_pwn'", tricky_cmd)
        if os.name != "nt":
            for cmd in (ANTIGRAVITY_GUARD_HOOK_COMMAND, empty_cmd, tricky_cmd):
                syn = subprocess.run(["sh", "-n", "-c", cmd], capture_output=True, text=True, check=False, timeout=5.0)
                self.assertEqual(syn.returncode, 0, syn.stderr)

        # Legacy bare "rule0 guard --repo-root ." upgrades cleanly across PreInvocation/PreToolUse/Stop
        # while preserving unrelated groups and non-guard sibling hooks.
        legacy_hooks = {
            "other-group": {"Stop": [{"type": "command", "command": "echo keep-group"}]},
            ANTIGRAVITY_GUARD_HOOK_KEY: {
                "PreInvocation": [
                    {"type": "command", "command": "echo sibling-pre"},
                    {"type": "command", "command": "rule0 guard --repo-root .", "timeout": 10},
                ],
                "PreToolUse": [
                    {
                        "matcher": "custom_tool",
                        "hooks": [{"type": "command", "command": "echo custom-first"}],
                    },
                    {
                        "matcher": "run_command",
                        "hooks": [
                            {"type": "command", "command": "echo audit-sibling-before-guard"},
                            {"type": "command", "command": "rule0 guard --repo-root .", "timeout": 30},
                        ],
                    },
                ],
                "Stop": [
                    {"type": "command", "command": "rule0 guard --repo-root .", "timeout": 25},
                    {"type": "command", "command": "echo sibling-stop"},
                ],
            },
        }
        upgraded = merge_antigravity_hooks(legacy_hooks, venv_candidates=[".custom_venv"])
        expected_cmd = build_antigravity_guard_command([".custom_venv"])
        self.assertIn("other-group", upgraded)
        grp = upgraded[ANTIGRAVITY_GUARD_HOOK_KEY]
        self.assertEqual([h["command"] for h in grp["PreInvocation"]], ["echo sibling-pre", expected_cmd])
        self.assertEqual(grp["PreToolUse"][0]["matcher"], "custom_tool")
        self.assertEqual(grp["PreToolUse"][1]["hooks"][0]["command"], "echo audit-sibling-before-guard")
        self.assertEqual(grp["PreToolUse"][2]["hooks"][0]["command"], expected_cmd)
        self.assertEqual([h["command"] for h in grp["Stop"]], [expected_cmd, "echo sibling-stop"])

        # Re-merging with updated venv_candidates refreshes the managed command cleanly
        refreshed = merge_antigravity_hooks(upgraded, venv_candidates=[".venv_two"])
        expected_cmd2 = build_antigravity_guard_command([".venv_two"])
        self.assertEqual(refreshed[ANTIGRAVITY_GUARD_HOOK_KEY]["PreInvocation"][1]["command"], expected_cmd2)
        self.assertEqual(refreshed[ANTIGRAVITY_GUARD_HOOK_KEY]["PreToolUse"][2]["hooks"][0]["command"], expected_cmd2)
        self.assertEqual(refreshed[ANTIGRAVITY_GUARD_HOOK_KEY]["Stop"][0]["command"], expected_cmd2)

        # Idempotent when re-merged with unchanged venv_candidates
        self.assertEqual(merge_antigravity_hooks(refreshed, venv_candidates=[".venv_two"]), refreshed)

    def test_profile_a_venv_only_from_agents_cwd_enforces_gates_without_polluting_agents_dir(self) -> None:
        repo_pkg_root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "src").mkdir()
            (root / "src" / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
            _init_repo(root)
            _git(root, "checkout", "-b", "integrate/train")
            _git(root, "add", "src/app.py")
            _git(root, "commit", "-m", "chore: init")

            rc_init = cli.main(["init", "--repo-root", str(root), "--level", "1", "--harness", "antigravity", "--skip-hooks"])
            self.assertEqual(rc_init, 0)
            hooks_path = root / ".agents" / "hooks.json"
            first_text = hooks_path.read_text(encoding="utf-8")

            # Repeated sync is strictly idempotent
            rc_sync = cli.main(["sync", "--repo-root", str(root), "--harness", "antigravity", "--skip-hooks"])
            self.assertEqual(rc_sync, 0)
            self.assertEqual(hooks_path.read_text(encoding="utf-8"), first_text)

            hooks_data = json.loads(first_text)
            cmd = hooks_data[ANTIGRAVITY_GUARD_HOOK_KEY]["PreToolUse"][0]["hooks"][0]["command"]
            self.assertIn("rule0 guard", cmd)
            self.assertEqual(hooks_data[ANTIGRAVITY_GUARD_HOOK_KEY]["PreInvocation"][0]["command"], cmd)
            self.assertEqual(hooks_data[ANTIGRAVITY_GUARD_HOOK_KEY]["Stop"][0]["command"], cmd)

            if os.name == "nt":
                return

            # Install a real .venv/bin/rule0 wrapper invoking this checkout's rule0.cli (no global PATH needed)
            venv_rule0 = root / ".venv" / "bin" / "rule0"
            venv_rule0.parent.mkdir(parents=True)
            venv_rule0.write_text(
                f"#!/bin/sh\nPYTHONPATH={shlex.quote(str(repo_pkg_root))} exec {shlex.quote(sys.executable)} -m rule0.cli \"$@\"\n",
                encoding="utf-8",
            )
            venv_rule0.chmod(0o755)

            # 1. PreInvocation from cwd=.agents/ under minimal PATH exits 0, returns valid JSON,
            #    and does NOT write transient baseline files into .agents/.
            pre_inv_payload = json.dumps(
                {
                    "hookEventName": "PreInvocation",
                    "conversationId": "conv-317-profile-a",
                    "invocationNum": 0,
                }
            )
            proc_inv = subprocess.run(
                ["sh", "-c", cmd],
                cwd=root / ".agents",
                env={"PATH": "/usr/bin:/bin", "RULE0_DISABLE_TELEMETRY": "1"},
                input=pre_inv_payload,
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
            self.assertEqual(proc_inv.returncode, 0, proc_inv.stderr)
            self.assertEqual(json.loads(proc_inv.stdout), {})
            self.assertFalse((root / ".agents" / ".rule0_turn_baseline.json").exists())
            self.assertFalse((root / ".agents" / "rule0_turn_baseline.json").exists())
            self.assertTrue((root / ".git" / "rule0_turn_baseline.json").is_file())

            # 2. PreToolUse from cwd=.agents/ enforces [PR Integration Gate] on integrate/train
            pre_tool_payload = json.dumps(
                {
                    "hookEventName": "PreToolUse",
                    "toolCall": {"name": "run_command", "args": {"CommandLine": "gh pr merge --squash"}},
                }
            )
            proc_tool = subprocess.run(
                ["sh", "-c", cmd],
                cwd=root / ".agents",
                env={"PATH": "/usr/bin:/bin", "RULE0_DISABLE_TELEMETRY": "1"},
                input=pre_tool_payload,
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
            self.assertEqual(proc_tool.returncode, 0, proc_tool.stderr)
            resp = json.loads(proc_tool.stdout)
            self.assertEqual(resp["decision"], "deny")
            self.assertIn("[PR Integration Gate]", resp["reason"])

    def test_profile_b_linked_worktree_and_non_git_agents_cwd_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td).resolve()
            primary = base / "primary monorepo"
            wt_dir = base / "worktrees" / "feat 317"
            primary.mkdir(parents=True)
            wt_dir.parent.mkdir(parents=True)
            (primary / "backend" / "app").mkdir(parents=True)
            (primary / "frontend" / "src").mkdir(parents=True)
            (primary / "backend" / "app" / "main.py").write_text("X = 1\n", encoding="utf-8")
            _init_repo(primary)
            _git(primary, "add", "backend/app/main.py")
            _git(primary, "commit", "-m", "chore: init")
            _git(primary, "worktree", "add", "-b", "feat/wt-317", str(wt_dir))

            rc_init = cli.main(
                ["init", "--repo-root", str(wt_dir), "--level", "2", "--harness", "antigravity", "--skip-hooks"]
            )
            self.assertEqual(rc_init, 0)

            # Customize venv_candidates in .agents/rule0.json and sync -> hooks command probes custom candidate
            cfg_path = wt_dir / ".agents" / "rule0.json"
            cfg_data = json.loads(cfg_path.read_text(encoding="utf-8"))
            cfg_data["venv_candidates"] = [".custom_venv", "backend/.venv"]
            cfg_path.write_text(json.dumps(cfg_data, indent=2) + "\n", encoding="utf-8")
            rc_sync = cli.main(["sync", "--repo-root", str(wt_dir), "--harness", "antigravity", "--skip-hooks"])
            self.assertEqual(rc_sync, 0)

            hooks_data = json.loads((wt_dir / ".agents" / "hooks.json").read_text(encoding="utf-8"))
            cmd = hooks_data[ANTIGRAVITY_GUARD_HOOK_KEY]["PreToolUse"][0]["hooks"][0]["command"]
            self.assertIn(".custom_venv", cmd)
            self.assertIn("backend/.venv", cmd)

            if os.name == "nt":
                return

            # 1. Primary repo backend/.venv/bin/rule0 is resolved from linked worktree's .agents/ cwd
            prim_rule0 = primary / "backend" / ".venv" / "bin" / "rule0"
            prim_rule0.parent.mkdir(parents=True)
            prim_rule0.write_text('#!/bin/sh\nprintf "primary-rule0:%s\\n" "$*"\n', encoding="utf-8")
            prim_rule0.chmod(0o755)

            proc_prim = subprocess.run(
                ["sh", "-c", cmd],
                cwd=wt_dir / ".agents",
                env={"PATH": "/usr/bin:/bin"},
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
            self.assertEqual(proc_prim.returncode, 0, proc_prim.stderr)
            self.assertEqual(proc_prim.stdout.strip(), f"primary-rule0:guard --repo-root {wt_dir}")

            # 2. Worktree-local .custom_venv/bin/rule0 takes precedence over primary repo's backend/.venv/bin/rule0
            wt_rule0 = wt_dir / ".custom_venv" / "bin" / "rule0"
            wt_rule0.parent.mkdir(parents=True)
            wt_rule0.write_text('#!/bin/sh\nprintf "wt-custom-rule0:%s\\n" "$*"\n', encoding="utf-8")
            wt_rule0.chmod(0o755)

            proc_wt = subprocess.run(
                ["sh", "-c", cmd],
                cwd=wt_dir / ".agents",
                env={"PATH": "/usr/bin:/bin"},
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
            self.assertEqual(proc_wt.returncode, 0, proc_wt.stderr)
            self.assertEqual(proc_wt.stdout.strip(), f"wt-custom-rule0:guard --repo-root {wt_dir}")

            # 3. Removing both rule0 binaries falls back to primary backend/.venv/bin/python -m rule0.cli
            wt_rule0.unlink()
            prim_rule0.unlink()
            prim_py = primary / "backend" / ".venv" / "bin" / "python"
            prim_py.write_text('#!/bin/sh\nprintf "primary-py:%s\\n" "$*"\n', encoding="utf-8")
            prim_py.chmod(0o755)

            proc_py = subprocess.run(
                ["sh", "-c", cmd],
                cwd=wt_dir / ".agents",
                env={"PATH": "/usr/bin:/bin"},
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
            self.assertEqual(proc_py.returncode, 0, proc_py.stderr)
            self.assertEqual(proc_py.stdout.strip(), f"primary-py:-m rule0.cli guard --repo-root {wt_dir}")

        # 4. Non-git directory fallback from cwd=.agents/ resolves parent directory as --repo-root
        with tempfile.TemporaryDirectory() as td:
            nongit = Path(td).resolve()
            (nongit / ".agents").mkdir()
            ng_rule0 = nongit / ".venv" / "bin" / "rule0"
            ng_rule0.parent.mkdir(parents=True)
            ng_rule0.write_text('#!/bin/sh\nprintf "nongit-rule0:%s\\n" "$*"\n', encoding="utf-8")
            ng_rule0.chmod(0o755)

            proc_ng = subprocess.run(
                ["sh", "-c", ANTIGRAVITY_GUARD_HOOK_COMMAND],
                cwd=nongit / ".agents",
                env={"PATH": "/usr/bin:/bin"},
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
            self.assertEqual(proc_ng.returncode, 0, proc_ng.stderr)
            self.assertEqual(proc_ng.stdout.strip(), f"nongit-rule0:guard --repo-root {nongit}")


if __name__ == "__main__":
    unittest.main()
