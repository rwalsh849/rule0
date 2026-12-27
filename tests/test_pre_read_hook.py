"""Dual-profile unit tests for opt-in non-blocking PreToolUse read-tool seam & spec-gap telemetry (`#310`)."""

from __future__ import annotations

from datetime import datetime, timezone
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr

from rule0._cli_harnesses import build_claude_hook_entries, merge_claude_settings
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


if __name__ == "__main__":
    unittest.main()
