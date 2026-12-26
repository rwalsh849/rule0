"""Dual-profile unit & integration tests for DEC-020:
  - PreToolUse `--context-for` pre-edit / pre-issue-create gating & receipt cache
  - All-issue-type `queue create` SDID context injection (`resolve_pre_create_sdid_context`)
  - Machine-readable `rule0 spec --reopen-triggers [--context-for ...] [--json]` export

Pure Python standard library (`unittest.TestCase` only; zero third-party dependencies).
"""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from rule0._guard_assets import is_pre_edit_context_enforced, normalize_claude_hook_payload
from rule0._guard_hooks import extract_issue_create_targets
from rule0.cli import main as cli_main
from rule0.config import ConfigError, load_config
from rule0.guard import handle_hook_payload
try:
    from poweruser.config import load_config as load_poweruser_config
    from poweruser.queue import create_issue, main as queue_main, resolve_pre_create_sdid_context
    from poweruser.tracker import LocalJsonlTrackerBackend, WorkQueueError
    _POWERUSER_AVAILABLE = True
except ImportError:
    load_poweruser_config = None  # type: ignore[assignment]
    create_issue = None  # type: ignore[assignment]
    queue_main = None  # type: ignore[assignment]
    resolve_pre_create_sdid_context = None  # type: ignore[assignment]
    LocalJsonlTrackerBackend = None  # type: ignore[assignment]
    WorkQueueError = RuntimeError  # type: ignore[assignment,misc]
    _POWERUSER_AVAILABLE = False
from tests._sdid_test_helper import ensure_sdid_plugin_registered

if not ensure_sdid_plugin_registered():
    raise unittest.SkipTest("Optional companion `sdid` package (https://github.com/rwalsh849/rule0-sdid) not installed")

from sdid.spec import main as spec_main, query_reopen_triggers

REPO_ROOT = Path(__file__).resolve().parent.parent


def _git_env() -> dict[str, str]:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GCM_INTERACTIVE"] = "never"
    env.setdefault("GIT_AUTHOR_NAME", "Test")
    env.setdefault("GIT_AUTHOR_EMAIL", "t@example.com")
    env.setdefault("GIT_COMMITTER_NAME", "Test")
    env.setdefault("GIT_COMMITTER_EMAIL", "t@example.com")
    return env


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
        env=_git_env(),
        timeout=10.0,
    )


def _setup_dual_profile_spec_repo(
    root: Path,
    *,
    profile: str,
    workflow_mode: str = "spec_first",
    enforce_pre_edit_context: bool | None = None,
) -> tuple[str, str]:
    if profile == "profile_a":
        scan_dirs = ["src", "scripts"]
        strict_dirs = ["src"]
        mapped_file = "src/router.py"
        unmapped_file = "src/unmapped_mod.py"
        node_id = "core_router"
        tier = "core"
        globs = ["src/router.py", "src/core/**"]
    else:
        scan_dirs = ["backend/app", "frontend/src", "scripts"]
        strict_dirs = ["backend/app", "frontend/src"]
        mapped_file = "backend/app/api.py"
        unmapped_file = "frontend/src/unmapped.py"
        node_id = "api_service"
        tier = "service"
        globs = ["backend/app/**"]

    for rel in (
        ".agents",
        "spec/architecture",
        "spec/schemas",
        "spec/capabilities",
        "spec/decisions",
        "spec/contracts",
        "spec/hazards",
        "tests",
        *scan_dirs,
    ):
        (root / rel).mkdir(parents=True, exist_ok=True)

    spec_cfg: dict[str, object] = {
        "spec_dir": "spec",
        "workflow_mode": workflow_mode,
    }
    if enforce_pre_edit_context is not None:
        spec_cfg["enforce_pre_edit_context"] = enforce_pre_edit_context

    (root / ".agents" / "rule0.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "repo_name": f"repo-{profile}",
                "github_repo": f"acme/repo-{profile}",
                "rule0": {
                    "scan_dirs": scan_dirs,
                    "strict_src_dirs": strict_dirs,
                    "watch_paths": [*scan_dirs, "spec"],
                },
                "queue": {
                    "tracker_backend": "local",
                    "area_labels": {"area:core": globs},
                },
                "spec": spec_cfg,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    (root / "spec/architecture/system_graph.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "nodes": [
                    {
                        "id": node_id,
                        "name": "Primary Node",
                        "tier": tier,
                        "purpose": "Primary governed module.",
                        "depends_on": [],
                        "forbidden_deps": ["isolated_node"],
                        "capabilities": ["CAP-001"],
                        "module_globs": globs,
                    },
                    {
                        "id": "isolated_node",
                        "name": "Isolated Node",
                        "tier": "adapter",
                        "purpose": "Must not be imported.",
                        "depends_on": [],
                        "forbidden_deps": [node_id],
                        "capabilities": [],
                        "module_globs": ["scripts/isolated/**"],
                    },
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (root / "spec/schemas/event.schema.json").write_text(
        json.dumps(
            {
                "title": "Event",
                "type": "object",
                "properties": {"id": {"type": "string"}},
            }
        ),
        encoding="utf-8",
    )
    (root / "spec/contracts/CONTRACT-001-safety.md").write_text(
        "# CONTRACT-001 — Safety\n\nFail closed.\n",
        encoding="utf-8",
    )
    (root / "tests/test_router.py").write_text(
        "import unittest\n\nclass T(unittest.TestCase):\n    def test_reject(self):\n        self.assertFalse(False)\n",
        encoding="utf-8",
    )
    (root / "spec/capabilities/CAP-001.md").write_text(
        "---\n"
        "id: CAP-001\n"
        "title: Core Routing\n"
        "status: active\n"
        f"owner_node: {node_id}\n"
        f"tier: {tier}\n"
        "schemas:\n"
        "  - spec/schemas/event.schema.json\n"
        "decisions:\n"
        "  - DEC-001\n"
        "  - DEC-002\n"
        "contracts:\n"
        "  - spec/contracts/CONTRACT-001-safety.md\n"
        "source_issues: [1]\n"
        "source_prs: [1]\n"
        "---\n\n"
        "## Purpose & Behavior\n\nRoutes safely.\n\n"
        "## Fail-Closed Invariants\n\nNever bypass.\n\n"
        "## Abstract Operator Affordances\n\nCLI status.\n",
        encoding="utf-8",
    )
    (root / "spec/decisions/DEC-001.md").write_text(
        "---\n"
        "id: DEC-001\n"
        "title: Strict Input Validation\n"
        "status: accepted\n"
        "evidence_refs:\n"
        "  - test:tests/test_router.py\n"
        "reopen_triggers:\n"
        '  - "Latency exceeds 50ms p99 on router dispatch"\n'
        "anti_specs:\n"
        '  - "Never silently fall back to permissive mode"\n'
        "capabilities: [CAP-001]\n"
        "source_issues: [1]\n"
        "source_prs: [1]\n"
        "---\n\n"
        "## Context & Evidence\n\nValidated.\n\n"
        "## Decision\n\nFail closed.\n\n"
        "## Anti-Specs (Do Not Rebuild)\n\n- Never silently fall back.\n",
        encoding="utf-8",
    )
    (root / "spec/decisions/DEC-002.md").write_text(
        "---\n"
        "id: DEC-002\n"
        "title: Superseded Legacy Option\n"
        "status: superseded\n"
        "evidence_refs:\n"
        "  - test:tests/test_router.py\n"
        "reopen_triggers:\n"
        '  - "Superseded trigger must not appear as active"\n'
        "anti_specs: []\n"
        "capabilities: [CAP-001]\n"
        "source_issues: [1]\n"
        "source_prs: [1]\n"
        "---\n\n"
        "## Context & Evidence\n\nOld.\n\n"
        "## Decision\n\nSuperseded.\n\n"
        "## Anti-Specs (Do Not Rebuild)\n\n- None.\n",
        encoding="utf-8",
    )
    (root / "spec/hazards/HAZ-CORE-01.md").write_text(
        "---\n"
        "id: HAZ-CORE-01\n"
        "title: Unchecked Null Payload Crash\n"
        "severity: high\n"
        "status: mitigated\n"
        f"affected_nodes: [{node_id}]\n"
        "capabilities: [CAP-001]\n"
        "mitigated_by_decisions: [DEC-001]\n"
        "mitigating_contracts:\n"
        "  - spec/contracts/CONTRACT-001-safety.md\n"
        "verification_tests:\n"
        "  - tests/test_router.py::T::test_reject\n"
        "negative_verification_tests:\n"
        "  - tests/test_router.py::T::test_reject\n"
        "reopen_triggers:\n"
        '  - "Null payload bypasses boundary validation"\n'
        "---\n\n"
        "Reject null payloads at entry.\n",
        encoding="utf-8",
    )
    (root / mapped_file).write_text("def handle() -> int:\n    return 1\n", encoding="utf-8")
    (root / unmapped_file).write_text("def orphan() -> int:\n    return 0\n", encoding="utf-8")
    (root / "README.md").write_text("# Test Repo\n", encoding="utf-8")

    _git(root, "init", "-b", "main")
    _git(root, "add", ".")
    _git(root, "commit", "-m", "chore: initial spec_first repo")
    _git(root, "update-ref", "refs/remotes/origin/main", "HEAD")
    return mapped_file, unmapped_file


class TestDec020PreEditConfigAndAdapters(unittest.TestCase):
    def test_config_validation_hooks_json_and_claude_adapter_sync(self) -> None:
        # 1. Antigravity hooks.json wires file-editing tools alongside run_command
        hooks_data = json.loads((REPO_ROOT / "adapters" / "antigravity" / "hooks.json").read_text(encoding="utf-8"))
        matchers = [entry["matcher"] for entry in hooks_data["rule0-anti-hack-guard"]["PreToolUse"]]
        for expected in ("run_command", "edit_file", "write_file", "write_to_file", "replace_file_content"):
            self.assertIn(expected, matchers)

        # 2. Claude hook normalization preserves file_path / edits[].file_path
        norm_edit = normalize_claude_hook_payload(
            {"hook_event_name": "PreToolUse", "tool_name": "Edit", "tool_input": {"file_path": "src/router.py"}}
        )
        self.assertEqual(norm_edit["toolCall"]["args"]["Path"], "src/router.py")
        norm_multi = normalize_claude_hook_payload(
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "MultiEdit",
                "tool_input": {"edits": [{"file_path": "backend/app/api.py"}]},
            }
        )
        self.assertEqual(norm_multi["toolCall"]["args"]["Path"], "backend/app/api.py")

        # 3. Config validation rejects non-boolean enforce_pre_edit_context fail-closed
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "spec": {"enforce_pre_edit_context": "yes"}}),
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError):
                load_config(root, require_config=True)

            # Valid spec_first defaults enforce_pre_edit_context=None -> active; explicit false disables it
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "spec": {"workflow_mode": "spec_first"}}),
                encoding="utf-8",
            )
            cfg_sf = load_config(root, require_config=True)
            self.assertIsNone(cfg_sf.spec.enforce_pre_edit_context)
            self.assertTrue(is_pre_edit_context_enforced(cfg_sf))

            # Claude init (iterative) keeps 1 Bash entry; enabling spec_first + sync adds Edit|Write|MultiEdit|NotebookEdit
            rc = cli_main(["init", "--repo-root", str(root), "--level", "2", "--harness", "claude", "--force", "--skip-hooks"])
            self.assertEqual(rc, 0)
            settings_iter = json.loads((root / ".claude" / "settings.json").read_text(encoding="utf-8"))
            self.assertEqual([e.get("matcher") for e in settings_iter["hooks"]["PreToolUse"]], ["Bash"])

            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "spec": {"workflow_mode": "spec_first"}}),
                encoding="utf-8",
            )
            rc_sync = cli_main(["sync", "--repo-root", str(root), "--skip-hooks"])
            self.assertEqual(rc_sync, 0)
            settings = json.loads((root / ".claude" / "settings.json").read_text(encoding="utf-8"))
            claude_matchers = [e.get("matcher") for e in settings["hooks"]["PreToolUse"]]
            self.assertEqual(claude_matchers, ["Bash", "Edit|Write|MultiEdit|NotebookEdit"])

            # Idempotent second sync does not duplicate Claude PreToolUse entries
            rc_sync2 = cli_main(["sync", "--repo-root", str(root), "--skip-hooks"])
            self.assertEqual(rc_sync2, 0)
            settings2 = json.loads((root / ".claude" / "settings.json").read_text(encoding="utf-8"))
            self.assertEqual(len(settings2["hooks"]["PreToolUse"]), 2)

            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "spec": {"workflow_mode": "spec_first", "enforce_pre_edit_context": False},
                    }
                ),
                encoding="utf-8",
            )
            self.assertFalse(is_pre_edit_context_enforced(load_config(root, require_config=True)))


class TestDec020PreEditContextGate(unittest.TestCase):
    def test_pre_edit_gate_hit_receipt_reuse_cli_prewarm_and_unmapped_dual_profile(self) -> None:
        for profile in ("profile_a", "profile_b"):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                mapped_file, unmapped_file = _setup_dual_profile_spec_repo(root, profile=profile)
                art_dir = root / ".artifacts"
                art_dir.mkdir()

                # 1. First Antigravity edit_file on mapped file denies with [SpecPreEditContext] and records receipt
                first = handle_hook_payload(
                    {
                        "hookEventName": "PreToolUse",
                        "cwd": str(root),
                        "conversationId": "sess-1",
                        "artifactDirectoryPath": str(art_dir),
                        "toolCall": {"name": "edit_file", "args": {"Path": mapped_file}},
                    },
                    repo_root=root,
                )
                self.assertEqual(first["decision"], "deny")
                self.assertIn("[SpecPreEditContext]", first["reason"])
                self.assertIn("CAP-001", first["reason"])
                self.assertIn("DEC-001", first["reason"])
                self.assertIn("HAZ-CORE-01", first["reason"])
                self.assertIn("isolated_node", first["reason"])
                self.assertIn("Never silently fall back to permissive mode", first["reason"])
                self.assertIn("Latency exceeds 50ms p99 on router dispatch", first["reason"])

                # 2. Retry on same file in same session hits receipt cache -> allow
                second = handle_hook_payload(
                    {
                        "hookEventName": "PreToolUse",
                        "cwd": str(root),
                        "conversationId": "sess-1",
                        "artifactDirectoryPath": str(art_dir),
                        "toolCall": {"name": "edit_file", "args": {"Path": mapped_file}},
                    },
                    repo_root=root,
                )
                self.assertEqual(second, {"decision": "allow"})

                # 3. Claude Code Edit in a fresh session (sess-2) without receipt denies, then allows on retry
                claude_first = handle_hook_payload(
                    {
                        "hook_event_name": "PreToolUse",
                        "cwd": str(root),
                        "session_id": "claude-sess-2",
                        "tool_name": "Edit",
                        "tool_input": {"file_path": mapped_file},
                    },
                    repo_root=root,
                )
                self.assertEqual(claude_first["hookSpecificOutput"]["permissionDecision"], "deny")
                self.assertIn("[SpecPreEditContext]", claude_first["hookSpecificOutput"]["permissionDecisionReason"])

                claude_second = handle_hook_payload(
                    {
                        "hook_event_name": "PreToolUse",
                        "cwd": str(root),
                        "session_id": "claude-sess-2",
                        "tool_name": "Edit",
                        "tool_input": {"file_path": mapped_file},
                    },
                    repo_root=root,
                )
                self.assertEqual(claude_second, {})

                # 4. Issue-create CLI commands (`rule0 queue create` & local `gh issue create`) before CLI prewarm
                q_unmapped = handle_hook_payload(
                    {
                        "hookEventName": "PreToolUse",
                        "cwd": str(root),
                        "conversationId": "sess-cli-q",
                        "toolCall": {
                            "name": "run_command",
                            "args": {"CommandLine": f'rule0 queue create --title "fix" --mode greenlit-cloud --files {unmapped_file}'},
                        },
                    },
                    repo_root=root,
                )
                self.assertEqual(q_unmapped["decision"], "deny")
                self.assertIn("[SpecUnmappedTarget]", q_unmapped["reason"])

                gh_mapped_first = handle_hook_payload(
                    {
                        "hookEventName": "PreToolUse",
                        "cwd": str(root),
                        "conversationId": "sess-cli-gh",
                        "toolCall": {
                            "name": "run_command",
                            "args": {
                                "CommandLine": f'gh issue create --title "fix: handle null" --body "## Target Files\n- `{mapped_file}`"'
                            },
                        },
                    },
                    repo_root=root,
                )
                self.assertEqual(gh_mapped_first["decision"], "deny")
                self.assertIn("[SpecPreEditContext]", gh_mapped_first["reason"])

                gh_mapped_retry = handle_hook_payload(
                    {
                        "hookEventName": "PreToolUse",
                        "cwd": str(root),
                        "conversationId": "sess-cli-gh",
                        "toolCall": {
                            "name": "run_command",
                            "args": {
                                "CommandLine": f'gh issue create --title "fix: handle null" --body "## Target Files\n- `{mapped_file}`"'
                            },
                        },
                    },
                    repo_root=root,
                )
                self.assertEqual(gh_mapped_retry, {"decision": "allow"})

                # 5. Pre-warming via `rule0 spec --context-for <target>` allows a brand-new session immediately
                out_buf = io.StringIO()
                with redirect_stdout(out_buf):
                    rc_ctx = spec_main(["--repo-root", str(root), "--context-for", mapped_file, "--json"])
                self.assertEqual(rc_ctx, 0)
                prewarmed = handle_hook_payload(
                    {
                        "hookEventName": "PreToolUse",
                        "cwd": str(root),
                        "conversationId": "sess-3-prewarmed",
                        "toolCall": {"name": "write_file", "args": {"Path": mapped_file}},
                    },
                    repo_root=root,
                )
                self.assertEqual(prewarmed, {"decision": "allow"})

                # 6. Unmapped file under strict_src_dirs fails closed with [SpecUnmappedTarget] and does not cache allow
                for _attempt in range(2):
                    unmapped_resp = handle_hook_payload(
                        {
                            "hookEventName": "PreToolUse",
                            "cwd": str(root),
                            "conversationId": "sess-unmapped",
                            "toolCall": {"name": "edit_file", "args": {"Path": unmapped_file}},
                        },
                        repo_root=root,
                    )
                    self.assertEqual(unmapped_resp["decision"], "deny")
                    self.assertIn("[SpecUnmappedTarget]", unmapped_resp["reason"])

                # 7. Excluded targets (tests, docs, spec/, out-of-repo) are never blocked
                for exempt_path in (
                    "tests/test_router.py",
                    "README.md",
                    "spec/decisions/DEC-001.md",
                    "/tmp/outside_repo_artifact.py",
                ):
                    exempt_resp = handle_hook_payload(
                        {
                            "hookEventName": "PreToolUse",
                            "cwd": str(root),
                            "conversationId": "sess-exempt",
                            "toolCall": {"name": "write_file", "args": {"Path": exempt_path}},
                        },
                        repo_root=root,
                    )
                    self.assertEqual(exempt_resp, {"decision": "allow"})

                # 8. Subdirectory cwd (`root / "src"` or `root / "backend/app"`) still enforces gate & maps relative paths
                cli_receipt = root / ".git" / "rule0_context_receipts_cli.json"
                if cli_receipt.exists():
                    cli_receipt.unlink()
                sub_cwd = root / ("src" if profile == "profile_a" else "backend/app")
                sub_mapped_rel = "router.py" if profile == "profile_a" else "api.py"
                sub_resp = handle_hook_payload(
                    {
                        "hookEventName": "PreToolUse",
                        "cwd": str(sub_cwd),
                        "conversationId": "sess-sub-cwd",
                        "toolCall": {"name": "edit_file", "args": {"Path": sub_mapped_rel}},
                    },
                    repo_root=root,
                )
                self.assertEqual(sub_resp["decision"], "deny")
                self.assertIn("[SpecPreEditContext]", sub_resp["reason"])

                if profile == "profile_a":
                    sub_unmapped = handle_hook_payload(
                        {
                            "hookEventName": "PreToolUse",
                            "cwd": str(sub_cwd),
                            "conversationId": "sess-sub-cwd",
                            "toolCall": {"name": "edit_file", "args": {"Path": "unmapped_mod.py"}},
                        },
                        repo_root=root,
                    )
                    self.assertEqual(sub_unmapped["decision"], "deny")
                    self.assertIn("[SpecUnmappedTarget]", sub_unmapped["reason"])

                # 9. Top-level flags before `create`, `cd` chains, and foreign `gh issue create` isolation
                q_topflag = handle_hook_payload(
                    {
                        "hookEventName": "PreToolUse",
                        "cwd": str(root),
                        "conversationId": "sess-topflag",
                        "toolCall": {
                            "name": "run_command",
                            "args": {
                                "CommandLine": f'rule0 queue --repo-dir . --no-hydrate-blocked-by create --title "t" --mode greenlit-cloud --files {unmapped_file}'
                            },
                        },
                    },
                    repo_root=root,
                )
                self.assertEqual(q_topflag["decision"], "deny")
                self.assertIn("[SpecUnmappedTarget]", q_topflag["reason"])

                self.assertEqual(
                    extract_issue_create_targets(
                        f'gh issue create -R upstream/other-repo --title "fix" --body "## Target Files\n- `{unmapped_file}`"',
                        root,
                    ),
                    [],
                )
                self.assertEqual(
                    extract_issue_create_targets(
                        f'cd /tmp && gh issue create --title "fix" --body "## Target Files\n- `{unmapped_file}`"',
                        root,
                    ),
                    [],
                )
                if profile == "profile_b":
                    self.assertEqual(
                        extract_issue_create_targets(
                            'cd backend && rule0 queue --repo-dir .. create --title "fix" --files backend/app/api.py',
                            root,
                        ),
                        ["backend/app/api.py"],
                    )
                    self.assertEqual(
                        extract_issue_create_targets(
                            'cd backend && rule0 queue create --title "fix" --files app/api.py',
                            root,
                        ),
                        ["backend/app/api.py"],
                    )
                    for pu_cmd in (
                        'poweruser queue create --title "fix" --files backend/app/api.py',
                        'poweruser-queue create --title "fix" --files backend/app/api.py',
                        'python3 -m poweruser.queue create --title "fix" --files backend/app/api.py',
                        'python3 -m poweruser.cli queue create --title "fix" --files backend/app/api.py',
                        'python3 .poweruser/poweruser/queue.py create --title "fix" --files backend/app/api.py',
                    ):
                        self.assertEqual(
                            extract_issue_create_targets(pu_cmd, root),
                            ["backend/app/api.py"],
                            msg=f"Expected poweruser queue create targets extracted for: {pu_cmd}",
                        )

                # 10. Missing system_graph.json still exempts __init__.py / test_*.py / .md in strict_src_dirs
                (root / "spec/architecture/system_graph.json").unlink()
                strict_dir_prefix = "src" if profile == "profile_a" else "backend/app"
                for safe_rel in (
                    f"{strict_dir_prefix}/__init__.py",
                    f"{strict_dir_prefix}/test_local.py",
                    f"{strict_dir_prefix}/README.md",
                ):
                    safe_resp = handle_hook_payload(
                        {
                            "hookEventName": "PreToolUse",
                            "cwd": str(root),
                            "conversationId": "sess-missing-graph",
                            "toolCall": {"name": "edit_file", "args": {"Path": safe_rel}},
                        },
                        repo_root=root,
                    )
                    self.assertEqual(safe_resp, {"decision": "allow"})


class TestDec020QueueCreateContextInjection(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not _POWERUSER_AVAILABLE:
            raise unittest.SkipTest(
                "Optional companion `rule0-poweruser` package (https://github.com/rwalsh849/rule0-poweruser) not installed"
            )
    def test_queue_create_injects_sdid_context_for_bug_ops_and_flags_unmapped(self) -> None:
        for profile in ("profile_a", "profile_b"):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                mapped_file, unmapped_file = _setup_dual_profile_spec_repo(root, profile=profile)
                cfg = load_poweruser_config(root, require_config=True)
                tr = LocalJsonlTrackerBackend(root, ".agents/local_queue.jsonl")

                # 1. Bugfix issue in spec_first mode does NOT require a new CAP-* spec, yet surfaces SDID context
                bug_issue = create_issue(
                    "local",
                    cfg,
                    "",
                    title="fix: reject null payloads at router entry",
                    body="Investigate crash on null input.",
                    mode="greenlit-cloud",
                    files=[mapped_file],
                    labels=["bug"],
                    repo_dir=root,
                    default_branch="main",
                    tracker=tr,
                )
                self.assertIn("sdid_context", bug_issue)
                ctx = bug_issue["sdid_context"]
                self.assertTrue(ctx["ok"])
                self.assertEqual(ctx["capabilities"], ["CAP-001"])
                self.assertEqual(ctx["decisions"], ["DEC-001", "DEC-002"])
                self.assertEqual(ctx["hazards"], ["HAZ-CORE-01"])
                self.assertEqual(ctx["forbidden_deps"], ["isolated_node"])
                self.assertTrue(any("Never silently fall back" in a["anti_spec"] for a in ctx["anti_specs"]))
                self.assertTrue(any("Latency exceeds 50ms" in t["reopen_trigger"] for t in ctx["reopen_triggers"]))
                self.assertTrue(any("Null payload bypasses" in t["reopen_trigger"] for t in ctx["reopen_triggers"]))
                self.assertIn("## SDID Context", bug_issue["body"])
                self.assertIn("HAZ-CORE-01", bug_issue["body"])
                self.assertIn("DEC-001", bug_issue["body"])

                # 2. Ops issue targeting unmapped code path via ## Target Files surfaces [SpecUnmappedTarget] warning
                ops_issue = create_issue(
                    "local",
                    cfg,
                    "",
                    title="ops: audit orphan module",
                    body=f"## Target Files\n- `{unmapped_file}`\n",
                    mode="needs-design-and-approval",
                    labels=["ops"],
                    repo_dir=root,
                    default_branch="main",
                    tracker=tr,
                )
                self.assertEqual(ops_issue["sdid_context"]["unmapped_targets"], [unmapped_file])
                self.assertTrue(
                    any("[SpecUnmappedTarget]" in w for w in ops_issue["sdid_context"]["warnings"])
                )
                self.assertIn("[SpecUnmappedTarget]", ops_issue["body"])

                # 3. strict=True on exported helper fails closed on unmapped target
                with self.assertRaises(WorkQueueError) as exc_strict:
                    resolve_pre_create_sdid_context([unmapped_file], repo_root=root, cfg=cfg, strict=True)
                self.assertIn("[SpecUnmappedTarget]", str(exc_strict.exception))

                # 4. queue CLI `create --label bug --files ...` end-to-end
                cli_out = io.StringIO()
                with redirect_stdout(cli_out):
                    rc_q = queue_main(
                        [
                            "--repo-dir",
                            str(root),
                            "create",
                            "--title",
                            "fix: cli seam check",
                            "--body",
                            "Repro",
                            "--mode",
                            "greenlit-cloud",
                            "--files",
                            mapped_file,
                            "--label",
                            "bug",
                        ]
                    )
                self.assertEqual(rc_q, 0)
                cli_payload = json.loads(cli_out.getvalue())
                self.assertEqual(cli_payload["sdid_context"]["capabilities"], ["CAP-001"])


class TestDec020ReopenTriggersExport(unittest.TestCase):
    def test_reopen_triggers_unscoped_scoped_and_fail_closed_unknown_target(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            mapped_file, unmapped_file = _setup_dual_profile_spec_repo(root, profile="profile_a")

            # 1. Programmatic & CLI --reopen-triggers --json excludes superseded DEC-002 and includes DEC-001 + HAZ-CORE-01
            rt_all = query_reopen_triggers(root)
            self.assertTrue(rt_all["ok"])
            ids = [item["id"] for item in rt_all["items"]]
            self.assertIn("DEC-001", ids)
            self.assertIn("HAZ-CORE-01", ids)
            self.assertNotIn("DEC-002", ids)

            out_json = io.StringIO()
            with redirect_stdout(out_json):
                rc_scoped = spec_main(
                    ["--repo-root", str(root), "--reopen-triggers", "--context-for", mapped_file, "--json"]
                )
            self.assertEqual(rc_scoped, 0)
            parsed = json.loads(out_json.getvalue())
            rt_scoped = parsed["reopen_triggers"]
            self.assertTrue(rt_scoped["ok"])
            self.assertEqual([item["id"] for item in rt_scoped["items"]], ["DEC-001", "HAZ-CORE-01"])
            self.assertEqual(rt_scoped["trigger_count"], 2)

            # 2. Markdown mode prints clean readable triggers
            out_md = io.StringIO()
            with redirect_stdout(out_md):
                rc_md = spec_main(["--repo-root", str(root), "--reopen-triggers", "--context-for", mapped_file])
            self.assertEqual(rc_md, 0)
            self.assertIn("Latency exceeds 50ms p99 on router dispatch", out_md.getvalue())
            self.assertIn("HAZ-CORE-01", out_md.getvalue())

            # 3. Unknown --context-for target fails closed (exit 1); --include-bodies with --reopen-triggers fails closed
            out_err = io.StringIO()
            err_buf = io.StringIO()
            with redirect_stdout(out_err), redirect_stderr(err_buf):
                rc_bad = spec_main(["--repo-root", str(root), "--reopen-triggers", "--context-for", unmapped_file, "--json"])
            self.assertEqual(rc_bad, 1)
            bad_payload = json.loads(out_err.getvalue())
            self.assertFalse(bad_payload["ok"])
            self.assertFalse(bad_payload["reopen_triggers"]["ok"])

            with self.assertRaises(SystemExit) as exc_inc, redirect_stderr(io.StringIO()):
                spec_main(["--repo-root", str(root), "--reopen-triggers", "--context-for", mapped_file, "--include-bodies"])
            self.assertNotEqual(exc_inc.exception.code, 0)

            # 4. Custom spec.hazards_dir invalidates receipt fingerprint when HAZ-*.md changes
            from sdid._spec_decision_meta import compute_spec_fingerprint

            custom_haz = root / "custom_hazards"
            custom_haz.mkdir()
            haz_file = custom_haz / "HAZ-CUST-01.md"
            haz_file.write_text("---\nid: HAZ-CUST-01\n---\n\nInitial\n", encoding="utf-8")
            fp1 = compute_spec_fingerprint(root, spec_dir="spec", hazards_dir="custom_hazards")
            haz_file.write_text("---\nid: HAZ-CUST-01\n---\n\nUpdated hazard body\n", encoding="utf-8")
            fp2 = compute_spec_fingerprint(root, spec_dir="spec", hazards_dir="custom_hazards")
            self.assertNotEqual(fp1, fp2)
