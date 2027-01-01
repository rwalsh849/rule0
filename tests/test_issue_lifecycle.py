"""Comprehensive positive and negative unit tests for mechanical GitHub issue lifecycle enforcement.

Covers:
  1. Config & schema validation for `queue.enforce_issue_claim_on_push` (Dual Profiles A & B).
  2. Atomic `rule0 queue claim <N> --create-worktree [--branch] [--base]` with rollback on failure.
  3. Opt-in local pre-push & `PreToolUse` issue-claim gate (online, blocked, unclaimed, offline/air-gap).
  4. Server-side `enforcement/github-actions/rule0-issue-lifecycle.yml` template + `sync-pr-issues` /
     `cleanup-merged-issues` helpers and Level-3 asset materialization.
"""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple
import unittest
from unittest.mock import patch

from rule0 import cli, guard
from rule0._guard_issue_claim import (
    ZERO_SHA,
    audit_pre_push_stdin,
    audit_push_issue_claims,
    check_issue_claim_command_guard,
    check_public_issue_author_guard,
    extract_branch_issue_numbers,
    extract_commit_issue_numbers,
    fetch_github_issue_via_gh,
    is_trusted_issue_author,
)
from rule0.config import ConfigError, ProjectConfig, QueueConfig, Rule0Config, load_config

try:
    from poweruser import queue
    from poweruser.config import (
        ProjectConfig as PoweruserProjectConfig,
        QueueConfig as PoweruserQueueConfig,
    )
    from poweruser._queue_lifecycle import (
        cleanup_push_issue_labels,
        extract_closing_issue_numbers,
        extract_pr_referenced_issues,
        sync_pr_issue_lifecycle,
    )
    from poweruser.tracker import WorkQueueError
    _POWERUSER_AVAILABLE = True
except ImportError:
    queue = None  # type: ignore[assignment]
    PoweruserProjectConfig = None  # type: ignore[assignment]
    PoweruserQueueConfig = None  # type: ignore[assignment]
    cleanup_push_issue_labels = None  # type: ignore[assignment]
    extract_closing_issue_numbers = None  # type: ignore[assignment]
    extract_pr_referenced_issues = None  # type: ignore[assignment]
    sync_pr_issue_lifecycle = None  # type: ignore[assignment]
    WorkQueueError = RuntimeError  # type: ignore[assignment,misc]
    _POWERUSER_AVAILABLE = False

REPO_ROOT = Path(__file__).resolve().parent.parent
LIFECYCLE_WORKFLOW_PATH = REPO_ROOT / "enforcement" / "github-actions" / "rule0-issue-lifecycle.yml"
PRE_PUSH_HOOK_PATH = REPO_ROOT / "enforcement" / "git-hooks" / "pre-push"


def _git(repo_dir: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.setdefault("GIT_AUTHOR_NAME", "Rule0 Test")
    env.setdefault("GIT_AUTHOR_EMAIL", "test@example.com")
    env.setdefault("GIT_COMMITTER_NAME", "Rule0 Test")
    env.setdefault("GIT_COMMITTER_EMAIL", "test@example.com")
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=15.0,
        env=env,
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return proc


def _init_git_repo(root: Path, *, branch: str = "main", commit_msg: str = "init") -> str:
    _git(root, "init", "-b", branch)
    _git(root, "config", "user.name", "Rule0 Test")
    _git(root, "config", "user.email", "test@example.com")
    (root / "README.md").write_text("# demo\n", encoding="utf-8")
    _git(root, "add", "README.md")
    _git(root, "commit", "-m", commit_msg)
    return _git(root, "rev-parse", "HEAD").stdout.strip()


class _FakeTracker:
    backend_name = "github"
    supports_prs = True
    target_name = "acme/demo"

    def __init__(
        self,
        issues: Dict[str, Dict[str, Any]],
        *,
        fail_on_update: bool = False,
    ) -> None:
        self.issues: Dict[str, Dict[str, Any]] = {
            str(k): dict(v) for k, v in issues.items()
        }
        self.fail_on_update = fail_on_update
        self.updates: List[Tuple[str, Dict[str, Any]]] = []
        self.comments: List[Tuple[str, str]] = []

    def ensure_labels(self, desired: Dict[str, Dict[str, str]]) -> Dict[str, Any]:
        return {"created": [], "existing_count": len(desired)}

    def list_open_issues(self) -> List[Dict[str, Any]]:
        return [
            dict(item)
            for item in self.issues.values()
            if str(item.get("state") or "open").lower() == "open" and "pull_request" not in item
        ]

    def get_issue(self, issue_id: str) -> Dict[str, Any]:
        key = str(issue_id)
        if key not in self.issues:
            raise WorkQueueError(f"GitHub API HTTP 404: issue #{key} not found")
        return dict(self.issues[key])

    def create_issue(
        self,
        *,
        title: str,
        body: str,
        labels: Sequence[str],
        blocked_by: Sequence[str] = (),
    ) -> Dict[str, Any]:
        num = len(self.issues) + 1
        rec = {
            "id": str(num),
            "number": num,
            "title": title,
            "body": body,
            "labels": [{"name": lbl} for lbl in labels],
            "state": "open",
            "blocked_by": list(blocked_by),
        }
        self.issues[str(num)] = rec
        return dict(rec)

    def update_issue(
        self,
        issue_id: str,
        *,
        labels: Optional[Sequence[str]] = None,
        state: Optional[str] = None,
        title: Optional[str] = None,
        body: Optional[str] = None,
        blocked_by: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        if self.fail_on_update:
            raise WorkQueueError("Simulated GitHub API 500 during update_issue")
        key = str(issue_id)
        rec = self.issues[key]
        patch_rec: Dict[str, Any] = {}
        if labels is not None:
            rec["labels"] = [{"name": lbl} for lbl in labels]
            patch_rec["labels"] = list(labels)
        if state is not None:
            rec["state"] = state
            patch_rec["state"] = state
        if title is not None:
            rec["title"] = title
            patch_rec["title"] = title
        if body is not None:
            rec["body"] = body
            patch_rec["body"] = body
        if blocked_by is not None:
            rec["blocked_by"] = list(blocked_by)
            patch_rec["blocked_by"] = list(blocked_by)
        self.updates.append((key, patch_rec))
        return dict(rec)

    def add_comment(self, issue_id: str, body: str) -> Dict[str, Any]:
        self.comments.append((str(issue_id), body))
        return {"body": body}


class TestIssueLifecycleConfig(unittest.TestCase):
    def test_enforce_issue_claim_on_push_defaults_false_and_validates_dual_profiles(self) -> None:
        # Profile A (single-package) and Profile B (monorepo)
        for profile_name, scan_dirs in (
            ("profile_a", ["src", "scripts"]),
            ("profile_b", ["backend", "frontend"]),
        ):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                (root / ".agents").mkdir()
                cfg_file = root / ".agents" / "rule0.json"
                cfg_file.write_text(
                    json.dumps(
                        {
                            "schema_version": "1.0",
                            "repo_name": profile_name,
                            "rule0": {"scan_dirs": scan_dirs},
                            "queue": {"tracker_backend": "github"},
                        }
                    ),
                    encoding="utf-8",
                )
                cfg_default = load_config(root)
                self.assertFalse(cfg_default.queue.enforce_issue_claim_on_push)

                cfg_file.write_text(
                    json.dumps(
                        {
                            "schema_version": "1.0",
                            "repo_name": profile_name,
                            "rule0": {"scan_dirs": scan_dirs},
                            "queue": {"enforce_issue_claim_on_push": True},
                        }
                    ),
                    encoding="utf-8",
                )
                cfg_enabled = load_config(root)
                self.assertTrue(cfg_enabled.queue.enforce_issue_claim_on_push)

                for bad_val in ("true", 1, None, []):
                    cfg_file.write_text(
                        json.dumps({"queue": {"enforce_issue_claim_on_push": bad_val}}),
                        encoding="utf-8",
                    )
                    with self.assertRaises(ConfigError):
                        load_config(root)


class TestAtomicClaimCreateWorktree(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not _POWERUSER_AVAILABLE:
            raise unittest.SkipTest(
                "Optional companion `rule0-poweruser` package (https://github.com/rwalsh849/rule0-poweruser) not installed"
            )
    def _sample_cfg(self) -> Any:
        return PoweruserProjectConfig(
            repo_name="demo",
            github_repo="acme/demo",
            queue=PoweruserQueueConfig(
                area_labels={"area:core": ("src/core/**",), "area:api": ("backend/api/**",)},
                integration_branch="integrate/train",
            ),
        )

    def test_atomic_claim_creates_worktree_applies_local_label_and_strips_needs_design(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve() / "demo"
            root.mkdir()
            head_sha = _init_git_repo(root)
            cfg = self._sample_cfg()
            tracker = _FakeTracker(
                {
                    "42": {
                        "number": 42,
                        "state": "open",
                        "title": "Add Mechanical Issue Lifecycle Guard",
                        "labels": [
                            {"name": "needs-design-and-approval"},
                            {"name": "area:core"},
                        ],
                        "body": "## Target Files\n- `src/core/auth.py`\n",
                    },
                    "43": {
                        "number": 43,
                        "state": "open",
                        "title": "Disjoint work in same area",
                        "labels": [{"name": "in-progress:local"}, {"name": "area:core"}],
                        "body": "## Target Files\n- `src/core/billing.py`\n",
                    },
                }
            )

            res = queue.claim_issue(
                "acme/demo",
                cfg,
                "",
                issue_number=42,
                create_worktree=True,
                repo_dir=root,
                tracker=tracker,
            )
            self.assertEqual(res["claimed_label"], "in-progress:local")
            self.assertIn("in-progress:local", res["labels"])
            self.assertNotIn("needs-design-and-approval", res["labels"])
            self.assertEqual(res["branch"], "feat/issue-42-add-mechanical-issue-lifecycle-guard")
            self.assertEqual(res["base_ref"], "HEAD")
            wt_path = Path(res["worktree_path"])
            self.assertTrue(wt_path.is_dir())
            self.assertEqual(_git(wt_path, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip(), res["branch"])
            self.assertEqual(_git(wt_path, "rev-parse", "HEAD").stdout.strip(), head_sha)
            self.assertEqual(len(tracker.updates), 1)
            self.assertEqual(len(tracker.comments), 1)

            # Explicit --branch and --base works cleanly on second disjoint issue
            tracker.issues["44"] = {
                "number": 44,
                "state": "open",
                "title": "Custom branch test",
                "labels": [{"name": "greenlit:local"}, {"name": "area:api"}],
                "body": "## Target Files\n- `backend/api/routes.py`\n",
            }
            res2 = queue.claim_issue(
                "acme/demo",
                cfg,
                "",
                issue_number=44,
                branch="feat/custom-api-44",
                base=head_sha,
                create_worktree=True,
                repo_dir=root,
                tracker=tracker,
            )
            self.assertEqual(res2["branch"], "feat/custom-api-44")
            self.assertEqual(res2["base_ref"], head_sha)
            wt2 = Path(res2["worktree_path"])
            self.assertTrue(wt2.is_dir())
            self.assertEqual(_git(wt2, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip(), "feat/custom-api-44")

    def test_atomic_claim_fails_closed_on_closed_blocked_decision_claimed_and_overlap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve() / "demo"
            root.mkdir()
            _init_git_repo(root)
            cfg = self._sample_cfg()
            tracker = _FakeTracker(
                {
                    "10": {"number": 10, "state": "closed", "title": "Closed", "labels": [{"name": "greenlit:local"}], "body": ""},
                    "11": {"number": 11, "state": "open", "title": "Blocked", "labels": [{"name": "blocked"}], "body": ""},
                    "12": {"number": 12, "state": "open", "title": "Decision", "labels": [{"name": "needs-decision"}], "body": ""},
                    "13": {"number": 13, "state": "open", "title": "AlreadyLocal", "labels": [{"name": "in-progress:local"}], "body": ""},
                    "14": {"number": 14, "state": "open", "title": "AlreadyPR", "labels": [{"name": "pr-open:remote"}], "body": ""},
                    "15": {
                        "number": 15,
                        "state": "open",
                        "title": "ActiveOwner",
                        "labels": [{"name": "in-progress:local"}, {"name": "area:core"}],
                        "body": "## Target Files\n- `src/core/shared.py`\n",
                    },
                    "16": {
                        "number": 16,
                        "state": "open",
                        "title": "OverlappingTarget",
                        "labels": [{"name": "greenlit:local"}, {"name": "area:core"}],
                        "body": "## Target Files\n- `src/core/shared.py`\n",
                    },
                    "17": {
                        "number": 17,
                        "state": "open",
                        "title": "NoTargetsSameArea",
                        "labels": [{"name": "greenlit:local"}, {"name": "area:core"}],
                        "body": "",
                    },
                }
            )
            wt_parent = root.parent / "demo_worktrees"

            for bad_id, expected_substr in (
                (10, "closed"),
                (11, "blocked"),
                (12, "needs-decision"),
                (13, "already claimed"),
                (14, "already claimed"),
                (16, "conflicts with active work"),
                (17, "conflicts with active work"),
            ):
                with self.assertRaises(WorkQueueError) as cm:
                    queue.claim_issue(
                        "acme/demo",
                        cfg,
                        "",
                        issue_number=bad_id,
                        create_worktree=True,
                        repo_dir=root,
                        tracker=tracker,
                    )
                self.assertIn(expected_substr, str(cm.exception).lower())

            # Zero tracker writes and zero worktrees created across all rejected claims
            self.assertEqual(tracker.updates, [])
            self.assertEqual(tracker.comments, [])
            self.assertFalse(wt_parent.exists())

            # Invalid --base without worktree or invalid ref fails closed
            with self.assertRaises(WorkQueueError):
                queue.claim_issue(
                    "acme/demo",
                    cfg,
                    "",
                    issue_number=16,
                    branch="feat/x",
                    base="origin/main",
                    create_worktree=False,
                    repo_dir=root,
                    tracker=tracker,
                )

    def test_atomic_claim_rolls_back_worktree_and_branch_if_tracker_update_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve() / "demo"
            root.mkdir()
            _init_git_repo(root)
            cfg = self._sample_cfg()
            tracker = _FakeTracker(
                {
                    "55": {
                        "number": 55,
                        "state": "open",
                        "title": "Rollback check",
                        "labels": [{"name": "greenlit:local"}],
                        "body": "",
                    }
                },
                fail_on_update=True,
            )

            with self.assertRaises(WorkQueueError):
                queue.claim_issue(
                    "acme/demo",
                    cfg,
                    "",
                    issue_number=55,
                    branch="feat/issue-55-rollback",
                    create_worktree=True,
                    repo_dir=root,
                    tracker=tracker,
                )

            wt_dir = root.parent / "demo_worktrees" / "feat-issue-55-rollback"
            self.assertFalse(wt_dir.exists())
            br_list = _git(root, "branch", "--list", "feat/issue-55-rollback").stdout.strip()
            self.assertEqual(br_list, "")


class TestPrePushAndPreToolUseIssueClaimGate(unittest.TestCase):
    def test_branch_and_commit_issue_number_parsing(self) -> None:
        self.assertEqual(extract_branch_issue_numbers("feat/my-feature-42"), [42])
        self.assertEqual(extract_branch_issue_numbers("feat/issue-244-process-drift"), [244])
        self.assertEqual(extract_branch_issue_numbers("fix/19-login-bug"), [19])
        self.assertEqual(extract_branch_issue_numbers("feat/#7-quick-fix"), [7])
        # Non-feature / version / date branches must not false-positive
        for non_match in (
            "main",
            "master",
            "HEAD",
            "integrate/train",
            "release/v1.3.0",
            "fix/v0-21-0-cold-audit",
            "chore/snapshot-2026-12-25",
            "feat/2026-12-25-snapshot",
            "chore/2026-q4-cleanup",
            "chore/v1-4",
            "dependabot/pip/pytest-9",
        ):
            self.assertEqual(extract_branch_issue_numbers(non_match), [], non_match)

        msg = (
            "feat: wire gate\r\n\r\n"
            "Refs #10\r\n"
            "Closes #11, Fixes: #12, Resolves acme/demo#13\r\n"
            "Part of https://github.com/acme/demo/issues/14\r\n"
            "Refs other/repo#99\r\n"
            "See [#88](https://github.com/other/repo/pull/88)\r\n"
            "<!-- Closes #666 -->\r\n"
            "```text\r\nCloses #777\r\n```\r\n"
            "````md\r\n```py\r\nFixes #778\r\n```\r\n````\r\n"
            "Inline `Fixes #888` ignored.\r\n"
        )
        self.assertEqual(extract_commit_issue_numbers(msg, github_repo="acme/demo"), [10, 11, 12, 13, 14])

    def test_opt_in_pre_push_claim_gate_positive_negative_and_pretooluse(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _init_git_repo(root)
            (root / ".agents").mkdir()
            cfg_path = root / ".agents" / "rule0.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "github_repo": "acme/demo",
                        "queue": {"enforce_issue_claim_on_push": True},
                    }
                ),
                encoding="utf-8",
            )
            _git(root, "checkout", "-b", "feat/lifecycle-42")
            (root / "work.txt").write_text("hello\n", encoding="utf-8")
            _git(root, "add", "work.txt")
            _git(root, "commit", "-m", "feat: add work\n\nCloses #43\nRefs #44")

            # 1. All open referenced issues claimed + closed ref -> PASS
            def fetcher_ok(num: int, slug: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
                self.assertEqual(slug, "acme/demo")
                db = {
                    42: {"state": "OPEN", "labels": [{"name": "in-progress:local"}]},
                    43: {"state": "OPEN", "labels": [{"name": "pr-open:remote"}]},
                    44: {"state": "CLOSED", "labels": []},
                }
                return db[num], None

            cfg = load_config(root)
            v_ok, w_ok = audit_push_issue_claims(root, config=cfg, issue_fetcher=fetcher_ok)
            self.assertEqual(v_ok, [])
            self.assertEqual(w_ok, [])

            # 2. Unclaimed open issue + blocked issue + needs-decision issue -> FAIL CLOSED
            def fetcher_bad(num: int, _slug: str, **_kw: Any) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
                db = {
                    42: {"state": "OPEN", "labels": [{"name": "greenlit:local"}]},
                    43: {"state": "OPEN", "labels": [{"name": "in-progress:local"}, {"name": "blocked"}]},
                    44: {"state": "OPEN", "labels": [{"name": "needs-decision"}]},
                }
                return db[num], None

            v_bad, w_bad = audit_push_issue_claims(root, config=cfg, issue_fetcher=fetcher_bad)
            self.assertEqual(w_bad, [])
            self.assertEqual(len(v_bad), 3)
            self.assertIn("poweruser queue claim 42", v_bad[0])
            self.assertIn("blocked", v_bad[1])
            self.assertIn("needs-decision", v_bad[2])

            # 3. PreToolUse denies `git push` when unclaimed, allows `--tags` and `--delete`
            reason, warns = check_issue_claim_command_guard(
                "git push -u origin feat/lifecycle-42",
                root,
                config=cfg,
                issue_fetcher=fetcher_bad,
            )
            self.assertIsNotNone(reason)
            self.assertIn("[IssueClaimGate]", reason or "")
            self.assertEqual(warns, [])

            reason_tags, _ = check_issue_claim_command_guard(
                "git push origin --tags",
                root,
                config=cfg,
                issue_fetcher=fetcher_bad,
            )
            self.assertIsNone(reason_tags)

            reason_del, _ = check_issue_claim_command_guard(
                "git push origin --delete feat/lifecycle-42",
                root,
                config=cfg,
                issue_fetcher=fetcher_bad,
            )
            self.assertIsNone(reason_del)

            # 4. Disabled by default -> zero queries, zero blocks
            cfg_disabled = ProjectConfig(github_repo="acme/demo", queue=QueueConfig(enforce_issue_claim_on_push=False))
            called: List[int] = []

            def fetcher_spy(num: int, _slug: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
                called.append(num)
                return {"state": "OPEN", "labels": []}, None

            v_off, w_off = audit_push_issue_claims(root, config=cfg_disabled, issue_fetcher=fetcher_spy)
            self.assertEqual((v_off, w_off, called), ([], [], []))

            # 5. End-to-end guard.handle_hook_payload PreToolUse integration
            with patch("rule0._guard_issue_claim.fetch_github_issue_via_gh", side_effect=fetcher_bad):
                resp = guard.handle_hook_payload(
                    {
                        "hookEventName": "PreToolUse",
                        "cwd": str(root),
                        "toolCall": {"name": "run_command", "args": {"CommandLine": "git push origin feat/lifecycle-42"}},
                    },
                    repo_root=root,
                    config=cfg,
                )
            self.assertEqual(resp["decision"], "deny")
            self.assertIn("[IssueClaimGate]", resp["reason"])

    def test_offline_airgapped_host_emits_explicit_warning_without_blocking(self) -> None:
        # 1. Missing `gh` binary
        with patch("rule0._guard_issue_claim.shutil.which", return_value=None):
            data, warn = fetch_github_issue_via_gh(42, "acme/demo")
        self.assertIsNone(data)
        self.assertIsNotNone(warn)
        self.assertIn("gh", warn or "")

        # 2. Subprocess timeout does not hang or block
        with (
            patch("rule0._guard_issue_claim.shutil.which", return_value="/usr/bin/gh"),
            patch(
                "rule0._guard_issue_claim.subprocess.run",
                side_effect=subprocess.TimeoutExpired(cmd=["gh"], timeout=8.0),
            ),
        ):
            data_t, warn_t = fetch_github_issue_via_gh(42, "acme/demo")
        self.assertIsNone(data_t)
        self.assertIsNotNone(warn_t)
        self.assertIn("Timed out", warn_t or "")

        # 3. DNS / offline stderr degrades to warning; CLI --check-issue-claim exits 0 with stderr warning
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _init_git_repo(root)
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"github_repo": "acme/demo", "queue": {"enforce_issue_claim_on_push": True}}),
                encoding="utf-8",
            )
            _git(root, "checkout", "-b", "feat/issue-99-offline")

            offline_proc = subprocess.CompletedProcess(
                args=["gh"],
                returncode=1,
                stdout="",
                stderr="error connecting to api.github.com: dial tcp: lookup api.github.com: no such host",
            )
            real_run = subprocess.run

            def _run_side_effect(cmd: Sequence[str], *a: Any, **kw: Any) -> subprocess.CompletedProcess[str]:
                if cmd and str(cmd[0]) == "gh":
                    return offline_proc
                return real_run(cmd, *a, **kw)

            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with (
                patch("rule0._guard_issue_claim.shutil.which", return_value="/usr/bin/gh"),
                patch("rule0._guard_issue_claim.subprocess.run", side_effect=_run_side_effect),
                redirect_stdout(out_buf),
                redirect_stderr(err_buf),
            ):
                rc = guard.main(["--repo-root", str(root), "--check-issue-claim"])
            self.assertEqual(rc, 0)
            self.assertIn("WARNING:", err_buf.getvalue())
            self.assertIn("unreachable", err_buf.getvalue().lower())

    def test_managed_and_portable_pre_push_hooks_include_issue_claim_flag(self) -> None:
        rendered = cli._render_managed_hook("pre-push")
        self.assertIn(f"{cli.MANAGED_HOOK_MARKER} v6", rendered)
        self.assertIn("--check-issue-claim --pre-push-stdin", rendered)
        self.assertNotIn("--no-cache", rendered)
        self.assertIn('export RULE0_FRICTION_SOURCE="${RULE0_FRICTION_SOURCE:-pre_push}"', rendered)
        portable = PRE_PUSH_HOOK_PATH.read_text(encoding="utf-8")
        self.assertIn("--check-issue-claim --pre-push-stdin", portable)
        self.assertNotIn("--no-cache", portable)
        self.assertIn('export RULE0_FRICTION_SOURCE="${RULE0_FRICTION_SOURCE:-pre_push}"', portable)

    def test_cold_audit_pre_push_stdin_refspecs_and_pretooluse_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            main_sha = _init_git_repo(root)
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps({"github_repo": "acme/demo", "queue": {"enforce_issue_claim_on_push": True}}),
                encoding="utf-8",
            )
            cfg = load_config(root)
            _git(root, "checkout", "-b", "feat/issue-42-work")
            (root / "f.txt").write_text("x\n", encoding="utf-8")
            _git(root, "add", "f.txt")
            _git(root, "commit", "-m", "feat: work on #42")
            feat_sha = _git(root, "rev-parse", "HEAD").stdout.strip()

            def fetcher_unclaimed(num: int, _slug: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
                return {"state": "OPEN", "labels": [{"name": "greenlit:local"}]}, None

            # 1. Tag push and branch delete via pre-push stdin DO NOT false-positive while on feat/issue-42-work
            v_tag, _ = audit_pre_push_stdin(
                root,
                f"refs/tags/v1.4.0 {feat_sha} refs/tags/v1.4.0 {ZERO_SHA}\n",
                config=cfg,
                issue_fetcher=fetcher_unclaimed,
            )
            self.assertEqual(v_tag, [])
            v_del, _ = audit_pre_push_stdin(
                root,
                f"(delete) {ZERO_SHA} refs/heads/old-branch {main_sha}\n",
                config=cfg,
                issue_fetcher=fetcher_unclaimed,
            )
            self.assertEqual(v_del, [])

            # 2. PreToolUse catches `@`, `HEAD:feat/renamed`, `feat/work:feat/issue-42`, `HEAD:main`
            for push_cmd in (
                "git push origin @",
                "git push origin HEAD:feat/renamed",
                "git push origin HEAD:main",
                "git push origin --all",
            ):
                reason, _ = check_issue_claim_command_guard(
                    push_cmd,
                    root,
                    config=cfg,
                    issue_fetcher=fetcher_unclaimed,
                )
                self.assertIsNotNone(reason, push_cmd)
                self.assertIn("42", reason or "")

            # 3. Switching back to main: pushing feat/issue-42-work via pre-push stdin or --all STILL blocks!
            _git(root, "checkout", "main")
            v_from_main, _ = audit_pre_push_stdin(
                root,
                f"refs/heads/feat/issue-42-work {feat_sha} refs/heads/feat/issue-42-work {ZERO_SHA}\n",
                config=cfg,
                issue_fetcher=fetcher_unclaimed,
            )
            self.assertEqual(len(v_from_main), 1)
            self.assertIn("42", v_from_main[0])

            reason_all, _ = check_issue_claim_command_guard(
                "git push origin --all",
                root,
                config=cfg,
                issue_fetcher=fetcher_unclaimed,
            )
            self.assertIsNotNone(reason_all)
            self.assertIn("42", reason_all or "")

            # 4. Repo-not-found gh error fails closed instead of silently skipping
            repo_err_proc = subprocess.CompletedProcess(
                args=["gh"],
                returncode=1,
                stdout="",
                stderr="GraphQL: Could not resolve to a Repository with the name 'acme/missing'.",
            )
            with (
                patch("rule0._guard_issue_claim.shutil.which", return_value="/usr/bin/gh"),
                patch("rule0._guard_issue_claim.subprocess.run", return_value=repo_err_proc),
            ):
                with self.assertRaises(RuntimeError) as cm_repo:
                    fetch_github_issue_via_gh(42, "acme/missing")
                self.assertIn("repository", str(cm_repo.exception).lower())

            # 5. Non-github tracker skips gh cleanly with explicit warning
            cfg_local = ProjectConfig(queue=QueueConfig(tracker_backend="local", enforce_issue_claim_on_push=True))
            v_loc, w_loc = audit_push_issue_claims(root, config=cfg_local, branch_override="feat/issue-42-work")
            self.assertEqual(v_loc, [])
            self.assertEqual(len(w_loc), 1)
            self.assertIn("tracker_backend='local'", w_loc[0])

    def test_rebased_force_push_excludes_already_merged_origin_base_commits_dual_profile(self) -> None:
        """Regression test for issue #280 across Profile A (origin/main) and Profile B (origin/integrate/train)."""
        for profile, base_branch, target_dir in (
            ("profile_a", "main", "src"),
            ("profile_b", "integrate/train", "backend"),
        ):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as td:
                tmp = Path(td).resolve()
                bare = tmp / "origin.git"
                _git(tmp, "init", "--bare", str(bare))

                root = tmp / "repo"
                root.mkdir()
                _init_git_repo(root, branch="main")
                (root / ".agents").mkdir()
                (root / ".agents" / "rule0.json").write_text(
                    json.dumps(
                        {
                            "github_repo": "acme/demo",
                            "queue": {
                                "enforce_issue_claim_on_push": True,
                                "integration_branch": "integrate/train",
                            },
                        }
                    ),
                    encoding="utf-8",
                )
                (root / target_dir).mkdir(parents=True, exist_ok=True)
                (root / target_dir / "base.py").write_text("X = 1\n", encoding="utf-8")
                _git(root, "add", ".")
                _git(root, "commit", "-m", "chore: initial config")
                _git(root, "remote", "add", "origin", str(bare))
                _git(root, "push", "-u", "origin", "main")
                if base_branch != "main":
                    _git(root, "checkout", "-b", base_branch)
                    _git(root, "push", "-u", "origin", base_branch)

                cfg = load_config(root)

                # 1. Create feature branch for #1005 and push initial commit to origin
                _git(root, "checkout", "-b", "feat/feature-1005")
                (root / target_dir / "feat_1005.py").write_text("V = 1\n", encoding="utf-8")
                _git(root, "add", ".")
                _git(root, "commit", "-m", "feat: implement part A (Refs #1005)")
                _git(root, "push", "-u", "origin", "feat/feature-1005")
                old_remote_sha = _git(root, "rev-parse", "HEAD").stdout.strip()

                # 2. Unrelated multi-phase issue #1016 merges into origin/<base_branch>
                #    (stays open without pr-open:* / in-progress:* claim label)
                _git(root, "checkout", base_branch)
                (root / target_dir / "other_1016.py").write_text("Y = 2\n", encoding="utf-8")
                _git(root, "add", ".")
                _git(root, "commit", "-m", "feat: phase 2 milestone (Refs #1016)")
                _git(root, "push", "origin", base_branch)

                # 3. Rebase feat/feature-1005 onto updated origin/<base_branch>
                _git(root, "checkout", "feat/feature-1005")
                _git(root, "rebase", f"origin/{base_branch}")
                rebased_sha = _git(root, "rev-parse", "HEAD").stdout.strip()
                self.assertNotEqual(rebased_sha, old_remote_sha)

                queried: List[int] = []

                def fetcher_1005_claimed_1016_unclaimed(
                    num: int, _slug: str
                ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
                    queried.append(num)
                    if num == 1005:
                        return {"state": "OPEN", "labels": [{"name": "pr-open:local"}]}, None
                    # #1016 (merged on origin base) is still open without active claim label
                    return {"state": "OPEN", "labels": [{"name": "greenlit:local"}]}, None

                # Pre-push stdin force-push: MUST NOT scan #1016 from origin/<base_branch>
                v_pre, w_pre = audit_pre_push_stdin(
                    root,
                    f"refs/heads/feat/feature-1005 {rebased_sha} refs/heads/feat/feature-1005 {old_remote_sha}\n",
                    config=cfg,
                    issue_fetcher=fetcher_1005_claimed_1016_unclaimed,
                )
                self.assertEqual(v_pre, [])
                self.assertEqual(w_pre, [])
                self.assertEqual(queried, [1005])

                # PreToolUse (upstream @{u} path without remote_sha): MUST ALSO exclude #1016
                queried.clear()
                reason_pt, warns_pt = check_issue_claim_command_guard(
                    "git push --force-with-lease origin feat/feature-1005",
                    root,
                    config=cfg,
                    issue_fetcher=fetcher_1005_claimed_1016_unclaimed,
                )
                self.assertIsNone(reason_pt)
                self.assertEqual(warns_pt, [])
                self.assertEqual(queried, [1005])

                # Negative / fail-closed check: an unclaimed issue #1005 on the rebased branch STILL blocks!
                def fetcher_all_unclaimed(num: int, _slug: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
                    return {"state": "OPEN", "labels": [{"name": "greenlit:local"}]}, None

                v_fail, _ = audit_pre_push_stdin(
                    root,
                    f"refs/heads/feat/feature-1005 {rebased_sha} refs/heads/feat/feature-1005 {old_remote_sha}\n",
                    config=cfg,
                    issue_fetcher=fetcher_all_unclaimed,
                )
                self.assertEqual(len(v_fail), 1)
                self.assertIn("#1005", v_fail[0])
                self.assertNotIn("#1016", v_fail[0])


class TestServerSideIssueLifecycle(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not _POWERUSER_AVAILABLE:
            raise unittest.SkipTest(
                "Optional companion `rule0-poweruser` package (https://github.com/rwalsh849/rule0-poweruser) not installed"
            )
    def test_pr_issue_sync_fails_closed_before_mutation_and_is_idempotent(self) -> None:
        self.assertEqual(
            extract_pr_referenced_issues(
                "feat: guard (#10)",
                "Closes #11\r\n"
                "Refs https://github.com/acme/demo/issues/12\r\n"
                "See [#88](https://github.com/other/repo/pull/88)\r\n"
                "<!-- Closes #555 -->\r\n"
                "`#999`\r\n"
                "```text\r\n#888\r\n```\r\n"
                "other/repo#77\r\n",
                github_repo="acme/demo",
            ),
            [10, 11, 12],
        )

        # Negative: blocked or needs-decision fails closed with ZERO mutations even on sibling valid issue
        tracker_blocked = _FakeTracker(
            {
                "10": {"number": 10, "state": "open", "labels": [{"name": "in-progress:local"}]},
                "11": {"number": 11, "state": "open", "labels": [{"name": "blocked"}]},
            }
        )
        with self.assertRaises(WorkQueueError) as cm:
            sync_pr_issue_lifecycle(
                tracker_blocked,
                pr_title="feat: sync #10",
                pr_body="Closes #11",
                github_repo="acme/demo",
            )
        self.assertIn("#11", str(cm.exception))
        self.assertIn("blocked", str(cm.exception))
        self.assertEqual(tracker_blocked.updates, [])

        tracker_decision = _FakeTracker(
            {"12": {"number": 12, "state": "open", "labels": [{"name": "needs-decision"}]}}
        )
        with self.assertRaises(WorkQueueError) as cm_dec:
            sync_pr_issue_lifecycle(
                tracker_decision,
                pr_title="feat: Closes #12",
                pr_body="",
                github_repo="acme/demo",
            )
        self.assertIn("needs-decision", str(cm_dec.exception))
        self.assertEqual(tracker_decision.updates, [])

        # Positive + Idempotency + PR-number/closed/404 skipping + remote/cloud lane preservation
        tracker_ok = _FakeTracker(
            {
                "20": {
                    "number": 20,
                    "state": "open",
                    "labels": [{"name": "in-progress:local"}, {"name": "needs-design-and-approval"}, {"name": "area:core"}],
                },
                "21": {
                    "number": 21,
                    "state": "open",
                    "labels": [{"name": "in-progress:remote"}],
                },
                "24": {
                    "number": 24,
                    "state": "open",
                    "labels": [{"name": "pr-open:cloud"}, {"name": "area:core"}],
                },
                "22": {"number": 22, "state": "closed", "labels": [{"name": "blocked"}]},
                "23": {"number": 23, "state": "open", "pull_request": {"url": "..."}, "labels": []},
            }
        )
        res1 = sync_pr_issue_lifecycle(
            tracker_ok,
            pr_title="feat: Closes #20, Fixes #21, Resolves #24",
            pr_body="Closes #22, Fixes #23, Resolves #999",
            github_repo="acme/demo",
        )
        self.assertEqual(len(res1["updated"]), 2)
        self.assertEqual(res1["unchanged"], [24])
        self.assertEqual(res1["skipped_closed"], [22])
        self.assertEqual(res1["skipped_non_issue"], [23])
        self.assertEqual(res1["skipped_not_found"], [999])
        labels_20 = {x["name"] for x in tracker_ok.issues["20"]["labels"]}
        self.assertEqual(labels_20, {"pr-open:local", "area:core"})
        labels_21 = {x["name"] for x in tracker_ok.issues["21"]["labels"]}
        self.assertEqual(labels_21, {"pr-open:remote"})
        # Cloud lane must stay solely pr-open:cloud (never duplicated with pr-open:local)
        labels_24 = {x["name"] for x in tracker_ok.issues["24"]["labels"]}
        self.assertEqual(labels_24, {"pr-open:cloud", "area:core"})

        # Missing token on GitHubTrackerBackend fails closed instead of swallowing 404s
        no_tok_backend = queue.GitHubTrackerBackend("acme/private", "", requester=lambda *_a: {})
        with self.assertRaises(WorkQueueError):
            sync_pr_issue_lifecycle(no_tok_backend, pr_title="Closes #1", pr_body="", github_repo="acme/private")

        # Canonical status labels include remote lane labels
        self.assertIn("in-progress:remote", queue.QUEUE_STATUS_LABELS)
        self.assertIn("pr-open:remote", queue.QUEUE_STATUS_LABELS)

        # Claiming a PR number fails closed
        with self.assertRaises(WorkQueueError) as cm_pr:
            queue.claim_issue("acme/demo", ProjectConfig(), "", issue_number=23, branch="feat/x", tracker=tracker_ok)
        self.assertIn("pull request", str(cm_pr.exception).lower())

        # Second run is 100% idempotent (0 additional writes)
        prev_writes = len(tracker_ok.updates)
        res2 = sync_pr_issue_lifecycle(
            tracker_ok,
            pr_title="feat: Closes #20, Fixes #21, Resolves #24",
            pr_body="Closes #22, Fixes #23, Resolves #999",
            github_repo="acme/demo",
        )
        self.assertEqual(res2["updated"], [])
        self.assertEqual(res2["unchanged"], [20, 21, 24])
        self.assertEqual(len(tracker_ok.updates), prev_writes)

    def test_push_cleanup_strips_stale_labels_strictly_for_closing_keywords_idempotently(self) -> None:
        self.assertEqual(
            extract_closing_issue_numbers(
                "Closes #30\nFixes: #31\nResolves acme/demo#32\nRefs #33\nPart of #34\nSee #35\n```\nCloses #99\n```",
                github_repo="acme/demo",
            ),
            [30, 31, 32],
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            before_sha = _init_git_repo(root)
            (root / "a.txt").write_text("1\n", encoding="utf-8")
            _git(root, "add", "a.txt")
            _git(root, "commit", "-m", "feat: land work\n\nCloses #30\nFixes #31\nRefs #32\nPart of #33")
            head_sha = _git(root, "rev-parse", "HEAD").stdout.strip()

            tracker = _FakeTracker(
                {
                    "30": {
                        "number": 30,
                        "state": "closed",
                        "labels": [
                            {"name": "pr-open:local"},
                            {"name": "in-progress:local"},
                            {"name": "integrated:train"},
                            {"name": "area:core"},
                        ],
                    },
                    "31": {
                        "number": 31,
                        "state": "closed",
                        "labels": [{"name": "pr-open:remote"}],
                    },
                    "32": {
                        "number": 32,
                        "state": "open",
                        "labels": [{"name": "in-progress:local"}],
                    },
                    "33": {
                        "number": 33,
                        "state": "open",
                        "labels": [{"name": "pr-open:local"}],
                    },
                }
            )
            res = cleanup_push_issue_labels(
                tracker,
                repo_dir=root,
                before_sha=before_sha,
                head_sha=head_sha,
                github_repo="acme/demo",
            )
            self.assertEqual(res["closing_issues"], [30, 31])
            self.assertEqual([c["issue"] for c in res["cleaned"]], [30, 31])
            self.assertEqual({x["name"] for x in tracker.issues["30"]["labels"]}, {"area:core"})
            self.assertEqual(tracker.issues["31"]["labels"], [])
            # Non-closing Refs/Part of issues MUST remain untouched
            self.assertEqual({x["name"] for x in tracker.issues["32"]["labels"]}, {"in-progress:local"})
            self.assertEqual({x["name"] for x in tracker.issues["33"]["labels"]}, {"pr-open:local"})

            # Second run is idempotent (0 writes)
            writes_before = len(tracker.updates)
            res2 = cleanup_push_issue_labels(
                tracker,
                repo_dir=root,
                before_sha=before_sha,
                head_sha=head_sha,
                github_repo="acme/demo",
            )
            self.assertEqual(res2["cleaned"], [])
            self.assertEqual(res2["already_clean"], [30, 31])
            self.assertEqual(len(tracker.updates), writes_before)

            # Leading '-' ref rejected fail-closed
            with self.assertRaises(WorkQueueError):
                cleanup_push_issue_labels(
                    tracker,
                    repo_dir=root,
                    before_sha="--all",
                    head_sha=head_sha,
                    github_repo="acme/demo",
                )

    def test_lifecycle_workflow_template_security_syntax_and_level3_materialization(self) -> None:
        self.assertTrue(LIFECYCLE_WORKFLOW_PATH.is_file())
        text = LIFECYCLE_WORKFLOW_PATH.read_text(encoding="utf-8")

        # Required triggers, non-fork check, github.token, $GITHUB_EVENT_PATH (never PR_BODY via env), standalone submodule auto-detection
        self.assertIn("types: [opened, reopened, edited, synchronize]", text)
        self.assertIn("github.event.pull_request.head.repo.full_name == github.repository", text)
        self.assertIn("POWERUSER_DIR_IS_SET: ${{ inputs.poweruser_path != null }}", text)
        self.assertNotIn("PR_BODY:", text)
        self.assertNotIn("PR_TITLE:", text)
        self.assertNotIn("github.event.pull_request.body", text)
        self.assertNotIn("github.event.pull_request.title", text)
        self.assertIn('--github-event-path "$GITHUB_EVENT_PATH"', text)
        self.assertNotIn("v0.2.5", text)
        self.assertIn("GITHUB_TOKEN: ${{ github.token }}", text)
        self.assertNotIn("secrets.GITHUB_TOKEN", text)

        env_match = re.search(r'(?m)^env:\n  DEFAULT_POWERUSER_REF:\s*"([^"]+)"\s*$', text)
        self.assertIsNotNone(env_match, "Expected top-level env.DEFAULT_POWERUSER_REF")
        assert env_match is not None
        default_poweruser_ref = env_match.group(1)
        self.assertRegex(default_poweruser_ref, r"^v\d+\.\d+\.\d+$")
        self.assertIn(f'DEFAULT_POWERUSER_REF: "{default_poweruser_ref}"', text)
        semver_parts = tuple(int(part) for part in default_poweruser_ref[1:].split("."))
        self.assertGreaterEqual(
            semver_parts,
            (0, 2, 7),
            f"DEFAULT_POWERUSER_REF must be >= v0.2.7, got {default_poweruser_ref!r}",
        )

        # Zero `${{ ... }}` interpolation inside ANY `run:` block
        lines = text.splitlines()
        run_blocks: List[str] = []
        i = 0
        while i < len(lines):
            stripped = lines[i].lstrip(" ")
            indent = len(lines[i]) - len(stripped)
            if re.match(r"^(?:-\s+)?run:\s*\|$", stripped):
                i += 1
                block_lines: List[str] = []
                block_indent: Optional[int] = None
                while i < len(lines):
                    cur = lines[i]
                    cur_stripped = cur.lstrip(" ")
                    cur_indent = len(cur) - len(cur_stripped)
                    if cur_stripped and cur_indent <= indent:
                        break
                    if cur_stripped and block_indent is None:
                        block_indent = cur_indent
                    if "${{" in cur:
                        self.fail(f"Unsafe ${{{{ ... }}}} interpolation in run: block at line {i + 1}: {cur}")
                    block_lines.append(cur[block_indent:] if block_indent and len(cur) >= block_indent else cur_stripped)
                    i += 1
                run_blocks.append("\n".join(block_lines))
                continue
            i += 1

        self.assertEqual(len(run_blocks), 2)
        for idx, script in enumerate(run_blocks):
            self.assertIn('POWERUSER_REF="${POWERUSER_REF:-$DEFAULT_POWERUSER_REF}"', script)
            self.assertIsNone(
                re.search(r"\$\{POWERUSER_REF:-v\d+\.\d+\.\d+\}", script),
                f"run block {idx} must not hardcode a literal POWERUSER_REF version fallback",
            )
            chk = subprocess.run(
                ["bash", "-n", "-c", script],
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
            self.assertEqual(chk.returncode, 0, f"run block {idx} syntax error: {chk.stderr}")

        # PR lifecycle block fails closed on missing/symlinked GITHUB_EVENT_PATH and handles >150 KiB PR body without PR_BODY env
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            stub_queue = root / ".poweruser" / "poweruser" / "queue.py"
            stub_queue.parent.mkdir(parents=True)
            stub_queue.write_text(
                "import json, os, sys\n"
                "assert 'PR_BODY' not in os.environ and 'PR_TITLE' not in os.environ\n"
                "idx = sys.argv.index('--github-event-path') + 1\n"
                "data = json.loads(open(sys.argv[idx], encoding='utf-8').read())\n"
                "print(f\"OK:{len(data['pull_request']['body'])}\")\n",
                encoding="utf-8",
            )
            base_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "DEFAULT_POWERUSER_REF": default_poweruser_ref,
                "POWERUSER_REF": "",
                "GITHUB_REPO": "acme/demo",
                "PR_OPEN_LABEL": "pr-open:local",
                "REMOTE_PR_OPEN_LABEL": "pr-open:remote",
            }
            missing_proc = subprocess.run(
                ["bash", "-c", run_blocks[0]],
                cwd=root,
                env=base_env,
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
            self.assertNotEqual(missing_proc.returncode, 0)
            self.assertIn("GITHUB_EVENT_PATH", missing_proc.stderr)

            big_event = root / "event.json"
            big_body = "Fixes #42\n" + ("x" * (160 * 1024))
            big_event.write_text(
                json.dumps({"pull_request": {"title": "feat: big PR", "body": big_body}}),
                encoding="utf-8",
            )
            ok_proc = subprocess.run(
                ["bash", "-c", run_blocks[0]],
                cwd=root,
                env={**base_env, "GITHUB_EVENT_PATH": str(big_event)},
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
            self.assertIn(f"OK:{len(big_body)}", ok_proc.stdout)

            if os.name != "nt":
                sym_event = root / "sym_event.json"
                sym_event.symlink_to(big_event)
                sym_proc = subprocess.run(
                    ["bash", "-c", run_blocks[0]],
                    cwd=root,
                    env={**base_env, "GITHUB_EVENT_PATH": str(sym_event)},
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=10.0,
                )
                self.assertNotEqual(sym_proc.returncode, 0)
                self.assertIn("GITHUB_EVENT_PATH", sym_proc.stderr)

        # Push cleanup block early-skips cleanly on zero SHA
        with tempfile.TemporaryDirectory() as td:
            skip_proc = subprocess.run(
                ["bash", "-c", run_blocks[1]],
                cwd=td,
                env={
                    **os.environ,
                    "DEFAULT_POWERUSER_REF": default_poweruser_ref,
                    "POWERUSER_REF": "",
                    "BEFORE_SHA": "0" * 40,
                    "HEAD_SHA": "1" * 40,
                    "RULE0_DIR": ".rule0",
                    "RULE0_REF": "v1.3.0",
                    "GITHUB_REPO": "acme/demo",
                },
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
            self.assertEqual(skip_proc.returncode, 0, skip_proc.stderr)
            self.assertIn("Skipping label cleanup", skip_proc.stdout)

        # Level-3 asset materialization syncs rule0-issue-lifecycle.yml and Level-1 downgrade cleans it
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            cli.materialize_assets(root, level=3, assets_root=REPO_ROOT)
            synced_wf = root / ".agents" / "rule0" / "enforcement" / "github-actions" / "rule0-issue-lifecycle.yml"
            self.assertTrue(synced_wf.is_file())
            cli.materialize_assets(root, level=1, assets_root=REPO_ROOT)
            self.assertFalse(synced_wf.exists())

    def test_lifecycle_workflow_shared_default_poweruser_ref_fallback(self) -> None:
        """Issue #336: both jobs resolve POWERUSER_REF='' via shared workflow env.DEFAULT_POWERUSER_REF."""
        text = LIFECYCLE_WORKFLOW_PATH.read_text(encoding="utf-8")
        env_match = re.search(r'(?m)^env:\n  DEFAULT_POWERUSER_REF:\s*"([^"]+)"\s*$', text)
        self.assertIsNotNone(env_match)
        assert env_match is not None
        default_poweruser_ref = env_match.group(1)

        lines = text.splitlines()
        run_blocks: List[str] = []
        i = 0
        while i < len(lines):
            stripped = lines[i].lstrip(" ")
            indent = len(lines[i]) - len(stripped)
            if re.match(r"^(?:-\s+)?run:\s*\|$", stripped):
                i += 1
                block_lines: List[str] = []
                block_indent: Optional[int] = None
                while i < len(lines):
                    cur = lines[i]
                    cur_stripped = cur.lstrip(" ")
                    cur_indent = len(cur) - len(cur_stripped)
                    if cur_stripped and cur_indent <= indent:
                        break
                    if cur_stripped and block_indent is None:
                        block_indent = cur_indent
                    block_lines.append(cur[block_indent:] if block_indent and len(cur) >= block_indent else cur_stripped)
                    i += 1
                run_blocks.append("\n".join(block_lines))
                continue
            i += 1
        self.assertEqual(len(run_blocks), 2)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            fake_bin = root / "_fake_bin"
            fake_bin.mkdir()
            pip_log = root / "pip_installs.log"
            fake_py = fake_bin / "python3"
            fake_py.write_text(
                "#!/usr/bin/env bash\n"
                "if [ \"${1:-}\" = \"-m\" ] && [ \"${2:-}\" = \"pip\" ]; then\n"
                f"  printf '%s\\n' \"$*\" >> {shlex.quote(str(pip_log))}\n"
                "  exit 0\n"
                "fi\n"
                f"exec {shlex.quote(sys.executable)} \"$@\"\n",
                encoding="utf-8",
            )
            fake_py.chmod(0o755)
            fake_queue = fake_bin / "poweruser-queue"
            fake_queue.write_text(
                "#!/usr/bin/env bash\n"
                "printf 'QUEUE_ARGS:%s\\n' \"$*\"\n",
                encoding="utf-8",
            )
            fake_queue.chmod(0o755)

            git_repo = root / "repo"
            git_repo.mkdir()
            init_script = (
                "set -e\n"
                "git init -q\n"
                "git config user.email test@example.com\n"
                "git config user.name Test\n"
                "printf 'one\\n' > a.txt && git add a.txt && git commit -q -m init\n"
                "git rev-parse HEAD\n"
                "printf 'two\\n' > a.txt && git add a.txt && git commit -q -m second\n"
                "git rev-parse HEAD\n"
            )
            shas = subprocess.run(
                ["bash", "-c", init_script],
                cwd=git_repo,
                capture_output=True,
                text=True,
                check=True,
                timeout=10.0,
            ).stdout.strip().splitlines()
            sha1, sha2 = shas[0], shas[1]

            ev_file = root / "pr_event.json"
            ev_file.write_text(json.dumps({"pull_request": {"title": "t", "body": "Fixes #1"}}), encoding="utf-8")
            shim_path = f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '/usr/bin:/bin')}"

            pr_proc = subprocess.run(
                ["bash", "-c", run_blocks[0]],
                cwd=git_repo,
                env={
                    "PATH": shim_path,
                    "DEFAULT_POWERUSER_REF": default_poweruser_ref,
                    "POWERUSER_REF": "",
                    "POWERUSER_DIR": "",
                    "POWERUSER_DIR_IS_SET": "false",
                    "GITHUB_EVENT_PATH": str(ev_file),
                    "GITHUB_REPO": "acme/demo",
                },
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
            self.assertEqual(pr_proc.returncode, 0, pr_proc.stderr)
            self.assertIn("sync-pr-issues", pr_proc.stdout)

            push_proc = subprocess.run(
                ["bash", "-c", run_blocks[1]],
                cwd=git_repo,
                env={
                    "PATH": shim_path,
                    "DEFAULT_POWERUSER_REF": default_poweruser_ref,
                    "POWERUSER_REF": "",
                    "POWERUSER_DIR": "",
                    "POWERUSER_DIR_IS_SET": "false",
                    "BEFORE_SHA": sha1,
                    "HEAD_SHA": sha2,
                    "GITHUB_REPO": "acme/demo",
                },
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
            self.assertEqual(push_proc.returncode, 0, push_proc.stderr)
            self.assertIn("cleanup-merged-issues", push_proc.stdout)

            logged = pip_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(logged), 2)
            for entry in logged:
                self.assertIn(f"rule0-poweruser.git@{default_poweruser_ref}", entry)

            # Explicit POWERUSER_REF overrides DEFAULT_POWERUSER_REF
            pip_log.unlink()
            override_proc = subprocess.run(
                ["bash", "-c", run_blocks[0]],
                cwd=git_repo,
                env={
                    "PATH": shim_path,
                    "DEFAULT_POWERUSER_REF": default_poweruser_ref,
                    "POWERUSER_REF": "v0.2.9",
                    "POWERUSER_DIR": "",
                    "POWERUSER_DIR_IS_SET": "true",
                    "GITHUB_EVENT_PATH": str(ev_file),
                    "GITHUB_REPO": "acme/demo",
                },
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
            self.assertEqual(override_proc.returncode, 0, override_proc.stderr)
            self.assertIn("rule0-poweruser.git@v0.2.9", pip_log.read_text(encoding="utf-8"))

            # Fail closed when both POWERUSER_REF and DEFAULT_POWERUSER_REF are unset
            unset_proc = subprocess.run(
                ["bash", "-c", run_blocks[0]],
                cwd=git_repo,
                env={
                    "PATH": shim_path,
                    "POWERUSER_REF": "",
                    "GITHUB_EVENT_PATH": str(ev_file),
                    "GITHUB_REPO": "acme/demo",
                },
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
            self.assertNotEqual(unset_proc.returncode, 0)

    def test_sync_pr_issue_lifecycle_ignores_embedded_pr_review_receipt_issue_refs(self) -> None:
        # Full embedded PR Review Receipt with Pillar 1 historical source_issues (#11 blocked, #12 open)
        # AND canonical begin/end markers, plus author text both before and after the receipt.
        pr_body = (
            "## Summary\n"
            "Fixes #42 cleanly.\n\n"
            "# PR Review Receipt — Tier 1 (Targeted Review)\n\n"
            "### Pillar 1 — Proof of Design (SDID)\n\n"
            "| Node | Source Issues | Status |\n"
            "| :--- | :--- | :--- |\n"
            "| `core_engine` | #11, #12, #5 | PASS |\n\n"
            "<details>\n"
            "<summary>Commit-Bound Canonical Receipt JSON</summary>\n\n"
            "<!-- rule0-review-receipt:begin -->\n"
            "```json\n"
            '{"pillar_design": {"lineage": [{"source_issues": [11, 12, 5]}]}}\n'
            "```\n"
            "<!-- rule0-review-receipt:end -->\n\n"
            "</details>\n\n"
            "## Follow-Up\n"
            "Also refs #43.\n"
        )
        self.assertEqual(
            extract_pr_referenced_issues("fix: handle edge case", pr_body, github_repo="acme/demo"),
            [42, 43],
        )

        # Receipt pasted without end marker (to EOF) and wrapped inside outer <details>
        body_no_end_marker = (
            "Closes #50.\n\n"
            "<details>\n"
            "<summary>Review Receipt</summary>\n\n"
            "# PR Review Receipt — Tier 0\n"
            "| `node_a` | #99, #100 | PASS |\n"
            "</details>\n\n"
            "Also refs #51.\n"
        )
        self.assertEqual(
            extract_pr_referenced_issues("feat: item", body_no_end_marker, github_repo="acme/demo"),
            [50, 51],
        )

        # Bare begin/end marker block without heading (even without json fence)
        body_bare_marker = (
            "Closes #60.\n"
            "<!-- rule0-review-receipt:begin -->\n"
            "Historical refs #77 and #78\n"
            "<!-- rule0-review-receipt:end -->\n"
            "Refs #61.\n"
        )
        self.assertEqual(
            extract_pr_referenced_issues("fix: marker", body_bare_marker, github_repo="acme/demo"),
            [60, 61],
        )

        # End-to-end sync_pr_issue_lifecycle: blocked historical #11 and unrelated open #12 inside receipt
        # plus non-closing `Also refs #43` MUST NOT block the PR or receive pr-open:* labels; only closing #42 is synced.
        tracker = _FakeTracker(
            {
                "11": {"number": 11, "state": "open", "labels": [{"name": "blocked"}]},
                "12": {"number": 12, "state": "open", "labels": [{"name": "in-progress:local"}]},
                "42": {"number": 42, "state": "open", "labels": [{"name": "in-progress:local"}]},
                "43": {"number": 43, "state": "open", "labels": [{"name": "needs-design-and-approval"}]},
            }
        )
        res = sync_pr_issue_lifecycle(
            tracker,
            pr_title="fix: handle edge case",
            pr_body=pr_body,
            github_repo="acme/demo",
        )
        self.assertEqual(res["checked"], [42])
        self.assertEqual([u["issue"] for u in res["updated"]], [42])
        self.assertEqual({x["name"] for x in tracker.issues["11"]["labels"]}, {"blocked"})
        self.assertEqual({x["name"] for x in tracker.issues["12"]["labels"]}, {"in-progress:local"})
        self.assertEqual({x["name"] for x in tracker.issues["42"]["labels"]}, {"pr-open:local"})
        self.assertEqual({x["name"] for x in tracker.issues["43"]["labels"]}, {"needs-design-and-approval"})

        # Negative check: an author-written closing keyword on blocked #11 outside the receipt STILL fails closed!
        with self.assertRaises(WorkQueueError):
            sync_pr_issue_lifecycle(
                tracker,
                pr_title="fix: Closes #11",
                pr_body=pr_body,
                github_repo="acme/demo",
            )


class PublicIssueAuthorGuardTests(unittest.TestCase):
    """Dual-profile tests for public-repo issue author trust filtering (`issue:390`)."""

    def test_config_defaults_and_validation_dual_profiles(self) -> None:
        for profile, scan_dirs in (
            ("profile_a", ["src", "scripts"]),
            ("profile_b", ["backend", "frontend"]),
        ):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                (root / ".agents").mkdir()
                (root / ".agents" / "rule0.json").write_text(
                    json.dumps({"github_repo": "owner/demo", "rule0": {"scan_dirs": scan_dirs}}),
                    encoding="utf-8",
                )
                cfg_default = load_config(root)
                self.assertTrue(cfg_default.rule0.enforce_public_issue_author_guard)
                self.assertEqual(cfg_default.rule0.trusted_issue_authors, ())

                (root / ".agents" / "rule0.json").write_text(
                    json.dumps(
                        {
                            "github_repo": "owner/demo",
                            "rule0": {
                                "scan_dirs": scan_dirs,
                                "enforce_public_issue_author_guard": False,
                                "trusted_issue_authors": ["alice", "@bob"],
                            },
                        }
                    ),
                    encoding="utf-8",
                )
                cfg_custom = load_config(root)
                self.assertFalse(cfg_custom.rule0.enforce_public_issue_author_guard)
                self.assertEqual(cfg_custom.rule0.trusted_issue_authors, ("alice", "@bob"))

                for bad_field, bad_val in (
                    ("enforce_public_issue_author_guard", "yes"),
                    ("enforce_public_issue_author_guard", 1),
                    ("trusted_issue_authors", "alice"),
                    ("trusted_issue_authors", [123]),
                ):
                    (root / ".agents" / "rule0.json").write_text(
                        json.dumps({"rule0": {bad_field: bad_val}}),
                        encoding="utf-8",
                    )
                    with self.assertRaises(ConfigError):
                        load_config(root)

    def test_pre_tool_use_gh_issue_list_and_search_filtering_dual_profiles(self) -> None:
        vis_map = {
            "owner/pub-repo": "PUBLIC",
            "other/pub-repo": "PUBLIC",
            "owner/priv-repo": "PRIVATE",
            "owner/internal-repo": "INTERNAL",
        }

        def _vis(slug: str) -> Optional[str]:
            return vis_map.get(slug.lower())

        for profile, scan_dirs in (
            ("profile_a", ["src", "scripts"]),
            ("profile_b", ["backend", "frontend"]),
        ):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                (root / ".agents").mkdir()
                (root / ".agents" / "rule0.json").write_text(
                    json.dumps(
                        {
                            "github_repo": "owner/pub-repo",
                            "rule0": {
                                "scan_dirs": scan_dirs,
                                "enforce_public_issue_author_guard": True,
                            },
                        }
                    ),
                    encoding="utf-8",
                )
                cfg = load_config(root)

                # Blocked: unfiltered gh issue list / ls on PUBLIC repo
                for blocked_cmd in (
                    "gh issue list --state open --json number,title",
                    "gh issue ls --limit 20",
                    "gh issue list --state open --author stranger",
                    "gh issue list --state open -A outsider",
                    'gh issue list --search "is:open -author:stranger"',
                    'gh issue list --search "is:open author:owner author:stranger"',
                    "gh issue list --author $(whoami)",
                    "gh search issues bug --repo owner/pub-repo",
                    'gh search issues "repo:owner/pub-repo is:open"',
                    "GH_REPO=other/pub-repo gh issue list --state open",
                ):
                    msg = check_public_issue_author_guard(
                        blocked_cmd,
                        root,
                        config=cfg,
                        visibility_resolver=_vis,
                    )
                    self.assertIsNotNone(msg, f"Expected block for: {blocked_cmd}")
                    assert msg is not None
                    self.assertIn("[PublicIssueAuthorGuard]", msg)

                # Allowed: @me, repo owner (case-insensitive), positive search author, --help, private/internal
                for allowed_cmd in (
                    "gh issue list --state open --author @me --json number,title",
                    "gh issue list -A @me",
                    "gh issue list --author owner --state open",
                    "gh issue list --author=OWNER",
                    'gh issue list --search "is:open author:@me"',
                    'gh issue list --search "is:open author:owner"',
                    "gh issue list --help",
                    "gh issue list -h",
                    "gh search issues --repo owner/pub-repo --author @me bug",
                    'gh search issues "repo:owner/pub-repo author:owner bug"',
                    "gh issue list -R owner/priv-repo --state open",
                    "gh issue list --repo owner/internal-repo --state open",
                    "gh issue list -R owner/unknown-repo --state open",
                ):
                    msg = check_public_issue_author_guard(
                        allowed_cmd,
                        root,
                        config=cfg,
                        visibility_resolver=_vis,
                    )
                    self.assertIsNone(msg, f"Expected allow for: {allowed_cmd}; got {msg}")

                # Explicit trusted_issue_authors allows configured login
                cfg_trusted = ProjectConfig(
                    github_repo="owner/pub-repo",
                    rule0=Rule0Config(
                        enforce_public_issue_author_guard=True,
                        trusted_issue_authors=("@maintainer2",),
                    ),
                )
                self.assertIsNone(
                    check_public_issue_author_guard(
                        "gh issue list --state open --author maintainer2",
                        root,
                        config=cfg_trusted,
                        visibility_resolver=_vis,
                    )
                )
                self.assertIsNotNone(
                    check_public_issue_author_guard(
                        "gh issue list --state open --author stranger",
                        root,
                        config=cfg_trusted,
                        visibility_resolver=_vis,
                    )
                )

                # Opt-out disables guard cleanly
                cfg_off = ProjectConfig(
                    github_repo="owner/pub-repo",
                    rule0=Rule0Config(enforce_public_issue_author_guard=False),
                )
                self.assertIsNone(
                    check_public_issue_author_guard(
                        "gh issue list --state open",
                        root,
                        config=cfg_off,
                        visibility_resolver=_vis,
                    )
                )

                # End-to-end PreToolUse hook wiring in guard.handle_hook_payload
                with patch("rule0._guard_issue_claim.resolve_gh_repo_visibility", side_effect=_vis):
                    denied = guard.handle_hook_payload(
                        {
                            "hookEventName": "PreToolUse",
                            "toolCall": {
                                "name": "run_command",
                                "args": {"CommandLine": "gh issue list --state open"},
                            },
                        },
                        repo_root=root,
                    )
                    self.assertEqual(denied.get("decision"), "deny")
                    self.assertIn("[PublicIssueAuthorGuard]", str(denied.get("reason")))

                    allowed = guard.handle_hook_payload(
                        {
                            "hookEventName": "PreToolUse",
                            "toolCall": {
                                "name": "run_command",
                                "args": {"CommandLine": "gh issue list --state open --author @me"},
                            },
                        },
                        repo_root=root,
                    )
                    self.assertEqual(allowed.get("decision"), "allow")

    def test_issue_claim_push_rejects_untrusted_public_author_and_allows_owner(self) -> None:
        self.assertEqual(
            is_trusted_issue_author(
                {"author": {"login": "owner"}, "authorAssociation": "OWNER"},
                repo_slug="owner/pub-repo",
            ),
            (True, "owner"),
        )
        self.assertEqual(
            is_trusted_issue_author(
                {"author": {"login": "stranger"}, "authorAssociation": "NONE"},
                repo_slug="owner/pub-repo",
            ),
            (False, "stranger"),
        )
        self.assertEqual(
            is_trusted_issue_author(
                {"author": {"login": "helper"}, "authorAssociation": "COLLABORATOR"},
                repo_slug="owner/pub-repo",
                trusted_authors=("helper",),
            ),
            (True, "helper"),
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _init_git_repo(root, branch="main")
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "github_repo": "owner/pub-repo",
                        "rule0": {"enforce_public_issue_author_guard": True},
                        "queue": {"enforce_issue_claim_on_push": True},
                    }
                ),
                encoding="utf-8",
            )
            _git(root, "add", ".")
            _git(root, "commit", "-m", "init")
            _git(root, "checkout", "-b", "fix/issue-99-external")
            cfg = load_config(root)

            def _fetch_external(_num: int, _slug: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
                return (
                    {
                        "state": "OPEN",
                        "labels": [{"name": "in-progress:local"}],
                        "author": {"login": "stranger"},
                        "authorAssociation": "NONE",
                    },
                    None,
                )

            def _fetch_owner(_num: int, _slug: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
                return (
                    {
                        "state": "OPEN",
                        "labels": [{"name": "in-progress:local"}],
                        "author": {"login": "owner"},
                        "authorAssociation": "OWNER",
                    },
                    None,
                )

            # External author on PUBLIC repo -> blocked even with active claim label
            viols, warns = audit_push_issue_claims(
                root,
                config=cfg,
                issue_fetcher=_fetch_external,
                visibility_resolver=lambda _s: "PUBLIC",
            )
            self.assertEqual(warns, [])
            self.assertEqual(len(viols), 1)
            self.assertIn("[PublicIssueAuthorGuard]", viols[0])
            self.assertIn("stranger", viols[0])

            # External author on PRIVATE repo -> allowed
            viols_priv, _ = audit_push_issue_claims(
                root,
                config=cfg,
                issue_fetcher=_fetch_external,
                visibility_resolver=lambda _s: "PRIVATE",
            )
            self.assertEqual(viols_priv, [])

            # Owner author on PUBLIC repo -> allowed without needing visibility check
            viols_owner, _ = audit_push_issue_claims(
                root,
                config=cfg,
                issue_fetcher=_fetch_owner,
                visibility_resolver=lambda _s: "PUBLIC",
            )
            self.assertEqual(viols_owner, [])

    def test_fetch_github_issue_avoids_invalid_gh_json_field_and_normalizes_rest_association(self) -> None:
        # 1. `is_trusted_issue_author` normalizes REST (`user`, `author_association`) & GraphQL (`author`, `authorAssociation`)
        self.assertEqual(
            is_trusted_issue_author(
                {"user": {"login": "alice"}, "author_association": "OWNER"},
                repo_slug="acme-org/pub-repo",
            ),
            (True, "alice"),
        )
        self.assertEqual(
            is_trusted_issue_author(
                {"user": {"login": "stranger"}, "author_association": "NONE"},
                repo_slug="acme-org/pub-repo",
            ),
            (False, "stranger"),
        )
        self.assertEqual(
            is_trusted_issue_author(
                {"author": None},
                repo_slug="acme-org/pub-repo",
            ),
            (False, "unknown"),
        )

        # 2. `fetch_github_issue_via_gh` never requests invalid `authorAssociation` from `gh issue view`
        #    and enriches OPEN issues via `gh api repos/{slug}/issues/{num}` (with slug from arg or URL)
        seen_cmds: List[List[str]] = []

        def _fake_run(cmd: Sequence[str], *_a: Any, **_kw: Any) -> subprocess.CompletedProcess[str]:
            cmd_list = [str(c) for c in cmd]
            seen_cmds.append(cmd_list)
            if cmd_list[:3] == ["gh", "issue", "view"]:
                json_idx = cmd_list.index("--json") + 1
                fields = {f.strip() for f in cmd_list[json_idx].split(",") if f.strip()}
                # Real gh 2.107.0 rejects `authorAssociation` on `gh issue view --json`
                self.assertNotIn("authorAssociation", fields)
                self.assertEqual(fields, {"state", "labels", "title", "url", "author"})
                issue_num = cmd_list[3]
                state = "OPEN" if issue_num in ("42", "43", "45", "46", "47", "48") else "CLOSED"
                url_host = "ghe.corp.internal" if issue_num == "48" else "github.com"
                return subprocess.CompletedProcess(
                    args=cmd_list,
                    returncode=0,
                    stdout=json.dumps(
                        {
                            "state": state,
                            "labels": [{"name": "in-progress:local"}],
                            "title": f"Issue {issue_num}",
                            "url": f"https://{url_host}/acme-org/pub-repo/issues/{issue_num}",
                            "author": {"login": "alice"},
                        }
                    ),
                    stderr="",
                )
            if cmd_list[:2] == ["gh", "api"]:
                endpoint = cmd_list[-1]
                if endpoint == "repos/acme-org/pub-repo/issues/42":
                    self.assertNotIn("--hostname", cmd_list)
                    return subprocess.CompletedProcess(
                        args=cmd_list,
                        returncode=0,
                        stdout=json.dumps(
                            {
                                "state": "open",
                                "user": {"login": "alice"},
                                "author_association": "OWNER",
                            }
                        ),
                        stderr="",
                    )
                if endpoint == "repos/acme-org/pub-repo/issues/43":
                    return subprocess.CompletedProcess(
                        args=cmd_list,
                        returncode=1,
                        stdout="",
                        stderr="gh: Not Found (HTTP 404)",
                    )
                if endpoint == "repos/acme-org/pub-repo/issues/45":
                    return subprocess.CompletedProcess(
                        args=cmd_list,
                        returncode=0,
                        stdout="{not-valid-json",
                        stderr="",
                    )
                if endpoint == "repos/acme-org/pub-repo/issues/46":
                    raise subprocess.TimeoutExpired(cmd=cmd_list, timeout=8.0)
                if endpoint == "repos/acme-org/pub-repo/issues/47":
                    return subprocess.CompletedProcess(
                        args=cmd_list,
                        returncode=0,
                        stdout="[]",
                        stderr="",
                    )
                if endpoint == "repos/acme-org/pub-repo/issues/48":
                    self.assertIn("--hostname", cmd_list)
                    self.assertEqual(cmd_list[cmd_list.index("--hostname") + 1], "ghe.corp.internal")
                    return subprocess.CompletedProcess(
                        args=cmd_list,
                        returncode=0,
                        stdout=json.dumps({"author_association": "OWNER"}),
                        stderr="",
                    )
            raise AssertionError(f"Unexpected command: {cmd_list}")

        with (
            patch("rule0._guard_issue_claim.shutil.which", return_value="/usr/bin/gh"),
            patch("rule0._guard_issue_claim.subprocess.run", side_effect=_fake_run),
        ):
            # OPEN issue with empty repo_slug extracts slug from URL and enriches authorAssociation
            payload_open, warn_open = fetch_github_issue_via_gh(42, "")
            self.assertIsNone(warn_open)
            self.assertIsNotNone(payload_open)
            self.assertEqual((payload_open or {}).get("authorAssociation"), "OWNER")
            self.assertEqual(
                is_trusted_issue_author(payload_open or {}, repo_slug="acme-org/pub-repo"),
                (True, "alice"),
            )

            # OPEN issue where `gh api` fails degrades cleanly without crashing and fails closed for non-owner
            payload_degraded, warn_degraded = fetch_github_issue_via_gh(43, "acme-org/pub-repo")
            self.assertIsNone(warn_degraded)
            self.assertIsNotNone(payload_degraded)
            self.assertNotIn("authorAssociation", payload_degraded or {})
            self.assertEqual(
                is_trusted_issue_author(payload_degraded or {}, repo_slug="acme-org/pub-repo"),
                (False, "alice"),
            )

            # CLOSED issue skips the extra `gh api` enrichment call
            count_before_closed = len(seen_cmds)
            payload_closed, warn_closed = fetch_github_issue_via_gh(44, "acme-org/pub-repo")
            self.assertIsNone(warn_closed)
            self.assertEqual((payload_closed or {}).get("state"), "CLOSED")
            self.assertEqual(len(seen_cmds) - count_before_closed, 1)

            # Malformed JSON and non-object JSON from `gh api` fail closed with RuntimeError
            with self.assertRaises(RuntimeError) as cm_bad_api:
                fetch_github_issue_via_gh(45, "acme-org/pub-repo")
            self.assertIn("Malformed JSON", str(cm_bad_api.exception))

            with self.assertRaises(RuntimeError) as cm_non_obj:
                fetch_github_issue_via_gh(47, "acme-org/pub-repo")
            self.assertIn("non-object JSON", str(cm_non_obj.exception))

            # Timeout on `gh api` enrichment degrades safely and still fails closed for untrusted non-owner
            payload_to, warn_to = fetch_github_issue_via_gh(46, "acme-org/pub-repo")
            self.assertIsNone(warn_to)
            self.assertNotIn("authorAssociation", payload_to or {})
            self.assertEqual(
                is_trusted_issue_author(payload_to or {}, repo_slug="acme-org/pub-repo"),
                (False, "alice"),
            )

            # GHES repo spec passes `--hostname` to `gh api` instead of leaking to api.github.com
            payload_ghe, warn_ghe = fetch_github_issue_via_gh(48, "ghe.corp.internal/acme-org/pub-repo")
            self.assertIsNone(warn_ghe)
            self.assertEqual((payload_ghe or {}).get("authorAssociation"), "OWNER")

            # `include_author_association=False` skips the extra `gh api` call for OPEN issues
            count_before_no_enrich = len(seen_cmds)
            payload_no_enrich, warn_no_enrich = fetch_github_issue_via_gh(
                42,
                "acme-org/pub-repo",
                include_author_association=False,
            )
            self.assertIsNone(warn_no_enrich)
            self.assertNotIn("authorAssociation", payload_no_enrich or {})
            self.assertEqual(len(seen_cmds) - count_before_no_enrich, 1)

        # 3. `audit_push_issue_claims` with empty repo_slug recovers slug from issue URL/html_url
        #    so `[PublicIssueAuthorGuard]` still fails closed on untrusted PUBLIC-repo issues
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _init_git_repo(root, branch="main")
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "rule0": {"enforce_public_issue_author_guard": True},
                        "queue": {"enforce_issue_claim_on_push": True},
                    }
                ),
                encoding="utf-8",
            )
            _git(root, "add", ".")
            _git(root, "commit", "-m", "init")
            _git(root, "checkout", "-b", "fix/issue-77-url-slug")
            cfg = load_config(root)

            def _fetch_rest_url_only(_num: int, _slug: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
                return (
                    {
                        "state": "open",
                        "url": "https://api.github.com/repos/owner/pub-repo/issues/77",
                        "html_url": "https://github.com/owner/pub-repo/issues/77",
                        "labels": [{"name": "in-progress:local"}],
                        "author": None,
                        "user": {"login": "stranger"},
                        "authorAssociation": "",
                        "author_association": "NONE",
                    },
                    None,
                )

            seen_vis_slugs: List[str] = []

            def _vis_spy(slug: str) -> str:
                seen_vis_slugs.append(slug)
                return "PUBLIC"

            viols_url, warns_url = audit_push_issue_claims(
                root,
                config=cfg,
                issue_fetcher=_fetch_rest_url_only,
                visibility_resolver=_vis_spy,
            )
            self.assertEqual(warns_url, [])
            self.assertEqual(seen_vis_slugs, ["owner/pub-repo"])
            self.assertEqual(len(viols_url), 1)
            self.assertIn("[PublicIssueAuthorGuard]", viols_url[0])
            self.assertIn("stranger", viols_url[0])


if __name__ == "__main__":
    unittest.main()
