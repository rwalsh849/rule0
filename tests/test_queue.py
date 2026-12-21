"""Unit tests for rule0.queue locking, area inference, and GitHub API workflows."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import dataclasses
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import types
import unittest
from unittest import mock

from rule0 import __version__
from rule0.config import load_config
from rule0.queue import (
    GitHubTrackerBackend,
    WorkQueueError,
    claim_issue,
    complete_issue,
    create_issue,
    default_github_request,
    detect_active_conflicts,
    extract_issue_target_files,
    flag_context,
    infer_area_labels_from_paths,
    list_queue,
    main as queue_main,
    mark_integrated,
    probe_host_resources,
    resolve_issues,
    resolve_tracker,
    targets_overlap,
    validate_spec_first_issue_ref,
)
from rule0.tracker import LocalJsonlTrackerBackend, load_tracker_plugin

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestWorkQueue(unittest.TestCase):
    def setUp(self) -> None:
        self.sample_cfg = load_config(
            REPO_ROOT,
            config_path=REPO_ROOT / "examples" / "single-package" / "rule0.json",
        )

    def test_area_inference_and_seam_exclusion(self) -> None:
        areas = infer_area_labels_from_paths(
            ["src/router.py", "src/object_store.py", "pyproject.toml"],
            self.sample_cfg,
        )
        self.assertEqual(areas, ["area:routing", "area:storage"])

    def test_target_file_extraction_and_overlap_locking(self) -> None:
        body = "Fix bug\n\n## Target Files\n- `src/router.py`\n- `tests/test_router.py`\n"
        self.assertEqual(extract_issue_target_files(body), ["src/router.py", "tests/test_router.py"])
        self.assertTrue(targets_overlap("src/**", "src/router.py"))
        self.assertFalse(targets_overlap("src/a.py", "src/b.py"))

        active_issue = {
            "number": 10,
            "labels": [{"name": "in-progress:local"}, {"name": "area:routing"}],
            "body": "## Target Files\n- `src/router.py`\n",
        }
        disjoint = {
            "number": 11,
            "labels": [{"name": "greenlit:cloud"}, {"name": "area:routing"}],
            "body": "## Target Files\n- `src/dispatcher.py`\n",
        }
        overlapping = {
            "number": 12,
            "labels": [{"name": "greenlit:cloud"}, {"name": "area:routing"}],
            "body": "## Target Files\n- `src/router.py`\n",
        }
        no_targets = {
            "number": 13,
            "labels": [{"name": "greenlit:cloud"}, {"name": "area:routing"}],
            "body": "No target files declared",
        }
        self.assertEqual(detect_active_conflicts(disjoint, [active_issue], self.sample_cfg), [])
        self.assertEqual(detect_active_conflicts(overlapping, [active_issue], self.sample_cfg)[0]["reason"], "target_file_overlap")
        self.assertEqual(detect_active_conflicts(no_targets, [active_issue], self.sample_cfg)[0]["reason"], "area_lock_no_target_files")

    def test_claim_and_cloud_draft_fail_closed(self) -> None:
        issues_db = {
            1: {"number": 1, "title": "Blocked", "labels": [{"name": "blocked"}, {"name": "greenlit:cloud"}], "body": ""},
            2: {"number": 2, "title": "DraftOnly", "labels": [{"name": "greenlit:cloud-draft"}], "body": ""},
            3: {"number": 3, "title": "Ready", "labels": [{"name": "greenlit:cloud"}, {"name": "area:routing"}], "body": "## Target Files\n- `src/router.py`\n"},
        }
        patched = []

        def fake_req(method, url, payload, token):
            if method == "GET" and url.endswith("/issues/1"):
                return issues_db[1]
            if method == "GET" and url.endswith("/issues/2"):
                return issues_db[2]
            if method == "GET" and url.endswith("/issues/3"):
                return issues_db[3]
            if method == "GET" and "/issues?state=open" in url:
                return list(issues_db.values())
            if method in ("PATCH", "POST"):
                patched.append((method, url, payload))
                return {"number": 99, "html_url": "https://github.com/acme/sample-service/pull/99"}
            return {}

        with self.assertRaises(WorkQueueError):
            claim_issue("acme/sample-service", self.sample_cfg, "tok", issue_number=1, branch="b1", requester=fake_req)
        with self.assertRaises(WorkQueueError):
            complete_issue("acme/sample-service", self.sample_cfg, "tok", issue_number=2, branch="b2", summary="s", env="cloud", requester=fake_req)

        q = list_queue("acme/sample-service", self.sample_cfg, "tok", requester=fake_req)
        self.assertEqual([x["number"] for x in q["claimable_now"]], [2, 3])

        res = claim_issue("acme/sample-service", self.sample_cfg, "tok", issue_number=3, branch="cloud/issue-3", requester=fake_req)
        self.assertEqual(res["claimed_label"], "in-progress:cloud")
        self.assertTrue(any(m == "PATCH" and "/issues/3" in u for m, u, _ in patched))

    def test_probe_host_resources_returns_valid_shape(self) -> None:
        info = probe_host_resources()
        self.assertIn(info["status"], ("ok", "unavailable"))
        self.assertIsInstance(info["max_safe_workers"], int)


def _run_queue_cli(argv: list[str]) -> tuple[int, dict]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        rc = queue_main(argv)
    raw = out_buf.getvalue() if rc == 0 else err_buf.getvalue()
    return rc, json.loads(raw)


class TestLocalJsonlTracker(unittest.TestCase):
    def _write_local_config(self, root: Path, relpath: str = ".agents/local_queue.jsonl") -> None:
        (root / ".agents").mkdir(parents=True, exist_ok=True)
        (root / ".agents" / "rule0.json").write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "queue": {
                        "tracker_backend": "local",
                        "local_queue_relpath": relpath,
                        "area_labels": {
                            "area:api": ["backend/api/**"],
                            "area:ui": ["frontend/src/**"],
                        },
                    },
                }
            ),
            encoding="utf-8",
        )

    def test_local_tracker_full_cli_lifecycle_and_fail_closed_pr_ops(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write_local_config(root)

            # ensure-labels works offline with zero GitHub config/token
            rc, data = _run_queue_cli(["--repo-dir", str(root), "ensure-labels"])
            self.assertEqual(rc, 0, data)
            self.assertEqual(data["backend"], "local")

            # Create prerequisite LOCAL-1 and dependent LOCAL-2
            rc, created1 = _run_queue_cli(
                [
                    "--repo-dir",
                    str(root),
                    "create",
                    "--title",
                    "Build API endpoint",
                    "--mode",
                    "greenlit-cloud",
                    "--files",
                    "backend/api/users.py",
                ]
            )
            self.assertEqual(rc, 0, created1)
            self.assertEqual(created1["id"], "LOCAL-1")

            rc, created2 = _run_queue_cli(
                [
                    "--repo-dir",
                    str(root),
                    "create",
                    "--title",
                    "Build UI view",
                    "--mode",
                    "greenlit-cloud",
                    "--files",
                    "frontend/src/Users.tsx",
                    "--blocked-by",
                    "LOCAL-1",
                ]
            )
            self.assertEqual(rc, 0, created2)
            self.assertEqual(created2["id"], "LOCAL-2")
            self.assertEqual(created2["blocked_by"], ["LOCAL-1"])

            # Overlapping task LOCAL-3 sharing backend/api/users.py
            rc, created3 = _run_queue_cli(
                [
                    "--repo-dir",
                    str(root),
                    "create",
                    "--title",
                    "Refactor API validation",
                    "--mode",
                    "greenlit-cloud",
                    "--files",
                    "backend/api/users.py",
                ]
            )
            self.assertEqual(rc, 0, created3)
            self.assertEqual(created3["id"], "LOCAL-3")

            # list: LOCAL-2 is blocked by open LOCAL-1, so only LOCAL-1 and LOCAL-3 are claimable
            rc, q = _run_queue_cli(["--repo-dir", str(root), "list"])
            self.assertEqual(rc, 0, q)
            self.assertEqual(q["backend"], "local")
            self.assertEqual([item["id"] for item in q["claimable_now"]], ["LOCAL-1", "LOCAL-3"])
            self.assertIn("LOCAL-2", q["blocking_conflicts"])
            self.assertEqual(q["blocking_conflicts"]["LOCAL-2"][0]["reason"], "blocked_by_open_issue")

            # claim LOCAL-2 fails closed while LOCAL-1 is open
            rc, err_blk = _run_queue_cli(["--repo-dir", str(root), "claim", "LOCAL-2", "--branch", "feat/ui"])
            self.assertEqual(rc, 1)
            self.assertIn("LOCAL-1", err_blk["error"])

            # claim LOCAL-1 succeeds
            rc, claimed1 = _run_queue_cli(["--repo-dir", str(root), "claim", "LOCAL-1", "--branch", "feat/api"])
            self.assertEqual(rc, 0, claimed1)
            self.assertEqual(claimed1["claimed_label"], "in-progress:cloud")

            # claim LOCAL-3 fails closed due to target-file overlap with active LOCAL-1
            rc, err_ov = _run_queue_cli(["--repo-dir", str(root), "claim", "LOCAL-3", "--branch", "feat/api-ref"])
            self.assertEqual(rc, 1)
            self.assertIn("target_file_overlap", err_ov["error"])

            # flag-context --create-draft-pr fails closed WITHOUT mutating labels
            rc, err_pr1 = _run_queue_cli(
                [
                    "--repo-dir",
                    str(root),
                    "flag-context",
                    "LOCAL-1",
                    "--needed",
                    "local_data",
                    "--reason",
                    "need fixture",
                    "--branch",
                    "feat/api",
                    "--create-draft-pr",
                ]
            )
            self.assertEqual(rc, 1)
            self.assertIn("not supported", err_pr1["error"])
            rc, viewed = _run_queue_cli(["--repo-dir", str(root), "view", "LOCAL-1"])
            self.assertEqual(rc, 0, viewed)
            self.assertIn("in-progress:cloud", [lbl["name"] for lbl in viewed["labels"]])
            self.assertNotIn("needs-local-context", [lbl["name"] for lbl in viewed["labels"]])

            # complete --create-pr fails closed WITHOUT mutating labels
            rc, err_pr2 = _run_queue_cli(
                [
                    "--repo-dir",
                    str(root),
                    "complete",
                    "LOCAL-1",
                    "--branch",
                    "feat/api",
                    "--summary",
                    "done",
                    "--create-pr",
                ]
            )
            self.assertEqual(rc, 1)
            self.assertIn("not supported", err_pr2["error"])

            # Non-PR complete, mark-integrated, flag-context succeed
            rc, fc = _run_queue_cli(
                [
                    "--repo-dir",
                    str(root),
                    "flag-context",
                    "LOCAL-1",
                    "--needed",
                    "decision",
                    "--reason",
                    "confirm schema",
                ]
            )
            self.assertEqual(rc, 0, fc)
            self.assertIn("needs-local-context", fc["labels"])

            rc, comp = _run_queue_cli(
                ["--repo-dir", str(root), "complete", "LOCAL-1", "--branch", "feat/api", "--summary", "done"]
            )
            self.assertEqual(rc, 0, comp)
            self.assertEqual(comp["issues"], ["LOCAL-1"])

            rc, mi = _run_queue_cli(
                ["--repo-dir", str(root), "mark-integrated", "LOCAL-1", "--branch", "integrate/train", "--commit", "abc1234"]
            )
            self.assertEqual(rc, 0, mi)
            self.assertIn("integrated:train", mi["issues"][0]["labels"])

            # retarget-pr & promote fail closed on local backend
            rc, err_rt = _run_queue_cli(["--repo-dir", str(root), "retarget-pr", "5", "--base", "main"])
            self.assertEqual(rc, 1)
            self.assertIn("not supported", err_rt["error"])

            rc, err_prom = _run_queue_cli(
                ["--repo-dir", str(root), "promote", "5", "--validation-summary", "ok"]
            )
            self.assertEqual(rc, 1)
            self.assertIn("not supported", err_prom["error"])

            # Resolving LOCAL-1 unblocks LOCAL-2 in list and claim
            rc, res = _run_queue_cli(["--repo-dir", str(root), "resolve", "LOCAL-1", "--commit", "abc1234"])
            self.assertEqual(rc, 0, res)
            self.assertEqual(res["resolved"], ["LOCAL-1"])

            rc, q2 = _run_queue_cli(["--repo-dir", str(root), "list"])
            self.assertEqual(rc, 0, q2)
            self.assertEqual([item["id"] for item in q2["claimable_now"]], ["LOCAL-2", "LOCAL-3"])

            rc, claimed2 = _run_queue_cli(["--repo-dir", str(root), "claim", "LOCAL-2", "--branch", "feat/ui"])
            self.assertEqual(rc, 0, claimed2)
            self.assertEqual(claimed2["number"], "LOCAL-2")

    def test_local_tracker_path_escape_and_corrupt_jsonl_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with self.assertRaises(WorkQueueError):
                LocalJsonlTrackerBackend(root, "../outside.jsonl")

            backend = LocalJsonlTrackerBackend(root, ".agents/local_queue.jsonl")
            backend.queue_path.parent.mkdir(parents=True, exist_ok=True)
            backend.queue_path.write_text("{bad json\n", encoding="utf-8")
            with self.assertRaises(WorkQueueError):
                backend.list_open_issues()


class TestCustomTrackerPlugin(unittest.TestCase):
    def _write_custom_config(self, root: Path, module_rel: str) -> None:
        (root / ".agents").mkdir(parents=True, exist_ok=True)
        (root / ".agents" / "rule0.json").write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "queue": {
                        "tracker_backend": "custom",
                        "tracker_module": module_rel,
                    },
                }
            ),
            encoding="utf-8",
        )

    def test_custom_tracker_plugin_loads_and_runs_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "scripts").mkdir(parents=True)
            plugin_path = root / "scripts" / "fake_tracker.py"
            plugin_path.write_text(
                "class FakeTracker:\n"
                "    backend_name = 'fake-linear'\n"
                "    supports_prs = False\n"
                "    target_name = 'ENG'\n"
                "    def ensure_labels(self, desired): return {'backend': self.backend_name, 'created': []}\n"
                "    def list_open_issues(self):\n"
                "        return [{'id': 'ENG-42', 'title': 'Plugged in', 'body': '', 'labels': ['greenlit:cloud'], 'state': 'open'}]\n"
                "    def get_issue(self, issue_id): return self.list_open_issues()[0]\n"
                "    def create_issue(self, *, title, body, labels, blocked_by=()): return {'id': 'ENG-43', 'title': title, 'labels': list(labels)}\n"
                "    def update_issue(self, issue_id, **kw): return {'id': issue_id}\n"
                "    def add_comment(self, issue_id, body): return {'id': issue_id, 'body': body}\n"
                "def create_tracker(repo_root, config):\n"
                "    return FakeTracker()\n",
                encoding="utf-8",
            )
            self._write_custom_config(root, "scripts/fake_tracker.py")
            cfg = load_config(root, require_config=True)
            tracker = resolve_tracker(root, cfg)
            self.assertEqual(tracker.backend_name, "fake-linear")

            rc, q = _run_queue_cli(["--repo-dir", str(root), "list"])
            self.assertEqual(rc, 0, q)
            self.assertEqual(q["backend"], "fake-linear")
            self.assertEqual(q["repo"], "ENG")
            self.assertEqual([item["id"] for item in q["claimable_now"]], ["ENG-42"])

    def test_custom_tracker_plugin_fail_closed_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "scripts").mkdir(parents=True)

            # Escapes repo_root
            self._write_custom_config(root, "../outside_tracker.py")
            with self.assertRaises(WorkQueueError):
                resolve_tracker(root, load_config(root, require_config=True))

            # Missing file
            self._write_custom_config(root, "scripts/missing.py")
            with self.assertRaises(WorkQueueError):
                resolve_tracker(root, load_config(root, require_config=True))

            # Missing create_tracker callable
            (root / "scripts" / "no_factory.py").write_text("X = 1\n", encoding="utf-8")
            self._write_custom_config(root, "scripts/no_factory.py")
            with self.assertRaises(WorkQueueError):
                resolve_tracker(root, load_config(root, require_config=True))

            # Returns object missing required protocol methods
            (root / "scripts" / "bad_obj.py").write_text(
                "class Bad:\n"
                "    backend_name = 'bad'\n"
                "def create_tracker(repo_root, config):\n"
                "    return Bad()\n",
                encoding="utf-8",
            )
            self._write_custom_config(root, "scripts/bad_obj.py")
            with self.assertRaises(WorkQueueError):
                resolve_tracker(root, load_config(root, require_config=True))


class TestGitHubBlockedByGraphQL(unittest.TestCase):
    def setUp(self) -> None:
        self.sample_cfg = load_config(
            REPO_ROOT,
            config_path=REPO_ROOT / "examples" / "single-package" / "rule0.json",
        )

    def test_create_issue_resolves_blockers_upfront_and_calls_add_blocked_by(self) -> None:
        events: list[tuple[str, str, dict]] = []
        node_ids = {10: "I_10", 11: "I_11", 20: "I_20"}

        def fake_req(method, url, payload, token):
            events.append((method, url, payload or {}))
            if method == "POST" and url.endswith("/graphql"):
                q = payload["query"]
                v = payload["variables"]
                if "addBlockedBy" in q:
                    return {
                        "data": {
                            "addBlockedBy": {
                                "issue": {"id": v["issueId"], "number": 20},
                                "blockingIssue": {"id": v["blockingIssueId"], "number": 10},
                            }
                        }
                    }
                num = v["number"]
                return {"data": {"repository": {"issue": {"id": node_ids[num], "number": num}}}}
            if method == "POST" and url.endswith("/repos/acme/sample-service/issues"):
                return {
                    "number": 20,
                    "node_id": "I_20",
                    "title": payload["title"],
                    "body": payload["body"],
                    "labels": [{"name": lbl} for lbl in payload["labels"]],
                    "state": "open",
                    "html_url": "https://github.com/acme/sample-service/issues/20",
                }
            raise AssertionError(f"Unexpected call: {method} {url}")

        backend = GitHubTrackerBackend("acme/sample-service", "tok", requester=fake_req)
        created = backend.create_issue(
            title="Dependent task",
            body="body",
            labels=["greenlit:cloud"],
            blocked_by=["10", "#11", "10"],
        )
        self.assertEqual(created["blocked_by"], ["10", "11"])

        # Both GraphQL node-ID lookups must happen BEFORE POST /issues
        post_issue_idx = next(i for i, (m, u, _) in enumerate(events) if m == "POST" and u.endswith("/issues"))
        self.assertEqual(post_issue_idx, 2)
        add_calls = [p["variables"] for m, u, p in events if m == "POST" and u.endswith("/graphql") and "addBlockedBy" in p["query"]]
        self.assertEqual(
            add_calls,
            [
                {"issueId": "I_20", "blockingIssueId": "I_10"},
                {"issueId": "I_20", "blockingIssueId": "I_11"},
            ],
        )

    def test_create_issue_blocked_by_fails_closed_before_rest_create(self) -> None:
        rest_creates: list[str] = []

        def fake_req(method, url, payload, token):
            if method == "POST" and url.endswith("/repos/acme/sample-service/issues"):
                rest_creates.append(url)
                return {"number": 99, "node_id": "I_99"}
            if method == "POST" and url.endswith("/graphql"):
                return {"data": {"repository": {"issue": None}}}
            return {}

        # Non-numeric blocker
        backend = GitHubTrackerBackend("acme/sample-service", "tok", requester=fake_req)
        with self.assertRaises(WorkQueueError):
            backend.create_issue(title="T", body="B", labels=[], blocked_by=["LOCAL-1"])
        self.assertEqual(rest_creates, [])

        # Missing token
        no_tok = GitHubTrackerBackend("acme/sample-service", "", requester=fake_req)
        with self.assertRaises(WorkQueueError):
            no_tok.create_issue(title="T", body="B", labels=[], blocked_by=["10"])
        self.assertEqual(rest_creates, [])

        # Non-existent blocker issue
        with self.assertRaises(WorkQueueError):
            backend.create_issue(title="T", body="B", labels=[], blocked_by=["404"])
        self.assertEqual(rest_creates, [])

    def test_update_issue_diffs_add_and_remove_blocked_by(self) -> None:
        added: list[dict] = []
        removed: list[dict] = []

        def fake_req(method, url, payload, token):
            if method == "POST" and url.endswith("/graphql"):
                q = payload["query"]
                v = payload["variables"]
                if "addBlockedBy" in q:
                    added.append(v)
                    return {"data": {"addBlockedBy": {"issue": {"id": "I_20"}, "blockingIssue": {"id": v["blockingIssueId"]}}}}
                if "removeBlockedBy" in q:
                    removed.append(v)
                    return {"data": {"removeBlockedBy": {"issue": {"id": "I_20"}, "blockingIssue": {"id": v["blockingIssueId"]}}}}
                if "blockedBy(first: 100)" in q:
                    return {
                        "data": {
                            "repository": {
                                "issue": {
                                    "id": "I_20",
                                    "blockedBy": {
                                        "nodes": [
                                            {"id": "I_10", "number": 10, "state": "OPEN"},
                                            {"id": "I_11", "number": 11, "state": "OPEN"},
                                        ]
                                    },
                                }
                            }
                        }
                    }
                if v["number"] == 12:
                    return {"data": {"repository": {"issue": {"id": "I_12", "number": 12}}}}
            raise AssertionError(f"Unexpected call: {method} {url}")

        backend = GitHubTrackerBackend("acme/sample-service", "tok", requester=fake_req)
        res = backend.update_issue("20", blocked_by=["11", "12"])
        self.assertEqual(res, {"number": 20, "blocked_by": ["11", "12"]})
        self.assertEqual(added, [{"issueId": "I_20", "blockingIssueId": "I_12"}])
        self.assertEqual(removed, [{"issueId": "I_20", "blockingIssueId": "I_10"}])

    def test_hydrate_blocked_by_enforces_blocking_in_list_and_claim(self) -> None:
        issues_db = {
            1: {"number": 1, "title": "Prereq", "labels": [{"name": "greenlit:cloud"}], "body": "", "state": "open"},
            2: {"number": 2, "title": "Dependent", "labels": [{"name": "greenlit:cloud"}], "body": "", "state": "open"},
        }
        blocker_open = True

        def fake_req(method, url, payload, token):
            if method == "GET" and "/issues?state=open" in url:
                return [issues_db[1], issues_db[2]] if blocker_open else [issues_db[2]]
            if method == "GET" and url.endswith("/issues/2"):
                return dict(issues_db[2])
            if method == "POST" and url.endswith("/graphql"):
                q = payload["query"]
                if "issues(states: OPEN" in q:
                    bnodes = [{"number": 1, "state": "OPEN"}] if blocker_open else [{"number": 1, "state": "CLOSED"}]
                    nodes = [{"number": 2, "blockedBy": {"nodes": bnodes}}]
                    if blocker_open:
                        nodes.insert(0, {"number": 1, "blockedBy": {"nodes": []}})
                    return {"data": {"repository": {"issues": {"nodes": nodes, "pageInfo": {"hasNextPage": False, "endCursor": None}}}}}
                if "blockedBy(first: 100)" in q:
                    bnodes = [{"id": "I_1", "number": 1, "state": "OPEN"}] if blocker_open else [{"id": "I_1", "number": 1, "state": "CLOSED"}]
                    return {"data": {"repository": {"issue": {"id": "I_2", "blockedBy": {"nodes": bnodes}}}}}
            if method in ("PATCH", "POST"):
                return {"number": 2, "body": "ok"}
            raise AssertionError(f"Unexpected call: {method} {url}")

        backend = GitHubTrackerBackend("acme/sample-service", "tok", requester=fake_req, hydrate_blocked_by=True)
        q_blocked = list_queue("acme/sample-service", self.sample_cfg, "tok", tracker=backend)
        self.assertEqual([x["number"] for x in q_blocked["claimable_now"]], [1])
        self.assertEqual(q_blocked["blocking_conflicts"][2][0]["reason"], "blocked_by_open_issue")

        with self.assertRaises(WorkQueueError):
            claim_issue("acme/sample-service", self.sample_cfg, "tok", issue_number=2, branch="feat/2", tracker=backend)

        blocker_open = False
        q_ready = list_queue("acme/sample-service", self.sample_cfg, "tok", tracker=backend)
        self.assertEqual([x["number"] for x in q_ready["claimable_now"]], [2])
        claimed = claim_issue("acme/sample-service", self.sample_cfg, "tok", issue_number=2, branch="feat/2", tracker=backend)
        self.assertEqual(claimed["claimed_label"], "in-progress:cloud")


class TestReferenceTrackerTemplates(unittest.TestCase):
    def test_templates_conform_to_load_tracker_plugin(self) -> None:
        cfg = load_config(REPO_ROOT, require_config=True)
        for rel, expected_name in (
            ("examples/trackers/linear_tracker.py", "linear"),
            ("examples/trackers/beads_tracker.py", "beads"),
        ):
            tracker = load_tracker_plugin(REPO_ROOT, rel, cfg)
            self.assertEqual(tracker.backend_name, expected_name)
            self.assertFalse(tracker.supports_prs)

    def test_linear_template_with_fake_requester_and_missing_key(self) -> None:
        cfg = load_config(REPO_ROOT, require_config=True)
        plugin = load_tracker_plugin(REPO_ROOT, "examples/trackers/linear_tracker.py", cfg)
        cls = type(plugin)

        # Missing API key fails closed
        no_key = cls(REPO_ROOT, api_key="", team_key="ENG")
        with self.assertRaises(RuntimeError):
            no_key.list_open_issues()

        calls: list[tuple[str, dict]] = []

        def fake_linear(query: str, variables: dict, api_key: str) -> dict:
            calls.append((query, variables))
            if "teams(filter:" in query:
                return {"teams": {"nodes": [{"id": "team-1", "key": "ENG"}]}}
            if "team(id:" in query and "labels" in query:
                return {"team": {"labels": {"nodes": [{"id": "lbl-1", "name": "greenlit:cloud"}]}}}
            if "issueLabelCreate" in query:
                return {"issueLabelCreate": {"success": True, "issueLabel": {"id": "lbl-new", "name": variables["input"]["name"]}}}
            if "issueCreate" in query:
                return {
                    "issueCreate": {
                        "success": True,
                        "issue": {
                            "id": "uuid-2",
                            "identifier": "ENG-2",
                            "title": variables["input"]["title"],
                            "description": variables["input"]["description"],
                            "url": "https://linear.app/acme/issue/ENG-2",
                            "state": {"type": "backlog"},
                            "labels": {"nodes": [{"name": "greenlit:cloud"}]},
                        },
                    }
                }
            if "issueRelationCreate" in query:
                return {"issueRelationCreate": {"success": True}}
            if "workflowStates" in query:
                return {"workflowStates": {"nodes": [{"id": "state-done"}]}}
            if "issueUpdate" in query:
                return {"issueUpdate": {"success": True, "issue": {"id": "uuid-2", "identifier": "ENG-2"}}}
            if "commentCreate" in query:
                return {"commentCreate": {"success": True, "comment": {"id": "c-1"}}}
            if "issues(" in query:
                return {
                    "issues": {
                        "nodes": [
                            {
                                "identifier": "ENG-2",
                                "title": "Wire Linear",
                                "description": "desc",
                                "url": "https://linear.app/acme/issue/ENG-2",
                                "state": {"type": "started"},
                                "labels": {"nodes": [{"name": "greenlit:cloud"}]},
                                "inverseRelations": {"nodes": [{"type": "blocks", "issue": {"identifier": "ENG-1"}}]},
                            }
                        ]
                    }
                }
            if "issue(id:" in query:
                return {
                    "issue": {
                        "id": f"uuid-{variables['id']}",
                        "identifier": variables["id"],
                        "title": "Item",
                        "description": "desc",
                        "url": "https://linear.app/acme/issue/ENG-1",
                        "state": {"type": "started"},
                        "labels": {"nodes": []},
                        "inverseRelations": {"nodes": []},
                    }
                }
            raise AssertionError(f"Unexpected Linear query: {query}")

        tracker = cls(REPO_ROOT, api_key="lin_test", team_key="ENG", requester=fake_linear)
        lbl_res = tracker.ensure_labels({"greenlit:cloud": {"color": "0e8a16"}, "blocked": {"color": "b60205"}})
        self.assertEqual(lbl_res["created"], ["blocked"])
        listed = tracker.list_open_issues()
        self.assertEqual(listed[0]["id"], "ENG-2")
        self.assertEqual(listed[0]["blocked_by"], ["ENG-1"])
        created = tracker.create_issue(title="New", body="Body", labels=["greenlit:cloud"], blocked_by=["ENG-1"])
        self.assertEqual(created["id"], "ENG-2")
        self.assertEqual(created["blocked_by"], ["ENG-1"])
        self.assertTrue(any("issueRelationCreate" in q for q, _ in calls))
        tracker.update_issue("ENG-2", state="closed", labels=["greenlit:cloud"])
        comment = tracker.add_comment("ENG-2", "done")
        self.assertEqual(comment["issue"], "ENG-2")

    def test_beads_template_with_fake_runner_and_fail_closed(self) -> None:
        cfg = load_config(REPO_ROOT, require_config=True)
        plugin = load_tracker_plugin(REPO_ROOT, "examples/trackers/beads_tracker.py", cfg)
        cls = type(plugin)

        cmds: list[list[str]] = []

        def fake_runner(cmd: list[str], cwd: Path) -> str:
            cmds.append(list(cmd))
            if cmd[1] == "list":
                return json.dumps(
                    [
                        {
                            "id": "bd-a1b2",
                            "title": "Bead task",
                            "description": "details",
                            "status": "open",
                            "labels": ["greenlit:cloud"],
                            "dependencies": [{"type": "blocks", "depends_on_id": "bd-0001"}],
                        }
                    ]
                )
            if cmd[1] == "create":
                return json.dumps({"id": "bd-c3d4", "title": cmd[2], "status": "open", "labels": ["greenlit:cloud"]})
            if cmd[1] == "show":
                return json.dumps({"id": cmd[2], "title": "Bead task", "status": "closed", "labels": []})
            return ""

        tracker = cls(REPO_ROOT, runner=fake_runner)
        self.assertEqual(tracker.ensure_labels({"greenlit:cloud": {}})["backend"], "beads")
        listed = tracker.list_open_issues()
        self.assertEqual(listed[0]["id"], "bd-a1b2")
        self.assertEqual(listed[0]["blocked_by"], ["bd-0001"])
        created = tracker.create_issue(title="Child", body="b", labels=["greenlit:cloud"], blocked_by=["bd-a1b2"])
        self.assertEqual(created["blocked_by"], ["bd-a1b2"])
        self.assertTrue(any(c[1:3] == ["dep", "add"] for c in cmds))
        updated = tracker.update_issue("bd-c3d4", state="closed", labels=["area:core"])
        self.assertEqual(updated["state"], "closed")
        tracker.add_comment("bd-c3d4", "verified")
        self.assertTrue(any(c[1:3] == ["comments", "add"] for c in cmds))

        # Corrupt JSON fails closed
        bad_json_tracker = cls(REPO_ROOT, runner=lambda cmd, cwd: "{not-json")
        with self.assertRaises(RuntimeError):
            bad_json_tracker.list_open_issues()

    def test_default_github_request_uses_package_version_user_agent(self) -> None:
        captured: dict[str, object] = {}

        class _FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def read(self) -> bytes:
                return b"{}"

        def _fake_urlopen(req, timeout=0):
            captured["req"] = req
            captured["timeout"] = timeout
            return _FakeResponse()

        with mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen):
            result = default_github_request("GET", "https://api.github.com/repos/o/r", None, "tok")

        self.assertEqual(result, {})
        req = captured["req"]
        self.assertEqual(req.get_header("User-agent"), f"rule0-queue/{__version__}")

    def test_resolve_tracker_hydrates_blocked_by_with_token_and_respects_override(self) -> None:
        cfg = load_config(
            REPO_ROOT,
            config_path=REPO_ROOT / "examples" / "single-package" / "rule0.json",
        )
        t_with_tok = resolve_tracker(REPO_ROOT, cfg, repo_override="owner/repo", token="ghp_test")
        self.assertIsInstance(t_with_tok, GitHubTrackerBackend)
        self.assertTrue(t_with_tok.hydrate_blocked_by)

        t_no_tok = resolve_tracker(REPO_ROOT, cfg, repo_override="owner/repo", token="")
        self.assertIsInstance(t_no_tok, GitHubTrackerBackend)
        self.assertFalse(t_no_tok.hydrate_blocked_by)

        t_opt_out = resolve_tracker(
            REPO_ROOT, cfg, repo_override="owner/repo", token="ghp_test", hydrate_blocked_by=False
        )
        self.assertIsInstance(t_opt_out, GitHubTrackerBackend)
        self.assertFalse(t_opt_out.hydrate_blocked_by)

    def test_mark_integrated_reports_newly_unblocked_on_train(self) -> None:
        from rule0.queue import mark_integrated

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            t = LocalJsonlTrackerBackend(root, ".agents/local_queue.jsonl")
            t.create_issue(title="Prereq", body="p", labels=["greenlit:cloud"])
            t.create_issue(title="Child", body="c", labels=["greenlit:cloud"], blocked_by=["LOCAL-1"])
            t.create_issue(title="WaitTwo", body="w", labels=["greenlit:cloud"], blocked_by=["LOCAL-1", "LOCAL-2"])

            res = mark_integrated(
                "local",
                "",
                issue_numbers=["LOCAL-1"],
                branch="integrate/train",
                commit="abcdef123456",
                tracker=t,
            )
            self.assertEqual(
                res["newly_unblocked_on_train"],
                [{"number": "LOCAL-2", "title": "Child"}],
            )

    def test_cli_flag_context_and_complete_default_base_to_integration_branch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "queue": {
                            "tracker_backend": "local",
                            "local_queue_relpath": ".agents/local_queue.jsonl",
                            "integration_branch": "integrate/next",
                        },
                    }
                ),
                encoding="utf-8",
            )
            t = LocalJsonlTrackerBackend(root, ".agents/local_queue.jsonl")
            t.create_issue(title="Item", body="b", labels=["greenlit:cloud"])
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = queue_main(
                    [
                        "--repo-dir",
                        str(root),
                        "complete",
                        "LOCAL-1",
                        "--branch",
                        "feat/1",
                        "--summary",
                        "done",
                    ]
                )
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["base"], "integrate/next")

    def test_linear_pagination_and_blocked_by_removal(self) -> None:
        cfg = load_config(REPO_ROOT, require_config=True)
        plugin = load_tracker_plugin(REPO_ROOT, "examples/trackers/linear_tracker.py", cfg)
        cls = type(plugin)
        calls: list[tuple[str, dict[str, object]]] = []

        def fake_linear(query: str, variables: dict[str, object], api_key: str) -> dict[str, object]:
            calls.append((query, variables))
            if "issues(" in query:
                if variables.get("after") is None:
                    return {
                        "issues": {
                            "nodes": [
                                {
                                    "identifier": "ENG-1",
                                    "title": "One",
                                    "description": "",
                                    "url": "",
                                    "state": {"type": "started"},
                                    "labels": {"nodes": []},
                                    "inverseRelations": {"nodes": []},
                                }
                            ],
                            "pageInfo": {"hasNextPage": True, "endCursor": "c1"},
                        }
                    }
                return {
                    "issues": {
                        "nodes": [
                            {
                                "identifier": "ENG-2",
                                "title": "Two",
                                "description": "",
                                "url": "",
                                "state": {"type": "started"},
                                "labels": {"nodes": []},
                                "inverseRelations": {"nodes": []},
                            }
                        ],
                        "pageInfo": {"hasNextPage": False, "endCursor": None},
                    }
                }
            if "issueRelationDelete" in query:
                return {"issueRelationDelete": {"success": True}}
            if "issueRelationCreate" in query:
                return {"issueRelationCreate": {"success": True}}
            if "issue(id:" in query and "inverseRelations" in query:
                return {
                    "issue": {
                        "id": "uuid-2",
                        "identifier": "ENG-2",
                        "title": "Two",
                        "description": "",
                        "url": "",
                        "state": {"type": "started"},
                        "labels": {"nodes": []},
                        "inverseRelations": {
                            "nodes": [{"id": "rel-old", "type": "blocks", "issue": {"identifier": "ENG-1"}}]
                        },
                    }
                }
            if "issue(id:" in query:
                return {"issue": {"id": f"uuid-{variables['id']}", "identifier": variables["id"]}}
            raise AssertionError(f"Unexpected Linear query: {query}")

        tracker = cls(REPO_ROOT, api_key="lin_test", team_key="ENG", requester=fake_linear)
        items = tracker.list_open_issues()
        self.assertEqual([i["id"] for i in items], ["ENG-1", "ENG-2"])
        tracker.update_issue("ENG-2", blocked_by=["ENG-3"])
        self.assertTrue(any("issueRelationDelete" in q and v["id"] == "rel-old" for q, v in calls))
        self.assertTrue(any("issueRelationCreate" in q for q, _ in calls))

    def test_beads_update_removes_stale_blocked_by(self) -> None:
        cfg = load_config(REPO_ROOT, require_config=True)
        plugin = load_tracker_plugin(REPO_ROOT, "examples/trackers/beads_tracker.py", cfg)
        cls = type(plugin)
        cmds: list[list[str]] = []

        def fake_runner(cmd: list[str], cwd: Path) -> str:
            cmds.append(list(cmd))
            if cmd[1] == "show":
                return json.dumps(
                    {
                        "id": "bd-2",
                        "title": "Task",
                        "status": "open",
                        "labels": [],
                        "dependencies": [{"type": "blocks", "depends_on_id": "bd-old"}],
                    }
                )
            return ""

        tracker = cls(REPO_ROOT, runner=fake_runner)
        tracker.update_issue("bd-2", blocked_by=["bd-new"])
        self.assertTrue(any(c[1:5] == ["dep", "remove", "bd-2", "bd-old"] for c in cmds))
        self.assertTrue(any(c[1:5] == ["dep", "add", "bd-2", "bd-new"] for c in cmds))

    def test_probe_host_resources_darwin_dynamic_page_size(self) -> None:
        class _Proc:
            def __init__(self, returncode: int, stdout: str) -> None:
                self.returncode = returncode
                self.stdout = stdout

        def _fake_run(cmd, **kwargs):
            if cmd[0] == "vm_stat":
                return _Proc(
                    0,
                    "Mach Virtual Memory Statistics: (page size of 4096 bytes)\n"
                    "Pages free:                             262144.\n"
                    "Pages inactive:                         262144.\n"
                    "Pages speculative:                           0.\n",
                )
            return _Proc(1, "")

        with (
            mock.patch("rule0.queue.platform.system", return_value="Darwin"),
            mock.patch("rule0.queue.os.cpu_count", return_value=8),
            mock.patch("rule0.queue.os.sysconf_names", {}),
            mock.patch("rule0.queue.subprocess.run", side_effect=_fake_run),
        ):
            res = probe_host_resources()
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["free_ram_gb"], 2.0)

    def test_github_ensure_labels_paginates_beyond_100(self) -> None:
        calls: list[tuple[str, str]] = []

        def fake_req(method: str, url: str, payload, token: str):
            calls.append((method, url))
            if method == "GET" and "&page=1" in url:
                return [{"name": f"lbl-{i}"} for i in range(100)]
            if method == "GET" and "&page=2" in url:
                return [{"name": "greenlit:cloud"}]
            if method == "POST":
                return {"name": payload["name"]}
            raise AssertionError(f"Unexpected call: {method} {url}")

        backend = GitHubTrackerBackend("o/r", "tok", requester=fake_req)
        res = backend.ensure_labels(
            {"greenlit:cloud": {"color": "0e8a16"}, "blocked": {"color": "b60205"}}
        )
        self.assertEqual(res["existing_count"], 101)
        self.assertEqual(res["created"], ["blocked"])
        self.assertTrue(any("page=2" in url for _, url in calls))

    def test_targets_overlap_glob_boundary_and_newly_unblocked_uses_number_not_db_id(self) -> None:
        from rule0.queue import _compute_newly_unblocked_on_train, targets_overlap

        self.assertFalse(targets_overlap("src/foo/**", "src/foobar/x.py"))
        self.assertTrue(targets_overlap("src/foo/**", "src/foo/x.py"))

        class _FakeTracker:
            def list_open_issues(self):
                return [
                    {"id": 200001, "number": 10, "state": "open", "title": "A", "labels": [], "blocked_by": []},
                    {"id": 200002, "number": 11, "state": "open", "title": "B", "labels": [], "blocked_by": []},
                    {
                        "id": 200003,
                        "number": 12,
                        "state": "open",
                        "title": "C",
                        "labels": [],
                        "blocked_by": ["10", "11"],
                    },
                ]

        # #11 is still open and NOT integrated, so #12 MUST NOT be reported unlocked
        self.assertEqual(_compute_newly_unblocked_on_train(_FakeTracker(), {"10"}), [])
        # Once both #10 and #11 are integrated, #12 IS unlocked
        unlocked = _compute_newly_unblocked_on_train(_FakeTracker(), {"10", "11"})
        self.assertEqual([u["number"] for u in unlocked], [12])

    def test_resolve_issues_uses_default_branch_in_comment(self) -> None:
        from rule0.queue import resolve_issues

        comments: list[tuple[str, str]] = []

        class _FakeTracker:
            def get_issue(self, issue_id: str):
                return {"number": 5, "state": "open", "labels": ["greenlit:cloud"]}

            def add_comment(self, issue_id: str, body: str):
                comments.append((issue_id, body))

            def update_issue(self, issue_id: str, *, labels=None, state=None):
                return {}

        res = resolve_issues(
            "o/r",
            "tok",
            issue_numbers=["5"],
            commit="abcdef123456",
            pr=7,
            default_branch="master",
            tracker=_FakeTracker(),
        )
        self.assertEqual(res["resolved"], [5])
        self.assertEqual(res["already_resolved"], [])
        self.assertEqual(len(comments), 1)
        self.assertIn("Resolved on `master` (`abcdef1234`) via PR #7", comments[0][1])

    def test_resolve_issues_idempotent_verify_on_main_zero_duplicate_comments(self) -> None:
        from rule0.queue import resolve_issues

        issues_state = {
            "10": {"number": 10, "state": "open", "labels": ["integrated:train", "area:train"]},
            "11": {"number": 11, "state": "closed", "labels": ["integrated:train", "area:train"]},
        }
        comments: list[tuple[str, str]] = []
        updates: list[tuple[str, object, object]] = []

        class _StatefulTracker:
            def get_issue(self, issue_id: str):
                rec = issues_state[str(issue_id)]
                return {"number": rec["number"], "state": rec["state"], "labels": list(rec["labels"])}

            def add_comment(self, issue_id: str, body: str):
                comments.append((str(issue_id), body))

            def update_issue(self, issue_id: str, *, labels=None, state=None):
                updates.append((str(issue_id), labels, state))
                rec = issues_state[str(issue_id)]
                if labels is not None:
                    rec["labels"] = list(labels)
                if state is not None:
                    rec["state"] = state
                return rec

        tracker = _StatefulTracker()
        with mock.patch("rule0.queue._git_verify_commit_on_ref") as verify_mock:
            # First pass: #10 is open -> closed + 1 comment + strips integrated:train;
            # #11 is already closed with stale integrated:train -> strips label with 0 duplicate comments
            res1 = resolve_issues(
                "o/r",
                "tok",
                issue_numbers=["10", "11", "10"],
                commit="abcdef123456",
                verify_on_main=True,
                base_ref="origin/main",
                tracker=tracker,
            )
            self.assertEqual(verify_mock.call_count, 1)
            self.assertEqual(res1["resolved"], [10, 11])
            self.assertEqual(res1["already_resolved"], [])
            self.assertEqual(len(comments), 1)
            self.assertEqual(comments[0][0], "10")
            self.assertEqual(issues_state["10"]["state"], "closed")
            self.assertEqual(issues_state["10"]["labels"], ["area:train"])
            self.assertEqual(issues_state["11"]["labels"], ["area:train"])
            self.assertEqual(len(updates), 2)

            # Second repeated pass on already-closed clean issues -> clean no-op, 0 comments, 0 updates
            res2 = resolve_issues(
                "o/r",
                "tok",
                issue_numbers=["10", "11"],
                commit="abcdef123456",
                verify_on_main=True,
                base_ref="origin/main",
                tracker=tracker,
            )
            self.assertEqual(res2["resolved"], [])
            self.assertEqual(res2["already_resolved"], [10, 11])
            self.assertEqual(len(comments), 1)
            self.assertEqual(len(updates), 2)

        # Also verify idempotency on LocalJsonlTrackerBackend via CLI
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "queue": {"tracker_backend": "local", "local_queue_relpath": ".agents/local_queue.jsonl"},
                    }
                ),
                encoding="utf-8",
            )
            local_tr = LocalJsonlTrackerBackend(root, ".agents/local_queue.jsonl")
            local_tr.create_issue(title="Local item", body="b", labels=["integrated:train", "area:core"])

            with mock.patch("rule0.queue._git_verify_commit_on_ref"):
                rc1, out1 = _run_queue_cli(
                    ["--repo-dir", str(root), "resolve", "LOCAL-1", "--commit", "deadbeef01", "--verify-on-main"]
                )
                rc2, out2 = _run_queue_cli(
                    ["--repo-dir", str(root), "resolve", "LOCAL-1", "--commit", "deadbeef01", "--verify-on-main"]
                )
            self.assertEqual(rc1, 0, out1)
            self.assertEqual(out1["resolved"], ["LOCAL-1"])
            self.assertEqual(out1["already_resolved"], [])
            self.assertEqual(rc2, 0, out2)
            self.assertEqual(out2["resolved"], [])
            self.assertEqual(out2["already_resolved"], ["LOCAL-1"])
            final_issue = local_tr.get_issue("LOCAL-1")
            self.assertEqual(final_issue["state"], "closed")
            self.assertEqual(len(final_issue["comments"]), 1)

    def test_open_blockers_and_claim_treat_integrated_train_as_satisfied(self) -> None:
        from rule0.queue import _open_blockers, claim_issue

        blocker_train = {"id": 1, "number": 1, "state": "open", "title": "B1", "labels": ["integrated:train"], "blocked_by": []}
        blocker_open = {"id": 2, "number": 2, "state": "open", "title": "B2", "labels": ["in-progress:cloud"], "blocked_by": []}
        target_unlocked = {"id": 3, "number": 3, "state": "open", "title": "T1", "labels": ["greenlit:cloud"], "blocked_by": ["1"]}
        target_blocked = {"id": 4, "number": 4, "state": "open", "title": "T2", "labels": ["greenlit:cloud"], "blocked_by": ["2"]}
        all_open = [blocker_train, blocker_open, target_unlocked, target_blocked]

        self.assertEqual(_open_blockers(target_unlocked, all_open), [])
        self.assertEqual(_open_blockers(target_blocked, all_open), ["2"])

        class _FakeTracker:
            def get_issue(self, issue_id: str):
                return next(it for it in all_open if str(it["number"]) == str(issue_id))

            def list_open_issues(self):
                return all_open

            def update_issue(self, issue_id: str, *, labels=None, state=None):
                return {}

            def add_comment(self, issue_id: str, body: str):
                pass

        with tempfile.TemporaryDirectory() as td:
            cfg = load_config(Path(td))
            claimed = claim_issue("o/r", cfg, "tok", issue_number=3, branch="feat/t1", env="cloud", tracker=_FakeTracker())
            self.assertEqual(claimed["number"], 3)
            with self.assertRaises(WorkQueueError):
                claim_issue("o/r", cfg, "tok", issue_number=4, branch="feat/t2", env="cloud", tracker=_FakeTracker())

    def test_windows_free_ram_probe_handles_mocked_kernel32(self) -> None:
        from unittest.mock import MagicMock, patch
        import ctypes
        from rule0.queue import _probe_windows_free_ram_gb

        def _fake_global_mem(ref):
            ref._obj.ullAvailPhys = 8 * (1024**3)
            return 1

        fake_kernel32 = MagicMock()
        fake_kernel32.GlobalMemoryStatusEx.side_effect = _fake_global_mem
        fake_windll = MagicMock(kernel32=fake_kernel32)
        with patch.object(ctypes, "windll", fake_windll, create=True):
            self.assertEqual(_probe_windows_free_ram_gb(), 8.0)

    def test_invariant_newly_unblocked_on_train_always_claimable(self) -> None:
        from rule0.queue import _compute_newly_unblocked_on_train, _open_blockers, claim_issue, list_queue

        scenarios = [
            (
                "single_blocker_integrated",
                [
                    {"id": 10, "number": 10, "state": "open", "title": "B1", "labels": ["integrated:train"], "blocked_by": []},
                    {"id": 11, "number": 11, "state": "open", "title": "T1", "labels": ["greenlit:cloud"], "blocked_by": ["10"]},
                ],
                {"10"},
                {11},
            ),
            (
                "two_blockers_both_integrated",
                [
                    {"id": 10, "number": 10, "state": "open", "title": "B1", "labels": ["integrated:train"], "blocked_by": []},
                    {"id": 11, "number": 11, "state": "open", "title": "B2", "labels": ["integrated:train"], "blocked_by": []},
                    {"id": 12, "number": 12, "state": "open", "title": "T2", "labels": ["greenlit:cloud"], "blocked_by": ["10", "11"]},
                ],
                {"10"},
                {12},
            ),
            (
                "two_blockers_one_still_open",
                [
                    {"id": 10, "number": 10, "state": "open", "title": "B1", "labels": ["integrated:train"], "blocked_by": []},
                    {"id": 11, "number": 11, "state": "open", "title": "B2", "labels": ["in-progress:cloud"], "blocked_by": []},
                    {"id": 12, "number": 12, "state": "open", "title": "T3", "labels": ["greenlit:cloud"], "blocked_by": ["10", "11"]},
                ],
                {"10"},
                set(),
            ),
            (
                "closed_plus_integrated",
                [
                    {"id": 10, "number": 10, "state": "open", "title": "B1", "labels": ["integrated:train"], "blocked_by": []},
                    {"id": 12, "number": 12, "state": "open", "title": "T4", "labels": ["greenlit:cloud"], "blocked_by": ["9", "10"]},
                ],
                {"10"},
                {12},
            ),
        ]

        with tempfile.TemporaryDirectory() as td:
            cfg = load_config(Path(td))
            for name, open_issues, newly_int, expected_unlocked in scenarios:
                class _Tracker:
                    backend_name = "fake"
                    supports_prs = False

                    def __init__(self, items):
                        self._items = items

                    def list_open_issues(self):
                        return self._items

                    def get_issue(self, issue_id: str):
                        return next(it for it in self._items if str(it["number"]) == str(issue_id))

                    def update_issue(self, issue_id: str, *, labels=None, state=None):
                        return {}

                    def add_comment(self, issue_id: str, body: str):
                        pass

                tr = _Tracker(open_issues)
                unlocked = _compute_newly_unblocked_on_train(tr, newly_int)
                unlocked_nums = {u["number"] for u in unlocked}
                self.assertEqual(unlocked_nums, expected_unlocked, name)

                q = list_queue("o/r", cfg, "tok", tracker=tr)
                claimable_nums = {e["number"] for e in q["claimable_now"]}

                for u_num in unlocked_nums:
                    issue = tr.get_issue(str(u_num))
                    self.assertEqual(_open_blockers(issue, open_issues), [], f"{name}: #{u_num}")
                    self.assertIn(u_num, claimable_nums, f"{name}: #{u_num}")
                    claimed = claim_issue("o/r", cfg, "tok", issue_number=u_num, branch=f"feat/{u_num}", env="cloud", tracker=tr)
                    self.assertEqual(claimed["number"], u_num, name)

                for it in open_issues:
                    if it["number"] in expected_unlocked or not it["blocked_by"]:
                        continue
                    self.assertTrue(_open_blockers(it, open_issues), f"{name}: #{it['number']} should remain blocked")
                    self.assertNotIn(it["number"], claimable_nums, f"{name}: #{it['number']}")
                    with self.assertRaises(WorkQueueError, msg=f"{name}: #{it['number']}"):
                        claim_issue("o/r", cfg, "tok", issue_number=it["number"], branch=f"feat/{it['number']}", env="cloud", tracker=tr)

    def test_bootstrap_commands_surfaced_in_claim_issue_and_dispatch_plan(self) -> None:
        from contextlib import redirect_stdout
        import io
        from rule0.queue import claim_issue, main as queue_main

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "queue": {
                            "tracker_backend": "local",
                            "local_queue_relpath": "issues.jsonl",
                            "bootstrap_commands": {"backend": "pip install -e ."},
                        },
                    }
                ),
                encoding="utf-8",
            )
            (root / "issues.jsonl").write_text(
                json.dumps(
                    {
                        "id": "LOCAL-1",
                        "number": "LOCAL-1",
                        "title": "Demo",
                        "body": "",
                        "state": "open",
                        "labels": ["greenlit:cloud"],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = queue_main(["--repo-dir", str(root), "dispatch-plan"])
            self.assertEqual(rc, 0)
            plan_out = json.loads(buf.getvalue())
            self.assertEqual(plan_out.get("bootstrap_commands"), {"backend": "pip install -e ."})

            cfg = load_config(root, require_config=True)
            from rule0.tracker import LocalJsonlTrackerBackend

            tr = LocalJsonlTrackerBackend(root, "issues.jsonl")
            claimed = claim_issue("local", cfg, "", issue_number="LOCAL-1", branch="feat/demo", env="cloud", tracker=tr)
            self.assertEqual(claimed.get("bootstrap_commands"), {"backend": "pip install -e ."})

    def test_python_api_flag_context_and_complete_issue_resolve_base_from_cfg_or_defaults(self) -> None:
        pr_payloads: list[dict[str, object]] = []

        def fake_req(method: str, url: str, payload, token: str):
            if method == "GET" and url.endswith("/issues/1"):
                return {
                    "number": 1,
                    "title": "Draft escalation slice",
                    "labels": [{"name": "in-progress:cloud"}, {"name": "area:api"}],
                    "body": "",
                }
            if method == "GET" and url.endswith("/issues/2"):
                return {
                    "number": 2,
                    "title": "Ready feature slice",
                    "labels": [{"name": "in-progress:cloud"}, {"name": "area:api"}],
                    "body": "",
                }
            if method == "POST" and url.endswith("/pulls"):
                pr_payloads.append(dict(payload or {}))
                return {"number": 55, "html_url": "https://github.com/acme/monorepo/pull/55"}
            return {}

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "queue": {
                            "integration_branch": "integrate/custom-train",
                            "area_labels": {"area:api": ["backend/**"]},
                        },
                    }
                ),
                encoding="utf-8",
            )
            custom_cfg = load_config(root, require_config=True)

            # Python API with custom cfg and omitted base -> uses cfg.queue.integration_branch
            fc_res = flag_context(
                "acme/monorepo",
                custom_cfg,
                "tok",
                issue_number=1,
                needed="gpu",
                reason="needs GPU benchmark",
                branch="cloud/issue-1",
                create_draft_pr=True,
                requester=fake_req,
            )
            self.assertEqual(fc_res["base"], "integrate/custom-train")
            self.assertEqual(pr_payloads[-1]["base"], "integrate/custom-train")
            self.assertTrue(pr_payloads[-1].get("draft"))

            comp_res = complete_issue(
                "acme/monorepo",
                custom_cfg,
                "tok",
                issue_number=2,
                branch="cloud/issue-2",
                summary="verified",
                create_pr=True,
                requester=fake_req,
            )
            self.assertEqual(comp_res["base"], "integrate/custom-train")
            self.assertEqual(pr_payloads[-1]["base"], "integrate/custom-train")

            # Explicit base override still wins over cfg.queue.integration_branch
            fc_explicit = flag_context(
                "acme/monorepo",
                custom_cfg,
                "tok",
                issue_number=1,
                needed="local_data",
                reason="needs dataset",
                branch="cloud/issue-1",
                base="main",
                create_draft_pr=True,
                requester=fake_req,
            )
            self.assertEqual(fc_explicit["base"], "main")
            self.assertEqual(pr_payloads[-1]["base"], "main")

            comp_explicit = complete_issue(
                "acme/monorepo",
                custom_cfg,
                "tok",
                issue_number=2,
                branch="cloud/issue-2",
                summary="hotfix",
                base="release/v1",
                create_pr=True,
                requester=fake_req,
            )
            self.assertEqual(comp_explicit["base"], "release/v1")
            self.assertEqual(pr_payloads[-1]["base"], "release/v1")

            # Omitted cfg (cfg=None / omitted positional) -> falls back to QueueConfig().integration_branch
            fc_no_cfg = flag_context(
                "acme/monorepo",
                token="tok",
                issue_number=1,
                needed="decision",
                reason="confirm contract",
                branch="cloud/issue-1",
                create_draft_pr=True,
                requester=fake_req,
            )
            self.assertEqual(fc_no_cfg["base"], "integrate/train")
            self.assertEqual(pr_payloads[-1]["base"], "integrate/train")

            comp_no_cfg = complete_issue(
                "acme/monorepo",
                token="tok",
                issue_number=2,
                branch="cloud/issue-2",
                summary="default train",
                create_pr=True,
                requester=fake_req,
            )
            self.assertEqual(comp_no_cfg["base"], "integrate/train")
            self.assertEqual(pr_payloads[-1]["base"], "integrate/train")

            # Profile A (examples/single-package/rule0.json) & Profile B (examples/monorepo/rule0.json)
            single_cfg = load_config(
                REPO_ROOT,
                config_path=REPO_ROOT / "examples" / "single-package" / "rule0.json",
            )
            mono_cfg = load_config(
                REPO_ROOT,
                config_path=REPO_ROOT / "examples" / "monorepo" / "rule0.json",
            )
            for prof_cfg in (single_cfg, mono_cfg):
                fc_prof = flag_context(
                    "acme/repo",
                    prof_cfg,
                    "tok",
                    issue_number=1,
                    needed="gpu",
                    reason="profile check",
                    branch="cloud/issue-1",
                    create_draft_pr=True,
                    requester=fake_req,
                )
                self.assertEqual(fc_prof["base"], "integrate/train")
                self.assertEqual(pr_payloads[-1]["base"], "integrate/train")

                comp_prof = complete_issue(
                    "acme/repo",
                    prof_cfg,
                    "tok",
                    issue_number=2,
                    branch="cloud/issue-2",
                    summary="profile check",
                    create_pr=True,
                    requester=fake_req,
                )
                self.assertEqual(comp_prof["base"], "integrate/train")
                self.assertEqual(pr_payloads[-1]["base"], "integrate/train")

            # CLI flag-context without --base and with explicit --base override
            local_root = root / "cli_local"
            (local_root / ".agents").mkdir(parents=True)
            (local_root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "queue": {
                            "tracker_backend": "local",
                            "local_queue_relpath": ".agents/local_queue.jsonl",
                            "integration_branch": "integrate/custom-train",
                        },
                    }
                ),
                encoding="utf-8",
            )
            local_tr = LocalJsonlTrackerBackend(local_root, ".agents/local_queue.jsonl")
            local_tr.create_issue(title="Local item", body="b", labels=["in-progress:cloud"])
            rc_fc1, out_fc1 = _run_queue_cli(
                [
                    "--repo-dir",
                    str(local_root),
                    "flag-context",
                    "LOCAL-1",
                    "--needed",
                    "local_data",
                    "--reason",
                    "missing fixture",
                ]
            )
            self.assertEqual(rc_fc1, 0, out_fc1)
            self.assertEqual(out_fc1["base"], "integrate/custom-train")

            rc_fc2, out_fc2 = _run_queue_cli(
                [
                    "--repo-dir",
                    str(local_root),
                    "flag-context",
                    "LOCAL-1",
                    "--needed",
                    "local_data",
                    "--reason",
                    "missing fixture",
                    "--base",
                    "main",
                ]
            )
            self.assertEqual(rc_fc2, 0, out_fc2)
            self.assertEqual(out_fc2["base"], "main")

            # Empty/whitespace explicit base fails closed
            with self.assertRaises(WorkQueueError):
                flag_context(
                    "acme/monorepo",
                    custom_cfg,
                    "tok",
                    issue_number=1,
                    needed="gpu",
                    reason="bad base",
                    base="   ",
                    requester=fake_req,
                )
            with self.assertRaises(WorkQueueError):
                complete_issue(
                    "acme/monorepo",
                    custom_cfg,
                    "tok",
                    issue_number=2,
                    branch="cloud/issue-2",
                    summary="bad base",
                    base="",
                    requester=fake_req,
                )


class TestVerifyCommitFailClosed(unittest.TestCase):
    def test_python_api_resolve_and_mark_integrated_fail_closed_without_commit(self) -> None:
        calls: list[str] = []

        class _NeverTouchedTracker:
            def get_issue(self, issue_id: str):
                calls.append(f"get:{issue_id}")
                return {"number": 1, "state": "open", "labels": []}

            def update_issue(self, issue_id: str, **kwargs):
                calls.append(f"update:{issue_id}")
                return {}

            def add_comment(self, issue_id: str, body: str):
                calls.append(f"comment:{issue_id}")
                return {}

            def list_open_issues(self):
                calls.append("list")
                return []

        tr = _NeverTouchedTracker()
        for bad_commit in (None, "", "   ", "--all"):
            with self.assertRaises(ValueError):
                resolve_issues(
                    "acme/sample-service",
                    "tok",
                    issue_numbers=[1],
                    commit=bad_commit,
                    verify_on_main=True,
                    tracker=tr,
                )
            with self.assertRaises(ValueError):
                mark_integrated(
                    "acme/sample-service",
                    "tok",
                    issue_numbers=[1],
                    branch="integrate/train",
                    commit=bad_commit,
                    verify_on_branch=True,
                    tracker=tr,
                )
        self.assertEqual(calls, [])

    def test_cli_resolve_and_mark_integrated_fail_closed_without_commit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "queue": {
                            "tracker_backend": "local",
                            "local_queue_relpath": ".agents/local_queue.jsonl",
                            "area_labels": {"area:api": ["backend/app/**"]},
                        },
                    }
                ),
                encoding="utf-8",
            )
            tr = LocalJsonlTrackerBackend(root, ".agents/local_queue.jsonl")
            tr.create_issue(title="Train slice", body="b", labels=["pr-open:cloud", "area:api"])

            rc_mi, err_mi = _run_queue_cli(
                [
                    "--repo-dir",
                    str(root),
                    "mark-integrated",
                    "LOCAL-1",
                    "--branch",
                    "integrate/train",
                    "--verify-on-branch",
                ]
            )
            self.assertEqual(rc_mi, 1)
            self.assertIn("--commit", err_mi["error"])

            rc_res, err_res = _run_queue_cli(
                [
                    "--repo-dir",
                    str(root),
                    "resolve",
                    "LOCAL-1",
                    "--verify-on-main",
                ]
            )
            self.assertEqual(rc_res, 1)
            self.assertIn("--commit", err_res["error"])

            untouched = tr.get_issue("LOCAL-1")
            self.assertEqual(untouched["state"], "open")
            self.assertNotIn("integrated:train", [lbl["name"] for lbl in untouched["labels"]])
            self.assertEqual(untouched["comments"], [])


def _setup_spec_first_repo(root: Path) -> None:
    """Create a real local Git repo with `origin/main` having provisional specs and a local-only branch spec."""
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    (root / "spec" / "architecture").mkdir(parents=True)
    (root / "spec" / "capabilities").mkdir(parents=True)
    (root / "spec" / "decisions").mkdir(parents=True)
    (root / "spec" / "contracts").mkdir(parents=True)
    (root / "spec" / "hazards").mkdir(parents=True)

    (root / "spec" / "architecture" / "system_graph.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "nodes": [
                    {
                        "id": "core_router",
                        "name": "Core Router",
                        "tier": "core",
                        "purpose": "Profile A core routing",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-001"],
                        "module_globs": ["src/router.py", "src/core/**"],
                    },
                    {
                        "id": "eval_harness",
                        "name": "Eval Harness",
                        "tier": "eval",
                        "purpose": "Profile A exempt eval harness",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": [],
                        "module_globs": ["src/eval/**"],
                    },
                    {
                        "id": "monorepo_api",
                        "name": "Monorepo API",
                        "tier": "service",
                        "purpose": "Profile B backend API",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": [],
                        "module_globs": ["backend/app/**"],
                    },
                    {
                        "id": "monorepo_ui",
                        "name": "Monorepo UI",
                        "tier": "interface",
                        "purpose": "Profile B frontend UI",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": [],
                        "module_globs": ["frontend/**"],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    (root / "spec" / "capabilities" / "CAP-001.md").write_text(
        "---\nid: CAP-001\ntitle: Provisional Routing Spec\nstatus: provisional\n---\n\nBody\n",
        encoding="utf-8",
    )
    (root / "spec" / "decisions" / "DEC-001.md").write_text(
        "---\nid: DEC-001\ntitle: Provisional ADR\nstatus: provisional\n---\n\nBody\n",
        encoding="utf-8",
    )
    (root / "spec" / "contracts" / "CONTRACT-001-wire-safety.md").write_text(
        "# CONTRACT-001 — Wire Safety\n",
        encoding="utf-8",
    )
    (root / "spec" / "hazards" / "HAZ-001.md").write_text(
        "---\nid: HAZ-001\ntitle: Open Hazard\nseverity: medium\nstatus: open\n---\n\nBody\n",
        encoding="utf-8",
    )

    for argv in (
        ["git", "init", "-b", "main"],
        ["git", "add", "."],
        ["git", "-c", "user.name=Test", "-c", "user.email=t@example.com", "commit", "-m", "land provisional specs"],
        ["git", "update-ref", "refs/remotes/origin/main", "HEAD"],
        ["git", "checkout", "-b", "feat/local-unmerged-spec"],
    ):
        subprocess.run(argv, cwd=root, check=True, capture_output=True, text=True, env=env, timeout=15.0)

    # Create CAP-999 ONLY on local feature branch (NOT on origin/main!)
    (root / "spec" / "capabilities" / "CAP-999.md").write_text(
        "---\nid: CAP-999\ntitle: Unmerged Local Spec\nstatus: provisional\n---\n\nBody\n",
        encoding="utf-8",
    )
    for argv in (
        ["git", "add", "spec/capabilities/CAP-999.md"],
        ["git", "-c", "user.name=Test", "-c", "user.email=t@example.com", "commit", "-m", "local-only CAP-999"],
    ):
        subprocess.run(argv, cwd=root, check=True, capture_output=True, text=True, env=env, timeout=15.0)


class TestSpecFirstQueueEnforcement(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._td = tempfile.TemporaryDirectory()
        cls.repo_root = Path(cls._td.name).resolve()
        _setup_spec_first_repo(cls.repo_root)
        cls.single_cfg = load_config(
            REPO_ROOT,
            config_path=REPO_ROOT / "examples" / "single-package" / "rule0.json",
        )
        cls.mono_cfg = load_config(
            REPO_ROOT,
            config_path=REPO_ROOT / "examples" / "monorepo" / "rule0.json",
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._td.cleanup()

    def test_iterative_mode_is_noop_even_without_spec_ref(self) -> None:
        tr = LocalJsonlTrackerBackend(self.repo_root, ".agents/iter_queue.jsonl")
        created = create_issue(
            "local",
            self.single_cfg,
            "",
            title="Add new core route",
            body="Implement route without Spec-Ref",
            mode="greenlit-cloud",
            files=["src/router.py"],
            repo_dir=self.repo_root,
            tracker=tr,
        )
        q = list_queue("local", self.single_cfg, "", repo_dir=self.repo_root, tracker=tr)
        self.assertEqual([x["id"] for x in q["claimable_now"]], [created["id"]])
        claimed = claim_issue(
            "local",
            self.single_cfg,
            "",
            issue_number=created["id"],
            branch="feat/route",
            repo_dir=self.repo_root,
            tracker=tr,
        )
        self.assertEqual(claimed["claimed_label"], "in-progress:cloud")

    def test_spec_first_blocks_missing_malformed_or_unlanded_spec_ref_on_claim_list_and_create(self) -> None:
        tr = LocalJsonlTrackerBackend(self.repo_root, ".agents/sf_block_queue.jsonl")
        # Seed issues directly in tracker:
        # LOCAL-1: missing Spec-Ref (Profile A target file)
        tr.create_issue(
            title="feat(core): new routing table",
            body="## Target Files\n- `src/router.py`\n",
            labels=["enhancement", "greenlit:cloud", "area:routing"],
        )
        # LOCAL-2: Spec-Ref CAP-999 exists ONLY on local branch feat/local-unmerged-spec, NOT on origin/main
        tr.create_issue(
            title="feat(core): local-only spec",
            body="Spec-Ref: CAP-999\n\n## Target Files\n- `src/core/engine.py`\n",
            labels=["greenlit:cloud", "area:core"],
        )
        # LOCAL-3: area:* mapping without ## Target Files (Profile B backend/app/** -> service tier)
        tr.create_issue(
            title="Add billing endpoint",
            body="Spec-Ref: TBD\n",
            labels=["greenlit:cloud", "area:api"],
        )

        # claim_issue fails closed on missing Spec-Ref with zero label/comment mutations
        with self.assertRaises(WorkQueueError) as ctx_missing:
            claim_issue(
                "local",
                self.single_cfg,
                "",
                issue_number="LOCAL-1",
                branch="feat/1",
                repo_dir=self.repo_root,
                default_branch="main",
                workflow_mode="spec_first",
                spec_first_tiers=("core", "service"),
                tracker=tr,
            )
        self.assertIn("[SpecFirstMissingRef]", str(ctx_missing.exception))
        self.assertNotIn("in-progress:cloud", [l["name"] for l in tr.get_issue("LOCAL-1")["labels"]])
        self.assertEqual(tr.get_issue("LOCAL-1")["comments"], [])

        # claim_issue fails closed when Spec-Ref CAP-999 is not yet on origin/main
        with self.assertRaises(WorkQueueError) as ctx_unlanded:
            claim_issue(
                "local",
                self.single_cfg,
                "",
                issue_number="LOCAL-2",
                branch="feat/2",
                repo_dir=self.repo_root,
                default_branch="main",
                workflow_mode="spec_first",
                spec_first_tiers=("core", "service"),
                tracker=tr,
            )
        self.assertIn("[SpecFirstMissingRef]", str(ctx_unlanded.exception))
        self.assertIn("CAP-999", str(ctx_unlanded.exception))
        self.assertIn("origin/main", str(ctx_unlanded.exception))

        # Profile B area:api issue with malformed Spec-Ref: TBD fails closed
        with self.assertRaises(WorkQueueError) as ctx_malformed:
            claim_issue(
                "local",
                self.mono_cfg,
                "",
                issue_number="LOCAL-3",
                branch="feat/3",
                repo_dir=self.repo_root,
                default_branch="main",
                workflow_mode="spec_first",
                spec_first_tiers=("core", "service"),
                tracker=tr,
            )
        self.assertIn("[SpecFirstMissingRef]", str(ctx_malformed.exception))
        self.assertIn("TBD", str(ctx_malformed.exception))

        # list_queue excludes blocked spec_first issues from claimable_now and records spec_first_missing_ref
        q = list_queue(
            "local",
            self.single_cfg,
            "",
            repo_dir=self.repo_root,
            default_branch="main",
            workflow_mode="spec_first",
            spec_first_tiers=("core",),
            tracker=tr,
        )
        self.assertEqual(q["claimable_now"], [])
        self.assertEqual(q["blocking_conflicts"]["LOCAL-1"][0]["reason"], "spec_first_missing_ref")
        self.assertEqual(q["blocking_conflicts"]["LOCAL-2"][0]["reason"], "spec_first_missing_ref")

        # create_issue in greenlit mode fails closed without valid Spec-Ref, while needs-design-and-approval succeeds
        with self.assertRaises(WorkQueueError) as ctx_create:
            create_issue(
                "local",
                self.single_cfg,
                "",
                title="Greenlight without spec",
                body="No spec yet",
                mode="greenlit-cloud",
                files=["src/core/new_mod.py"],
                repo_dir=self.repo_root,
                default_branch="main",
                workflow_mode="spec_first",
                spec_first_tiers=("core",),
                tracker=tr,
            )
        self.assertIn("[SpecFirstMissingRef]", str(ctx_create.exception))

        design_issue = create_issue(
            "local",
            self.single_cfg,
            "",
            title="Design CAP-010 first",
            body="Draft provisional capability spec",
            mode="needs-design-and-approval",
            files=["src/core/new_mod.py"],
            repo_dir=self.repo_root,
            default_branch="main",
            workflow_mode="spec_first",
            spec_first_tiers=("core",),
            tracker=tr,
        )
        self.assertEqual(design_issue["id"], "LOCAL-4")

    def test_spec_first_allows_provisional_specs_on_origin_and_exempt_tiers(self) -> None:
        tr = LocalJsonlTrackerBackend(self.repo_root, ".agents/sf_allow_queue.jsonl")

        # Pre-existing provisional CAP-001, DEC-001, CONTRACT-001 (prefix), and open HAZ-001 on origin/main pass!
        i_cap = create_issue(
            "local",
            self.single_cfg,
            "",
            title="Implement provisional CAP-001",
            body="- **Spec-Ref:** `CAP-001`, `DEC-001`\n",
            mode="greenlit-cloud",
            files=["src/router.py"],
            repo_dir=self.repo_root,
            default_branch="main",
            workflow_mode="spec_first",
            spec_first_tiers=("core", "service"),
            tracker=tr,
        )
        i_contract_haz = create_issue(
            "local",
            self.mono_cfg,
            "",
            title="Enforce wire contract & hazard mitigation",
            body="Spec-Ref: CONTRACT-001\nSpec-Ref: HAZ-001\n",
            mode="greenlit-cloud",
            files=["backend/app/wire.py"],
            repo_dir=self.repo_root,
            default_branch="main",
            workflow_mode="spec_first",
            spec_first_tiers=("core", "service"),
            tracker=tr,
        )
        # Exempt tier ("eval" not in ("core", "service")) passes without Spec-Ref
        i_exempt_tier = create_issue(
            "local",
            self.single_cfg,
            "",
            title="Add eval benchmark",
            body="Exploratory eval metric",
            mode="greenlit-cloud",
            files=["src/eval/bench.py"],
            repo_dir=self.repo_root,
            default_branch="main",
            workflow_mode="spec_first",
            spec_first_tiers=("core", "service"),
            tracker=tr,
        )
        # Exempt Profile B area:frontend ("interface" tier not in ("core", "service")) passes without Spec-Ref
        i_exempt_area = create_issue(
            "local",
            self.mono_cfg,
            "",
            title="Polish frontend layout",
            body="UI tweak",
            mode="greenlit-cloud",
            areas=["area:frontend"],
            repo_dir=self.repo_root,
            default_branch="main",
            workflow_mode="spec_first",
            spec_first_tiers=("core", "service"),
            tracker=tr,
        )
        # Unmapped source path under scan_dirs fails closed by default (DEC-015), and passes when explicitly ignored
        with self.assertRaises(WorkQueueError) as ctx_unmapped_research:
            create_issue(
                "local",
                self.single_cfg,
                "",
                title="Run offline ablation script",
                body="Research exploration",
                mode="greenlit-cloud",
                files=["scripts/research_ablation.py"],
                repo_dir=self.repo_root,
                default_branch="main",
                workflow_mode="spec_first",
                spec_first_tiers=(),
                tracker=tr,
            )
        self.assertIn("[SpecFirstMissingRef]", str(ctx_unmapped_research.exception))

        single_cfg_ignore_scripts = dataclasses.replace(
            self.single_cfg,
            spec=dataclasses.replace(
                self.single_cfg.spec,
                module_coverage_ignore_globs=("**/__init__.py", "scripts/**"),
            ),
        )
        i_research = create_issue(
            "local",
            single_cfg_ignore_scripts,
            "",
            title="Run offline ablation script",
            body="Research exploration",
            mode="greenlit-cloud",
            files=["scripts/research_ablation.py"],
            repo_dir=self.repo_root,
            default_branch="main",
            workflow_mode="spec_first",
            spec_first_tiers=(),
            tracker=tr,
        )

        # When spec_first_tiers is empty (), "eval" node IS governed and requires Spec-Ref
        err_all_tiers = validate_spec_first_issue_ref(
            tr.get_issue(i_exempt_tier["id"]),
            repo_root=self.repo_root,
            cfg=self.single_cfg,
            default_branch="main",
            workflow_mode="spec_first",
            spec_first_tiers=(),
        )
        self.assertIsNotNone(err_all_tiers)
        self.assertIn("[SpecFirstMissingRef]", str(err_all_tiers))

        # Verify getattr(cfg.spec, "workflow_mode" / "spec_first_tiers") seamless integration without explicit kwargs
        spec_fields = dataclasses.asdict(self.single_cfg.spec)
        spec_fields["workflow_mode"] = "spec_first"
        spec_fields["spec_first_tiers"] = ("core", "service")
        cfg_with_spec_first = dataclasses.replace(self.single_cfg, spec=types.SimpleNamespace(**spec_fields))
        spec_fields_ignore_scripts = dict(spec_fields, module_coverage_ignore_globs=("**/__init__.py", "scripts/**"))
        cfg_with_spec_first_ignore_scripts = dataclasses.replace(
            self.single_cfg,
            spec=types.SimpleNamespace(**spec_fields_ignore_scripts),
        )

        for issue_id, cfg_obj, br_name in (
            (i_cap["id"], cfg_with_spec_first, "feat/cap1"),
            (i_contract_haz["id"], self.mono_cfg, "feat/wire"),
            (i_exempt_tier["id"], cfg_with_spec_first, "feat/eval"),
            (i_exempt_area["id"], self.mono_cfg, "feat/ui"),
            (i_research["id"], cfg_with_spec_first_ignore_scripts, "feat/research"),
        ):
            kw = (
                {"workflow_mode": "spec_first", "spec_first_tiers": ("core", "service")}
                if cfg_obj is self.mono_cfg
                else {}
            )
            claimed = claim_issue(
                "local",
                cfg_obj,
                "",
                issue_number=issue_id,
                branch=br_name,
                repo_dir=self.repo_root,
                default_branch="main",
                tracker=tr,
                **kw,
            )
            self.assertEqual(claimed["claimed_label"], "in-progress:cloud")


if __name__ == "__main__":
    unittest.main()
