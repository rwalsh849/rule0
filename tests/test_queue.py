"""Unit tests for rule0.queue locking, area inference, and GitHub API workflows."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest

from rule0.config import load_config
from rule0.queue import (
    WorkQueueError,
    claim_issue,
    complete_issue,
    detect_active_conflicts,
    extract_issue_target_files,
    infer_area_labels_from_paths,
    list_queue,
    main as queue_main,
    probe_host_resources,
    resolve_tracker,
    targets_overlap,
)
from rule0.tracker import LocalJsonlTrackerBackend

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


if __name__ == "__main__":
    unittest.main()
