"""Dual-profile unit tests for the `DEC-015` 2-stage `spec_first` queue funnel and `guard.py` diff backstop.

Pure Python standard library (`unittest.TestCase` only; zero third-party dependencies).
"""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import dataclasses
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from rule0.config import ProjectConfig, load_config
from rule0.guard import audit_diff_rule0_invariants, main as guard_main
from rule0.queue import (
    IN_PROGRESS_SPEC_LABEL,
    WorkQueueError,
    claim_issue,
    claim_spec_issue,
    list_needs_spec,
    list_queue,
    main as queue_main,
    validate_spec_first_issue_ref,
)
from rule0.tracker import LocalJsonlTrackerBackend
from tests._sdid_test_helper import ensure_sdid_plugin_registered

if not ensure_sdid_plugin_registered():
    raise unittest.SkipTest("Optional companion `sdid` package (https://github.com/rwalsh849/rule0-sdid) not installed")

from sdid._spec_pr_backstop import audit_spec_first_pr_backstop, resolve_spec_first_diff_base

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


def _run_queue_cli(argv: list[str]) -> tuple[int, dict]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        rc = queue_main(argv)
    raw = out_buf.getvalue().strip() if rc == 0 else err_buf.getvalue().strip()
    return rc, (json.loads(raw) if raw else {})


def _init_queue_spec_first_repo(root: Path) -> None:
    for rel in (
        ".agents",
        "spec/architecture",
        "spec/capabilities",
        "spec/decisions",
        "spec/contracts",
        "spec/hazards",
    ):
        (root / rel).mkdir(parents=True, exist_ok=True)

    (root / "spec/architecture/system_graph.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "nodes": [
                    {
                        "id": "core_router",
                        "name": "Core Router",
                        "tier": "core",
                        "purpose": "Profile A core routing.",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-001"],
                        "module_globs": ["src/router.py", "src/core/**"],
                    },
                    {
                        "id": "eval_harness",
                        "name": "Eval Harness",
                        "tier": "eval",
                        "purpose": "Profile A exempt eval tier.",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": [],
                        "module_globs": ["src/eval/**"],
                    },
                    {
                        "id": "monorepo_api",
                        "name": "Monorepo API",
                        "tier": "service",
                        "purpose": "Profile B backend API.",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-001"],
                        "module_globs": ["backend/app/**"],
                    },
                    {
                        "id": "monorepo_ui",
                        "name": "Monorepo UI",
                        "tier": "interface",
                        "purpose": "Profile B frontend UI.",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": [],
                        "module_globs": ["frontend/legacy/**"],
                    },
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (root / "spec/capabilities/CAP-001.md").write_text(
        "---\nid: CAP-001\ntitle: Core Routing\nstatus: provisional\n---\n\nBody\n",
        encoding="utf-8",
    )
    (root / "spec/decisions/DEC-001.md").write_text(
        "---\nid: DEC-001\ntitle: Baseline Provisional ADR\nstatus: provisional\n---\n\nBody\n",
        encoding="utf-8",
    )
    _git(root, "init", "-b", "main")
    _git(root, "add", ".")
    _git(root, "-c", "user.name=Test", "-c", "user.email=t@example.com", "commit", "-m", "chore: seed baseline specs")
    _git(root, "update-ref", "refs/remotes/origin/main", "HEAD")


def _write_cli_rule0_json(
    root: Path,
    *,
    scan_dirs: list[str],
    strict_src_dirs: list[str],
    area_labels: dict[str, list[str]],
    queue_relpath: str,
    source_extensions: list[str],
    spec_first_tiers: list[str],
) -> ProjectConfig:
    cfg_path = root / ".agents" / "rule0.json"
    cfg_path.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "rule0": {
                    "scan_dirs": scan_dirs,
                    "strict_src_dirs": strict_src_dirs,
                },
                "queue": {
                    "tracker_backend": "local",
                    "local_queue_relpath": queue_relpath,
                    "area_labels": area_labels,
                },
                "worktree": {
                    "default_branch": "main",
                },
                "spec": {
                    "spec_dir": "spec",
                    "workflow_mode": "spec_first",
                    "spec_first_tiers": spec_first_tiers,
                    "source_extensions": source_extensions,
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return load_config(root, config_path=cfg_path)


class TestQueueSpecFirstFunnel(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._td = tempfile.TemporaryDirectory()
        cls.repo_root = Path(cls._td.name).resolve()
        _init_queue_spec_first_repo(cls.repo_root)
        base_single = load_config(REPO_ROOT, config_path=REPO_ROOT / "examples/single-package/rule0.json")
        base_mono = load_config(REPO_ROOT, config_path=REPO_ROOT / "examples/monorepo/rule0.json")
        cls.profile_a_cfg = dataclasses.replace(
            base_single,
            worktree=dataclasses.replace(base_single.worktree, default_branch="main"),
            spec=dataclasses.replace(
                base_single.spec,
                workflow_mode="spec_first",
                spec_first_tiers=("core", "service"),
                source_extensions=(".py",),
            ),
        )
        cls.profile_b_cfg = dataclasses.replace(
            base_mono,
            worktree=dataclasses.replace(base_mono.worktree, default_branch="main"),
            spec=dataclasses.replace(
                base_mono.spec,
                workflow_mode="spec_first",
                spec_first_tiers=("core", "service"),
                source_extensions=(".py", ".ts"),
            ),
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._td.cleanup()

    def test_unmapped_code_targets_fail_closed_while_pure_markdown_and_exempt_paths_pass(self) -> None:
        # Profile A: unmapped brand-new .py under strict_src_dirs, scan_dirs, or adapter path fails closed
        for unmapped_code in ("src/new_feature.py", "scripts/new_helper.py", "adapters/antigravity/quota_audit.py"):
            err = validate_spec_first_issue_ref(
                {
                    "title": f"feat: add {unmapped_code}",
                    "body": f"## Target Files\n- `{unmapped_code}`\n",
                    "labels": ["enhancement", "greenlit:cloud"],
                },
                repo_root=self.repo_root,
                cfg=self.profile_a_cfg,
            )
            self.assertIsNotNone(err, unmapped_code)
            self.assertIn("[SpecFirstMissingRef]", str(err))

        # Profile A: pure .md docs/skills/standards, ignored __init__.py, and tests/ remain zero-ceremony exempt
        for exempt_path in (
            "docs/GUIDE.md",
            "skills/foo/SKILL.md",
            "standards/WORK_QUEUE_AND_TRAIN.md",
            "README.md",
            "src/__init__.py",
            "tests/test_new_feature.py",
            "src/eval/bench.py",
        ):
            self.assertIsNone(
                validate_spec_first_issue_ref(
                    {
                        "title": f"feat: update {exempt_path}",
                        "body": f"## Target Files\n- `{exempt_path}`\n",
                        "labels": ["enhancement", "greenlit:cloud"],
                    },
                    repo_root=self.repo_root,
                    cfg=self.profile_a_cfg,
                ),
                exempt_path,
            )

        # Mixed .md + unmapped .py fails closed
        mixed_err = validate_spec_first_issue_ref(
            {
                "title": "feat: docs plus code",
                "body": "## Target Files\n- `docs/GUIDE.md`\n- `src/new_feature.py`\n",
                "labels": ["enhancement", "greenlit:cloud"],
            },
            repo_root=self.repo_root,
            cfg=self.profile_a_cfg,
        )
        self.assertIn("[SpecFirstMissingRef]", str(mixed_err))

        # Profile B: unmapped TypeScript file `frontend/src/widget.ts` (.ts in source_extensions) fails closed
        ts_err = validate_spec_first_issue_ref(
            {
                "title": "feat(ui): add widget",
                "body": "## Target Files\n- `frontend/src/widget.ts`\n",
                "labels": ["enhancement", "greenlit:cloud"],
            },
            repo_root=self.repo_root,
            cfg=self.profile_b_cfg,
        )
        self.assertIn("[SpecFirstMissingRef]", str(ts_err))

        # Profile B: unmapped area:pipeline (`backend/pipeline/**` under scan_dirs) fails closed when Target Files absent
        area_err = validate_spec_first_issue_ref(
            {
                "title": "feat(pipeline): add ingestion worker",
                "body": "Plain external feature brief without Target Files",
                "labels": ["enhancement", "greenlit:cloud", "area:pipeline"],
            },
            repo_root=self.repo_root,
            cfg=self.profile_b_cfg,
        )
        self.assertIn("[SpecFirstMissingRef]", str(area_err))

        # Profile B: mapped exempt tier (`frontend/legacy/view.ts` -> interface tier) & pure .md remain exempt
        for exempt_b in ("frontend/legacy/view.ts", "docs/MONOREPO_GUIDE.md", "skills/deploy/SKILL.md"):
            self.assertIsNone(
                validate_spec_first_issue_ref(
                    {
                        "title": f"feat: {exempt_b}",
                        "body": f"## Target Files\n- `{exempt_b}`\n",
                        "labels": ["enhancement", "greenlit:cloud"],
                    },
                    repo_root=self.repo_root,
                    cfg=self.profile_b_cfg,
                ),
                exempt_b,
            )

    def test_list_dispatch_plan_and_list_needs_spec_isolate_sole_spec_blockers(self) -> None:
        q_rel = ".agents/funnel_surfacing.jsonl"
        cfg = _write_cli_rule0_json(
            self.repo_root,
            scan_dirs=["backend/app", "backend/pipeline", "scripts"],
            strict_src_dirs=["backend/app"],
            area_labels={"area:api": ["backend/app/**"], "area:frontend": ["frontend/**"]},
            queue_relpath=q_rel,
            source_extensions=[".py", ".ts"],
            spec_first_tiers=["core", "service"],
        )
        tr = LocalJsonlTrackerBackend(self.repo_root, q_rel)
        # LOCAL-1: pure .md doc issue -> immediately claimable_now!
        i_doc = tr.create_issue(
            title="feat(docs): document rollout guide",
            body="## Target Files\n- `docs/GUIDE.md`\n- `skills/foo/SKILL.md`\n",
            labels=["enhancement", "greenlit:cloud"],
        )
        # LOCAL-2: unmapped new .ts source file without Spec-Ref -> needs_spec!
        i_ts = tr.create_issue(
            title="feat(ui): new dashboard widget",
            body="## Target Files\n- `frontend/src/widget.ts`\n",
            labels=["enhancement", "greenlit:cloud"],
        )
        # LOCAL-3: plain external issue (no greenlit:* label yet) targeting backend/app/new_ep.py -> needs_spec!
        i_ext = tr.create_issue(
            title="feat(api): external problem brief without Spec-Ref",
            body="## Target Files\n- `backend/app/new_ep.py`\n",
            labels=["enhancement", "priority:high"],
        )
        # LOCAL-4: missing Spec-Ref BUT carries `blocked` label -> stays strictly out of needs_spec!
        tr.create_issue(
            title="feat(api): hard-blocked feature",
            body="## Target Files\n- `backend/app/blocked_ep.py`\n",
            labels=["enhancement", "greenlit:cloud", "blocked"],
        )
        # LOCAL-5: missing Spec-Ref AND gated by open `blocked_by` LOCAL-1 -> stays strictly out of needs_spec!
        i_dag = tr.create_issue(
            title="feat(api): DAG-gated feature",
            body="## Target Files\n- `backend/app/dag_ep.py`\n",
            labels=["enhancement", "greenlit:cloud"],
            blocked_by=[i_doc["id"]],
        )

        q = list_queue("local", cfg, "", repo_dir=self.repo_root, tracker=tr)
        self.assertEqual([x["id"] for x in q["claimable_now"]], [i_doc["id"]])
        # priority:high sorts LOCAL-3 ahead of LOCAL-2 in needs_spec
        self.assertEqual([x["id"] for x in q["needs_spec"]], [i_ext["id"], i_ts["id"]])
        self.assertEqual(q["needs_spec_count"], 2)
        conflict_reasons = {c["reason"] for c in q["blocking_conflicts"][i_dag["id"]]}
        self.assertEqual(conflict_reasons, {"blocked_by_open_issue", "spec_first_missing_ref"})

        lns = list_needs_spec("local", cfg, "", repo_dir=self.repo_root, tracker=tr)
        self.assertEqual([x["id"] for x in lns["needs_spec"]], [i_ext["id"], i_ts["id"]])

        rc_lns, cli_lns = _run_queue_cli(["--repo-dir", str(self.repo_root), "list-needs-spec"])
        self.assertEqual(rc_lns, 0)
        self.assertEqual([x["id"] for x in cli_lns["needs_spec"]], [i_ext["id"], i_ts["id"]])

        rc_dp, cli_dp = _run_queue_cli(["--repo-dir", str(self.repo_root), "dispatch-plan"])
        self.assertEqual(rc_dp, 0)
        self.assertEqual([x["id"] for x in cli_dp["needs_spec"]], [i_ext["id"], i_ts["id"]])
        self.assertEqual([x["id"] for x in cli_dp["queue"]["claimable_now"]], [i_doc["id"]])

        # Pure .md issue is immediately claimable in Stage 2 without any ADR
        claimed_doc = claim_issue(
            "local",
            cfg,
            "",
            issue_number=i_doc["id"],
            branch="docs/guide",
            repo_dir=self.repo_root,
            tracker=tr,
        )
        self.assertEqual(claimed_doc["claimed_label"], "in-progress:cloud")

    def test_two_stage_claim_spec_to_ready_promotion_lifecycle(self) -> None:
        q_rel = ".agents/two_stage_lifecycle.jsonl"
        cfg = _write_cli_rule0_json(
            self.repo_root,
            scan_dirs=["src", "scripts"],
            strict_src_dirs=["src"],
            area_labels={"area:core": ["src/core/**"]},
            queue_relpath=q_rel,
            source_extensions=[".py"],
            spec_first_tiers=["core", "service"],
        )
        tr = LocalJsonlTrackerBackend(self.repo_root, q_rel)
        # LOCAL-1: unmapped brand-new Profile A source file without Spec-Ref
        i_unmapped = tr.create_issue(
            title="feat: add new telemetry collector",
            body="## Target Files\n- `src/new_feature.py`\n",
            labels=["enhancement"],
        )
        # LOCAL-2: governed core file with placeholder Spec-Ref: TBD
        i_tbd = tr.create_issue(
            title="feat(core): add batch scheduler",
            body="Spec-Ref: TBD\n\n## Target Files\n- `src/core/scheduler.py`\n",
            labels=["enhancement", "greenlit:cloud", "area:core"],
        )
        # LOCAL-3: already has landed Spec-Ref: DEC-001 on origin/main
        i_already_ready = tr.create_issue(
            title="feat(core): extend DEC-001 router",
            body="Spec-Ref: DEC-001\n\n## Target Files\n- `src/router.py`\n",
            labels=["enhancement", "greenlit:cloud"],
        )

        # Regular Stage-2 claim rejects needs_spec issue fail-closed, and rejects --spec-ref on --stage impl
        rc_premature, err_premature = _run_queue_cli(
            ["--repo-dir", str(self.repo_root), "claim", i_unmapped["id"], "--branch", "feat/sneaky"]
        )
        self.assertEqual(rc_premature, 1)
        self.assertIn("not labeled greenlit", err_premature["error"])

        rc_premature2, err_premature2 = _run_queue_cli(
            ["--repo-dir", str(self.repo_root), "claim", i_tbd["id"], "--branch", "feat/sneaky2"]
        )
        self.assertEqual(rc_premature2, 1)
        self.assertIn("[SpecFirstMissingRef]", err_premature2["error"])

        with self.assertRaises(WorkQueueError):
            claim_issue(
                "local",
                cfg,
                "",
                issue_number=i_tbd["id"],
                branch="feat/bad-flag",
                stage="impl",
                spec_ref="DEC-002",
                repo_dir=self.repo_root,
                tracker=tr,
            )

        # Stage-1 claim-spec rejects already-spec'd ready issue and malformed --spec-ref fail-closed
        with self.assertRaises(WorkQueueError) as ctx_ready_reject:
            claim_spec_issue(
                "local",
                cfg,
                "",
                issue_number=i_already_ready["id"],
                spec_ref="DEC-001",
                repo_dir=self.repo_root,
                tracker=tr,
            )
        self.assertIn("not in 'needs_spec'", str(ctx_ready_reject.exception))

        rc_bad_ref, err_bad_ref = _run_queue_cli(
            ["--repo-dir", str(self.repo_root), "claim-spec", i_unmapped["id"], "--spec-ref", "INVALID-REF"]
        )
        self.assertEqual(rc_bad_ref, 1)
        self.assertIn("[SpecFirstMissingRef]", err_bad_ref["error"])

        # Stage-1 claim-spec (and `claim --stage spec --spec-ref`) succeeds on needs_spec issues!
        rc_cs1, out_cs1 = _run_queue_cli(
            ["--repo-dir", str(self.repo_root), "claim-spec", i_unmapped["id"], "--spec-ref", "DEC-002"]
        )
        self.assertEqual(rc_cs1, 0, out_cs1)
        self.assertEqual(out_cs1["claimed_label"], IN_PROGRESS_SPEC_LABEL)
        self.assertEqual(out_cs1["spec_ref"], "DEC-002")
        self.assertIn("Spec-Ref: DEC-002", tr.get_issue(i_unmapped["id"])["body"])

        rc_cs2, out_cs2 = _run_queue_cli(
            [
                "--repo-dir",
                str(self.repo_root),
                "claim",
                i_tbd["id"],
                "--stage",
                "spec",
                "--branch",
                "spec/dec-003",
                "--spec-ref",
                "DEC-003",
            ]
        )
        self.assertEqual(rc_cs2, 0, out_cs2)
        self.assertEqual(out_cs2["claimed_label"], IN_PROGRESS_SPEC_LABEL)
        self.assertIn("Spec-Ref: DEC-003", tr.get_issue(i_tbd["id"])["body"])
        self.assertNotIn("TBD", tr.get_issue(i_tbd["id"])["body"])

        # Duplicate claim-spec and premature Stage-2 claim BOTH fail closed before DEC-002/003 land on origin/main
        with self.assertRaises(WorkQueueError):
            claim_spec_issue("local", cfg, "", issue_number=i_unmapped["id"], repo_dir=self.repo_root, tracker=tr)
        with self.assertRaises(WorkQueueError) as ctx_still_unlanded:
            claim_issue(
                "local",
                cfg,
                "",
                issue_number=i_unmapped["id"],
                branch="feat/too-early",
                repo_dir=self.repo_root,
                tracker=tr,
            )
        self.assertIn("[SpecFirstMissingRef]", str(ctx_still_unlanded.exception))
        self.assertEqual(list_needs_spec("local", cfg, "", repo_dir=self.repo_root, tracker=tr)["needs_spec"], [])

        # Land provisional DEC-002.md and DEC-003.md onto origin/main!
        for dec_id in ("DEC-002", "DEC-003"):
            (self.repo_root / "spec/decisions" / f"{dec_id}.md").write_text(
                f"---\nid: {dec_id}\ntitle: Provisional {dec_id}\nstatus: provisional\n---\n\nBody\n",
                encoding="utf-8",
            )
        _git(self.repo_root, "add", "spec/decisions/DEC-002.md", "spec/decisions/DEC-003.md")
        _git(self.repo_root, "-c", "user.name=Test", "-c", "user.email=t@example.com", "commit", "-m", "docs(spec): land DEC-002 and DEC-003")
        _git(self.repo_root, "update-ref", "refs/remotes/origin/main", "HEAD")

        # Both issues automatically promote into claimable_now (`ready`) and Stage-2 claim succeeds!
        q_after = list_queue("local", cfg, "", repo_dir=self.repo_root, tracker=tr)
        self.assertEqual(
            [x["id"] for x in q_after["claimable_now"]],
            [i_unmapped["id"], i_tbd["id"], i_already_ready["id"]],
        )
        self.assertEqual(q_after["needs_spec"], [])

        rc_impl, out_impl = _run_queue_cli(
            ["--repo-dir", str(self.repo_root), "claim", i_unmapped["id"], "--branch", "feat/implement-dec-002"]
        )
        self.assertEqual(rc_impl, 0, out_impl)
        self.assertEqual(out_impl["claimed_label"], "in-progress:cloud")
        self.assertNotIn(IN_PROGRESS_SPEC_LABEL, out_impl["labels"])


def _seed_guard_backstop_repo(
    root: Path,
    *,
    scan_dirs: list[str],
    strict_src_dirs: list[str],
    code_glob: str,
    seed_code_rel: str,
    source_extensions: list[str],
) -> None:
    for rel in (
        ".agents",
        "spec/architecture",
        "spec/schemas",
        "spec/capabilities",
        "spec/decisions",
        "spec/contracts",
        "docs",
    ):
        (root / rel).mkdir(parents=True, exist_ok=True)
    for d in scan_dirs:
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / seed_code_rel).parent.mkdir(parents=True, exist_ok=True)
    (root / seed_code_rel).write_text("def handle_request(x: int) -> int:\n    return x + 1\n", encoding="utf-8")

    (root / ".agents/rule0.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "rule0": {"scan_dirs": scan_dirs, "strict_src_dirs": strict_src_dirs},
                "queue": {"tracker_backend": "local", "local_queue_relpath": ".agents/local_queue.jsonl"},
                "spec": {
                    "spec_dir": "spec",
                    "workflow_mode": "spec_first",
                    "spec_first_tiers": ["core", "service"],
                    "source_extensions": source_extensions,
                    "require_spec_touch_on_new_module": False,
                },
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
                        "id": "svc_kernel",
                        "name": "Service Kernel",
                        "tier": "service",
                        "purpose": "Governed service logic.",
                        "depends_on": [],
                        "forbidden_deps": [],
                        "capabilities": ["CAP-001"],
                        "module_globs": [code_glob],
                    }
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (root / "spec/capabilities/CAP-001.md").write_text(
        "---\nid: CAP-001\ntitle: Service Kernel\nstatus: active\nowner_node: svc_kernel\ntier: service\n"
        "schemas: []\ndecisions: [DEC-001]\ncontracts: []\nsource_issues: [1]\nsource_prs: []\n---\n"
        "## Purpose & Behavior\nService.\n## Fail-Closed Invariants\nFail closed.\n## Abstract Operator Affordances\nCLI.\n",
        encoding="utf-8",
    )
    (root / "spec/decisions/DEC-001.md").write_text(
        "---\nid: DEC-001\ntitle: Baseline ADR\nstatus: provisional\nevidence_refs: [issue:1]\n"
        'reopen_triggers: ["Scope change"]\nanti_specs: []\ncapabilities: [CAP-001]\nsource_issues: [1]\nsource_prs: []\n---\n'
        "## Context & Evidence\nBaseline.\n## Decision\nUse kernel.\n## Anti-Specs (Do Not Rebuild)\nNone.\n",
        encoding="utf-8",
    )
    tr = LocalJsonlTrackerBackend(root, ".agents/local_queue.jsonl")
    tr.create_issue(
        title="feat: add unspecd enhancement",
        body=f"## Target Files\n- `{seed_code_rel}`\n",
        labels=["enhancement", "greenlit:cloud"],
    )
    _git(root, "init", "-b", "main")
    _git(root, "config", "user.name", "Test")
    _git(root, "config", "user.email", "t@example.com")
    _git(root, "add", ".")
    _git(root, "commit", "-m", "chore: baseline repo")


class TestGuardSpecFirstPrBackstop(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._td_a = tempfile.TemporaryDirectory()
        cls.root_a = Path(cls._td_a.name).resolve()
        _seed_guard_backstop_repo(
            cls.root_a,
            scan_dirs=["src", "scripts"],
            strict_src_dirs=["src"],
            code_glob="src/*.py",
            seed_code_rel="src/handler.py",
            source_extensions=[".py"],
        )
        cls._td_b = tempfile.TemporaryDirectory()
        cls.root_b = Path(cls._td_b.name).resolve()
        _seed_guard_backstop_repo(
            cls.root_b,
            scan_dirs=["backend/app", "backend/pipeline", "frontend/src"],
            strict_src_dirs=["backend/app"],
            code_glob="backend/app/*.py",
            seed_code_rel="backend/app/service.py",
            source_extensions=[".py", ".ts"],
        )
        cls._td_train = tempfile.TemporaryDirectory()
        cls.root_train = Path(cls._td_train.name).resolve()
        _seed_guard_backstop_repo(
            cls.root_train,
            scan_dirs=["src", "scripts"],
            strict_src_dirs=["src"],
            code_glob="src/*.py",
            seed_code_rel="src/handler.py",
            source_extensions=[".py"],
        )
        cls.train_main_sha = _git(cls.root_train, "rev-parse", "main").stdout.strip()
        _git(cls.root_train, "update-ref", "refs/remotes/origin/main", "main")
        _git(cls.root_train, "checkout", "-b", "integrate/train", "main")
        cap_text = (cls.root_train / "spec/capabilities/CAP-001.md").read_text(encoding="utf-8")
        (cls.root_train / "spec/capabilities/CAP-001.md").write_text(
            cap_text.replace("decisions: [DEC-001]", "decisions: [DEC-001, DEC-015]"),
            encoding="utf-8",
        )
        (cls.root_train / "spec/decisions/DEC-015.md").write_text(
            "---\nid: DEC-015\ntitle: Train Provisional ADR\nstatus: provisional\nevidence_refs: [issue:150]\n"
            'reopen_triggers: ["Shift"]\nanti_specs: []\ncapabilities: [CAP-001]\nsource_issues: [150]\nsource_prs: []\n---\n'
            "## Context & Evidence\nTrain.\n## Decision\nLanded on train.\n## Anti-Specs (Do Not Rebuild)\nNone.\n",
            encoding="utf-8",
        )
        _git(cls.root_train, "add", ".")
        _git(cls.root_train, "-c", "user.name=Test", "-c", "user.email=t@example.com", "commit", "-m", "docs(spec): land DEC-015 on train")
        cls.train_tip_sha = _git(cls.root_train, "rev-parse", "HEAD").stdout.strip()
        _git(cls.root_train, "update-ref", "refs/remotes/origin/integrate/train", "HEAD")
        _git(cls.root_train, "checkout", "-b", "feat/stage2-from-train", "origin/integrate/train")
        (cls.root_train / "src/handler.py").write_text("def handle_request(x: int) -> int:\n    return x + 10\n", encoding="utf-8")
        _git(
            cls.root_train,
            "-c",
            "user.name=Test",
            "-c",
            "user.email=t@example.com",
            "commit",
            "-am",
            "feat: stage-2 impl off integrate/train\n\nSpec-Ref: DEC-015\nCloses #150",
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._td_a.cleanup()
        cls._td_b.cleanup()
        cls._td_train.cleanup()

    def test_profile_a_guard_allows_spec_only_provisional_adr(self) -> None:
        root = self.root_a
        _git(root, "checkout", "-b", "spec/dec-002", "main")
        cap_text = (root / "spec/capabilities/CAP-001.md").read_text(encoding="utf-8")
        (root / "spec/capabilities/CAP-001.md").write_text(
            cap_text.replace("decisions: [DEC-001]", "decisions: [DEC-001, DEC-002]"),
            encoding="utf-8",
        )
        (root / "spec/decisions/DEC-002.md").write_text(
            "---\nid: DEC-002\ntitle: Stage-1 Provisional Spec\nstatus: provisional\nevidence_refs: [issue:2]\n"
            'reopen_triggers: ["API shift"]\nanti_specs: []\ncapabilities: [CAP-001]\nsource_issues: [2]\nsource_prs: []\n---\n'
            "## Context & Evidence\nStage 1.\n## Decision\nDraft spec.\n## Anti-Specs (Do Not Rebuild)\nNone.\n",
            encoding="utf-8",
        )
        (root / "docs/GUIDE.md").write_text("# Guide\n", encoding="utf-8")
        _git(root, "add", ".")
        _git(
            root,
            "-c",
            "user.name=Test",
            "-c",
            "user.email=t@example.com",
            "commit",
            "-m",
            "docs(spec): draft provisional DEC-002\n\nSpec-Ref: DEC-002\nRefs #2",
        )
        self.assertEqual(audit_diff_rule0_invariants(root, base_ref="main"), [])

    def test_profile_a_guard_blocks_governed_code_with_unlanded_spec_ref(self) -> None:
        root = self.root_a
        _git(root, "checkout", "-b", "feat/sneaky-unlanded", "main")
        (root / "src/handler.py").write_text("def handle_request(x: int) -> int:\n    return x + 2\n", encoding="utf-8")
        _git(
            root,
            "-c",
            "user.name=Test",
            "-c",
            "user.email=t@example.com",
            "commit",
            "-am",
            "feat: sneak implementation before DEC-002 merges\n\nSpec-Ref: DEC-002",
        )
        viols_unlanded = audit_diff_rule0_invariants(root, base_ref="main")
        self.assertTrue(
            any("[SpecFirstMissingSpec]" in v and "DEC-002" in v for v in viols_unlanded),
            viols_unlanded,
        )

    def test_profile_a_guard_blocks_closing_unspecd_local_issue_via_pr_body(self) -> None:
        root = self.root_a
        _git(root, "checkout", "-b", "feat/bypass-queue", "main")
        (root / "src/handler.py").write_text("def handle_request(x: int) -> int:\n    return x * 3\n", encoding="utf-8")
        _git(root, "-c", "user.name=Test", "-c", "user.email=t@example.com", "commit", "-am", "feat: internal tweak")
        cli_out = io.StringIO()
        with redirect_stdout(cli_out):
            rc_fail = guard_main(
                ["--repo-root", str(root), "--check-diff", "--base-ref", "main", "--pr-body", "Closes LOCAL-1"]
            )
        self.assertEqual(rc_fail, 1)
        self.assertIn("[SpecFirstMissingSpec]", cli_out.getvalue())
        self.assertIn("LOCAL-1", cli_out.getvalue())

    def test_profile_b_monorepo_guard_blocks_unmapped_scan_dir_and_unlanded_ts_spec_ref(self) -> None:
        root = self.root_b
        _git(root, "checkout", "-b", "feat/monorepo-unspecd", "main")
        (root / "backend/pipeline/job.py").write_text("def run_job() -> int:\n    return 1\n", encoding="utf-8")
        (root / "frontend/src/widget.ts").write_text("export const widget = 1;\n", encoding="utf-8")
        _git(root, "add", ".")
        _git(
            root,
            "-c",
            "user.name=Test",
            "-c",
            "user.email=t@example.com",
            "commit",
            "-m",
            "feat(monorepo): add pipeline job and widget\n\nSpec-Ref: DEC-999",
        )
        viols = audit_diff_rule0_invariants(root, base_ref="main")
        self.assertTrue(any("[SpecFirstMissingSpec]" in v and "backend/pipeline/job.py" in v for v in viols), viols)
        self.assertTrue(any("[SpecFirstMissingSpec]" in v and "DEC-999" in v for v in viols), viols)

    def test_pre_push_default_base_prefers_rolling_integration_train_when_ahead_of_main(self) -> None:
        cfg = load_config(self.root_train)
        sf_base = resolve_spec_first_diff_base(
            self.root_train,
            cfg,
            base_ref=None,
            resolved_base=self.train_main_sha,
        )
        self.assertEqual(sf_base, self.train_tip_sha)
        self.assertEqual(
            audit_spec_first_pr_backstop(
                self.root_train,
                base_ref=None,
                resolved_base=sf_base,
                config=cfg,
            ),
            [],
        )

    def test_no_ff_multi_wave_train_and_adapter_outside_scan_dirs_pass_against_origin_main_while_bundled_wave_fails(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _seed_guard_backstop_repo(
                root,
                scan_dirs=["src", "scripts"],
                strict_src_dirs=["src"],
                code_glob="src/*.py",
                seed_code_rel="src/handler.py",
                source_extensions=[".py"],
            )
            _git(root, "update-ref", "refs/remotes/origin/main", "main")
            _git(root, "checkout", "-b", "integrate/train", "main")

            # Wave 1 (--no-ff merge M1): land provisional CAP-002 + DEC-002 + new report_svc node
            _git(root, "checkout", "-b", "wave1/provisional-specs")
            sg_path = root / "spec/architecture/system_graph.json"
            sg_data = json.loads(sg_path.read_text(encoding="utf-8"))
            sg_data["nodes"].append(
                {
                    "id": "report_svc",
                    "name": "Report Service",
                    "tier": "service",
                    "purpose": "Generate quota reports.",
                    "depends_on": ["svc_kernel"],
                    "forbidden_deps": [],
                    "capabilities": ["CAP-002"],
                    "module_globs": ["src/report/*.py"],
                }
            )
            sg_path.write_text(json.dumps(sg_data, indent=2), encoding="utf-8")
            (root / "spec/capabilities/CAP-002.md").write_text(
                "---\nid: CAP-002\ntitle: Quota Report Capability\nstatus: provisional\nowner_node: report_svc\n"
                "tier: service\nschemas: []\ndecisions: [DEC-002]\ncontracts: []\nsource_issues: [42]\nsource_prs: []\n---\n"
                "## Purpose & Behavior\nReport.\n## Fail-Closed Invariants\nStrict.\n## Abstract Operator Affordances\nCLI.\n",
                encoding="utf-8",
            )
            (root / "spec/decisions/DEC-002.md").write_text(
                "---\nid: DEC-002\ntitle: Quota Report ADR\nstatus: provisional\nevidence_refs: [issue:42]\n"
                'reopen_triggers: ["Format shift"]\nanti_specs: []\ncapabilities: [CAP-002]\nsource_issues: [42]\nsource_prs: []\n---\n'
                "## Context & Evidence\nWave 1.\n## Decision\nBuild report.\n## Anti-Specs (Do Not Rebuild)\nNone.\n",
                encoding="utf-8",
            )
            _git(root, "add", ".")
            _git(root, "-c", "user.name=Test", "-c", "user.email=t@example.com", "commit", "-m", "docs(spec): wave 1 CAP-002 and DEC-002")
            _git(root, "checkout", "integrate/train")
            _git(root, "merge", "--no-ff", "-m", "Merge PR #1 into integrate/train", "wave1/provisional-specs")

            # Wave 2 (--no-ff merge M2): implement src/report/builder.py + adapter helper outside scan_dirs citing Closes #42
            _git(root, "checkout", "-b", "wave2/impl-report")
            (root / "src/report").mkdir(parents=True, exist_ok=True)
            (root / "src/report/builder.py").write_text(
                "def build_summary(n: int) -> str:\n    return f'total={n}'\n",
                encoding="utf-8",
            )
            (root / "adapters/antigravity").mkdir(parents=True, exist_ok=True)
            (root / "adapters/antigravity/quota_audit.py").write_text(
                "def inspect_local_quota() -> dict:\n    return {'ok': True}\n",
                encoding="utf-8",
            )
            _git(root, "add", ".")
            _git(
                root,
                "-c",
                "user.name=Test",
                "-c",
                "user.email=t@example.com",
                "commit",
                "-m",
                "feat(report): implement report builder and adapter helper\n\nSpec-Ref: DEC-002\nCloses #42",
            )
            _git(root, "checkout", "integrate/train")
            _git(root, "merge", "--no-ff", "-m", "Merge PR #2 into integrate/train", "wave2/impl-report")
            _git(root, "update-ref", "refs/remotes/origin/integrate/train", "HEAD")

            # Full --check-diff --base-ref origin/main passes cleanly across the multi-wave --no-ff train!
            self.assertEqual(audit_diff_rule0_invariants(root, base_ref="origin/main"), [])
            out_ok = io.StringIO()
            with redirect_stdout(out_ok):
                rc_ok = guard_main(["--repo-root", str(root), "--check-diff", "--base-ref", "origin/main"])
            self.assertEqual(rc_ok, 0, out_ok.getvalue())

            # Negative 1: unmapped .py file INSIDE scan_dirs (`scripts/unmapped_tool.py`) with Closes #42 still fails closed!
            _git(root, "checkout", "-b", "feat/unmapped-scan-dir", "origin/integrate/train")
            (root / "scripts/unmapped_tool.py").write_text("def run() -> int:\n    return 1\n", encoding="utf-8")
            _git(root, "add", ".")
            _git(
                root,
                "-c",
                "user.name=Test",
                "-c",
                "user.email=t@example.com",
                "commit",
                "-m",
                "feat: sneak unmapped scan_dirs script\n\nCloses #42",
            )
            viols_scan = audit_diff_rule0_invariants(root, base_ref="origin/main")
            self.assertTrue(
                any("[SpecFirstMissingSpec]" in v and "scripts/unmapped_tool.py" in v for v in viols_scan),
                viols_scan,
            )

            # Negative 2: an illegal bundled wave (new CAP-003 + governed code in the SAME --no-ff merge) cannot be laundered by a subsequent merge!
            _git(root, "checkout", "integrate/train")
            _git(root, "checkout", "-b", "wave3/illegal-bundle")
            sg_data2 = json.loads(sg_path.read_text(encoding="utf-8"))
            sg_data2["nodes"][1]["capabilities"].append("CAP-003")
            sg_path.write_text(json.dumps(sg_data2, indent=2), encoding="utf-8")
            (root / "spec/capabilities/CAP-003.md").write_text(
                "---\nid: CAP-003\ntitle: Bundled Same-Wave Cap\nstatus: active\nowner_node: report_svc\n"
                "tier: service\nschemas: []\ndecisions: []\ncontracts: []\nsource_issues: [99]\nsource_prs: []\n---\n"
                "## Purpose & Behavior\nBundled.\n## Fail-Closed Invariants\nStrict.\n## Abstract Operator Affordances\nCLI.\n",
                encoding="utf-8",
            )
            (root / "src/report/bundled.py").write_text("def bundled_fn() -> int:\n    return 3\n", encoding="utf-8")
            _git(root, "add", ".")
            _git(root, "-c", "user.name=Test", "-c", "user.email=t@example.com", "commit", "-m", "feat: bundle CAP-003 and code")
            _git(root, "checkout", "integrate/train")
            _git(root, "merge", "--no-ff", "-m", "Merge PR #3 into integrate/train", "wave3/illegal-bundle")

            _git(root, "checkout", "-b", "wave4/innocent-docs")
            (root / "docs/NOTES.md").write_text("# Notes\n", encoding="utf-8")
            _git(root, "add", ".")
            _git(root, "-c", "user.name=Test", "-c", "user.email=t@example.com", "commit", "-m", "docs: add notes")
            _git(root, "checkout", "integrate/train")
            _git(root, "merge", "--no-ff", "-m", "Merge PR #4 into integrate/train", "wave4/innocent-docs")

            viols_bundled = audit_diff_rule0_invariants(root, base_ref="origin/main")
            self.assertTrue(
                any("[SpecFirstMissingSpec]" in v and "CAP-003.md" in v for v in viols_bundled),
                viols_bundled,
            )

    def test_synthetic_pr_merge_commit_and_github_event_workspace_isolation(self) -> None:
        root = self.root_a
        git_id = ("-c", "user.name=Test", "-c", "user.email=t@example.com")

        # Simulate a multi-wave rolling train (Stage-1 spec PR + Stage-2 code PR).
        _git(root, "checkout", "-b", "integrate/train", "main")
        _git(root, "checkout", "-b", "spec/stage1")
        (root / "spec" / "decisions" / "DEC-002.md").write_text(
            "---\nid: DEC-002\ntitle: Stage 1 Spec\nstatus: provisional\n"
            "evidence_refs: [assumption:stage1_test]\ncapabilities: []\n"
            "reopen_triggers: ['New requirements']\nanti_specs: ['No shims']\n"
            "source_issues: []\nsource_prs: []\n---\n\n"
            "## Context & Evidence\nStage 1.\n\n## Decision\nApproved.\n\n## Anti-Specs (Do Not Rebuild)\n- None.\n",
            encoding="utf-8",
        )
        _git(root, "add", ".")
        _git(root, *git_id, "commit", "-m", "spec: add provisional DEC-002")
        _git(root, "checkout", "integrate/train")
        _git(root, *git_id, "merge", "--no-ff", "spec/stage1", "-m", "Merge PR #10 (Stage-1 DEC-002)")

        _git(root, "checkout", "-b", "feat/stage2")
        (root / "src" / "handler.py").write_text("def handle_request(x: int) -> int:\n    return x + 5\n", encoding="utf-8")
        _git(root, "add", ".")
        _git(root, *git_id, "commit", "-m", "feat: implement DEC-002\n\nSpec-Ref: DEC-002")
        _git(root, "checkout", "integrate/train")
        _git(root, *git_id, "merge", "--no-ff", "feat/stage2", "-m", "Merge PR #11 (Stage-2 DEC-002)")

        # Simulate GitHub Actions refs/pull/N/merge synthetic merge commit onto main!
        _git(root, "checkout", "-b", "pr-synthetic-merge", "main")
        _git(root, *git_id, "merge", "--no-ff", "integrate/train", "-m", "Merge integrate/train into main")

        with tempfile.TemporaryDirectory() as ev_tmp:
            event_file = Path(ev_tmp) / "outer_event.json"
            event_file.write_text(
                json.dumps({"pull_request": {"body": "Spec-Ref: DEC-999\nCloses #999"}}),
                encoding="utf-8",
            )
            with mock.patch.dict(
                os.environ,
                {
                    "GITHUB_EVENT_PATH": str(event_file),
                    "GITHUB_WORKSPACE": str(Path(ev_tmp) / "other_workspace"),
                },
            ):
                viols = audit_diff_rule0_invariants(root, base_ref="main")
            self.assertEqual(viols, [], f"Synthetic PR merge + foreign GITHUB_WORKSPACE should pass cleanly: {viols}")

            # When GITHUB_WORKSPACE matches root, GITHUB_EVENT_PATH IS still honored fail-closed!
            with mock.patch.dict(
                os.environ,
                {
                    "GITHUB_EVENT_PATH": str(event_file),
                    "GITHUB_WORKSPACE": str(root),
                },
            ):
                viols_same_ws = audit_diff_rule0_invariants(root, base_ref="main")
            self.assertTrue(
                any("DEC-999" in v and "[SpecFirstMissingSpec]" in v for v in viols_same_ws),
                viols_same_ws,
            )


if __name__ == "__main__":
    unittest.main()
