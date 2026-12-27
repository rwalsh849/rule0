"""Dual-profile unit tests for Risk-Triggered Pre-Merge Diff-Scoped Cold Audit & AST graduation (`#289`)."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from rule0.config import ConfigError, load_config
from rule0.guard import audit_diff_rule0_invariants, audit_repo_rule0_invariants
from rule0.plugins import Rule0Plugin, register_builtin_plugin_factory, unregister_builtin_plugin_factory
from rule0.review_pack import (
    build_parser,
    build_review_receipt,
    main as review_pack_main,
    render_review_receipt_markdown,
    verify_review_receipt,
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


def _commit_all(root: Path, msg: str) -> None:
    _git(root, "add", "-A")
    _git(root, "commit", "-m", msg)


def _run_rp_cli(argv: list[str]) -> tuple[int, str, str]:
    build_parser().parse_args(argv)
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        rc = review_pack_main(argv)
    return rc, out_buf.getvalue(), err_buf.getvalue()


class TestPreMergeColdAuditDualProfile(unittest.TestCase):
    def test_profile_a_risk_triggers_advise_enforce_attestation_and_staleness(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "docs").mkdir()

            def _write_cfg(policy: str, *, min_loc: int = 200, globs: list[str] | None = None) -> None:
                (root / ".agents" / "rule0.json").write_text(
                    json.dumps(
                        {
                            "schema_version": "1.0",
                            "repo_name": "profile-a-cold-audit",
                            "rule0": {
                                "scan_dirs": ["src"],
                                "strict_src_dirs": ["src"],
                                "cold_audit_policy": policy,
                                "cold_audit_min_prod_loc": min_loc,
                                "cold_audit_trigger_globs": globs or [],
                            },
                            "test_audit": {"test_dirs": ["tests"]},
                            "worktree": {"default_branch": "main"},
                        },
                        indent=2,
                    )
                    + "\n",
                    encoding="utf-8",
                )

            _write_cfg("enforce", min_loc=20, globs=["src/auth*.py"])
            (root / "src" / "core.py").write_text("def ping() -> int:\n    return 1\n", encoding="utf-8")
            (root / "tests" / "test_core.py").write_text(
                "import unittest\nfrom src.core import ping\n"
                "class TestCore(unittest.TestCase):\n"
                "    def test_ping(self) -> None:\n"
                "        self.assertEqual(ping(), 1)\n",
                encoding="utf-8",
            )
            (root / "docs" / "notes.md").write_text("# Notes\n", encoding="utf-8")
            _init_repo(root)
            _commit_all(root, "initial baseline")

            # 1. Tier-0 routine docs-only PR is NOT_TRIGGERED even under `enforce`
            _git(root, "checkout", "-b", "docs/tiny-note")
            (root / "docs" / "notes.md").write_text("# Notes\n\nClarified intro.\n", encoding="utf-8")
            _commit_all(root, "docs update")
            rec_doc = build_review_receipt(root, base_ref="main")
            self.assertEqual(rec_doc["cold_audit"]["status"], "NOT_TRIGGERED")
            self.assertFalse(rec_doc["cold_audit"]["triggered"])
            self.assertTrue(rec_doc["cold_audit"]["ok"])

            # 2. Tier-1 high-risk PR: new prod module + trigger glob + plugin trigger
            _git(root, "checkout", "main")
            _git(root, "checkout", "-b", "feat/auth-parser")
            (root / "src" / "auth_parser.py").write_text(
                "def parse_token(raw: str) -> str:\n"
                "    if not raw.strip():\n"
                "        raise ValueError('empty token')\n"
                "    return raw.strip()\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_auth_parser.py").write_text(
                "import unittest\nfrom src.auth_parser import parse_token\n"
                "class TestAuth(unittest.TestCase):\n"
                "    def test_parse(self) -> None:\n"
                "        self.assertEqual(parse_token(' abc '), 'abc')\n"
                "        with self.assertRaises(ValueError):\n"
                "            parse_token('   ')\n",
                encoding="utf-8",
            )
            _commit_all(root, "add auth parser")

            class _StubHazardTriggerPlugin(Rule0Plugin):
                name = "stub_cold_trigger_289"

                def on_cold_audit_triggers(self, repo_root, config, context):
                    if any("auth_parser.py" in f for f in (context.get("changed_files") or ())):
                        return ["hazard_node:HAZ-001"]
                    return []

            register_builtin_plugin_factory("stub_cold_trigger_289", lambda _r, _c: _StubHazardTriggerPlugin())
            try:
                # 2a. Policy `off`: omits `cold_audit` completely for 100% backwards compatibility
                cfg_off = load_config(root)
                from dataclasses import replace

                rec_off = build_review_receipt(
                    root,
                    base_ref="main",
                    config=replace(cfg_off, rule0=replace(cfg_off.rule0, cold_audit_policy="off")),
                )
                self.assertNotIn("cold_audit", rec_off)

                # 2b. Policy `advise`: reports triggers and Action Recommended, exits 0
                rec_adv = build_review_receipt(
                    root,
                    base_ref="main",
                    config=replace(cfg_off, rule0=replace(cfg_off.rule0, cold_audit_policy="advise")),
                )
                self.assertEqual(rec_adv["cold_audit"]["status"], "ADVISED")
                self.assertTrue(rec_adv["cold_audit"]["ok"])
                trigs = rec_adv["cold_audit"]["triggers"]
                self.assertTrue(any(t.startswith("new_prod_module:") for t in trigs), trigs)
                self.assertTrue(any(t.startswith("trigger_glob:") for t in trigs), trigs)
                self.assertIn("plugin:stub_cold_trigger_289:hazard_node:HAZ-001", trigs)
                md_adv = render_review_receipt_markdown(rec_adv)
                self.assertIn("Pre-Merge Diff-Scoped Cold Audit", md_adv)
                self.assertIn("Action Recommended", md_adv)

                # 2c. Policy `enforce` WITHOUT attestation fails closed (exit 1)
                rc_miss, out_miss, _err_m = _run_rp_cli(
                    ["--repo-root", str(root), "--base-ref", "main", "--json"]
                )
                self.assertEqual(rc_miss, 1)
                doc_miss = json.loads(out_miss)
                self.assertEqual(doc_miss["cold_audit"]["status"], "MISSING_ATTESTATION")
                self.assertFalse(doc_miss["cold_audit"]["ok"])
                self.assertTrue(any("[ColdAuditRequired]" in v for v in doc_miss["cold_audit"]["violations"]))

                # 2d. Seal attestation with open P1 fails closed (exit 1)
                att_path = root / ".agents" / "cold_audit.json"
                rc_open, _out_o, _err_o = _run_rp_cli(
                    [
                        "--repo-root",
                        str(root),
                        "--base-ref",
                        "main",
                        "--record-cold-audit",
                        str(att_path),
                        "--p0-findings",
                        "0",
                        "--p1-findings",
                        "1",
                    ]
                )
                self.assertEqual(rc_open, 1)
                rc_enf_open, out_eo, _e = _run_rp_cli(
                    [
                        "--repo-root",
                        str(root),
                        "--base-ref",
                        "main",
                        "--cold-audit-attestation",
                        str(att_path),
                        "--allow-dirty",
                        "--json",
                    ]
                )
                self.assertEqual(rc_enf_open, 1)
                self.assertTrue(
                    any("[ColdAuditFindingsOpen]" in v for v in json.loads(out_eo)["cold_audit"]["violations"])
                )

                # 2e. Seal clean attestation (p0=0, p1=0) -> receipt passes & --verify-receipt passes!
                att_path.unlink()
                rc_seal, _out_s, err_s = _run_rp_cli(
                    [
                        "--repo-root",
                        str(root),
                        "--base-ref",
                        "main",
                        "--record-cold-audit",
                        str(att_path),
                        "--p0-findings",
                        "0",
                        "--p1-findings",
                        "0",
                        "--auditor-notes",
                        "Zero P0/P1 findings on diff-scoped audit",
                    ]
                )
                self.assertEqual(rc_seal, 0, err_s)

                receipt_out = root / "pr_receipt.md"
                rc_pass, _out_p, err_p = _run_rp_cli(
                    [
                        "--repo-root",
                        str(root),
                        "--base-ref",
                        "main",
                        "--cold-audit-attestation",
                        str(att_path),
                        "--output",
                        str(receipt_out),
                    ]
                )
                self.assertEqual(rc_pass, 0, err_p)

                # Copy attestation outside repo before removing local untracked file for clean --verify-receipt
                with tempfile.TemporaryDirectory() as ext_td:
                    ext_att = Path(ext_td) / "sealed_att.json"
                    ext_att.write_text(att_path.read_text(encoding="utf-8"), encoding="utf-8")
                    att_path.unlink()

                    ver_ok = verify_review_receipt(root, receipt_out, expected_base_ref="main")
                    self.assertTrue(ver_ok["ok"], ver_ok["errors"])
                    receipt_out.unlink()

                    # 2f. Tampered attestation digest fails closed
                    tampered_att = json.loads(ext_att.read_text(encoding="utf-8"))
                    tampered_att["notes"] = "tampered after seal"
                    ext_att.write_text(json.dumps(tampered_att), encoding="utf-8")
                    rec_tamp = build_review_receipt(root, base_ref="main", cold_audit_attestation_path=ext_att)
                    self.assertFalse(rec_tamp["cold_audit"]["ok"])
                    self.assertTrue(
                        any("[ColdAuditAttestationTampered]" in v for v in rec_tamp["cold_audit"]["violations"])
                    )

                    # 2g. New commit after attestation invalidates HEAD & diff_sha256 fail-closed!
                    ext_att.write_text(
                        json.dumps({**tampered_att, "notes": "Zero P0/P1 findings on diff-scoped audit"}),
                        encoding="utf-8",
                    )
                    (root / "src" / "auth_parser.py").write_text(
                        "def parse_token(raw: str) -> str:\n    return raw.strip()\n",
                        encoding="utf-8",
                    )
                    _commit_all(root, "post-audit unverified tweak")
                    rec_stale = build_review_receipt(root, base_ref="main", cold_audit_attestation_path=ext_att)
                    self.assertFalse(rec_stale["cold_audit"]["ok"])
                    self.assertTrue(any("[ColdAuditStale]" in v for v in rec_stale["cold_audit"]["violations"]))
            finally:
                unregister_builtin_plugin_factory("stub_cold_trigger_289")

    def test_profile_b_unsafe_path_lstrip_ast_guard_and_config_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / "backend").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "profile-b-lstrip-guard",
                        "rule0": {
                            "scan_dirs": ["backend"],
                            "strict_src_dirs": ["backend"],
                            "check_unsafe_path_strip": True,
                        },
                        "worktree": {"default_branch": "main"},
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            (root / "backend" / "paths.py").write_text(
                "def safe_norm(p: str) -> str:\n"
                "    return p.removeprefix('./')\n",
                encoding="utf-8",
            )
            _init_repo(root)
            _commit_all(root, "base safe path")
            _git(root, "checkout", "-b", "feat/path-bug")

            (root / "backend" / "paths.py").write_text(
                "def bad_norm(p: str) -> str:\n"
                "    a = p.lstrip('./')\n"
                "    c = p.strip('./')\n"
                "    b = p.lstrip('.\\\\/')  # rule0-ok: intentional legacy char trim\n"
                "    return a or c or b\n",
                encoding="utf-8",
            )
            _commit_all(root, "introduce unsafe lstrip")

            viols_struct = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertEqual(len([v for v in viols_struct if "[UnsafePathLstrip]" in v]), 2, viols_struct)
            self.assertTrue(any("backend/paths.py:2" in v for v in viols_struct))
            self.assertTrue(any("backend/paths.py:3" in v for v in viols_struct))

            viols_diff = audit_diff_rule0_invariants(root, base_ref="main", use_cache=False)
            self.assertEqual(len([v for v in viols_diff if "[Diff UnsafePathLstrip]" in v]), 2, viols_diff)

            # Brownfield baseline suggested_ratchet_caps round-trips cleanly through load_config()
            from rule0._guard_advise import build_brownfield_baseline_report

            rep = build_brownfield_baseline_report(root)
            self.assertEqual(rep["suggested_ratchet_caps"].get("unsafe_path_strip"), 2)
            cfg_with_cap = json.loads((root / ".agents" / "rule0.json").read_text(encoding="utf-8"))
            cfg_with_cap["rule0"]["ratchet_caps"] = rep["suggested_ratchet_caps"]
            (root / ".agents" / "rule0.json").write_text(json.dumps(cfg_with_cap) + "\n", encoding="utf-8")
            self.assertEqual(load_config(root, require_config=True).rule0.ratchet_caps["unsafe_path_strip"], 2)

            # Negative fail-closed config validation
            for bad in (
                {"schema_version": "1.0", "rule0": {"cold_audit_policy": "always"}},
                {"schema_version": "1.0", "rule0": {"cold_audit_min_prod_loc": 0}},
                {"schema_version": "1.0", "rule0": {"cold_audit_min_prod_loc": True}},
                {"schema_version": "1.0", "rule0": {"check_unsafe_path_strip": "yes"}},
            ):
                (root / ".agents" / "rule0.json").write_text(json.dumps(bad) + "\n", encoding="utf-8")
                with self.assertRaises(ConfigError, msg=f"Expected ConfigError for {bad!r}"):
                    load_config(root, require_config=True)

    def test_cold_audit_tamper_verification_missing_att_and_tracked_path_fail_closed(self) -> None:
        from rule0._review_render import compute_receipt_sha256

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "tamper-cold-audit",
                        "rule0": {
                            "scan_dirs": ["src"],
                            "strict_src_dirs": ["src"],
                            "cold_audit_policy": "advise",
                            "cold_audit_min_prod_loc": 500,
                            "cold_audit_trigger_globs": ["src/critical.py"],
                        },
                        "worktree": {"default_branch": "main"},
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            (root / "src" / "critical.py").write_text("X = 1\n", encoding="utf-8")
            _init_repo(root)
            _commit_all(root, "base")
            _git(root, "checkout", "-b", "feat/delete-critical")
            (root / "src" / "critical.py").unlink()
            _commit_all(root, "delete critical file")

            # 1. Deleting a file matching cold_audit_trigger_globs triggers ADVISED
            rec = build_review_receipt(root, base_ref="main")
            self.assertTrue(rec["cold_audit"]["triggered"])
            self.assertEqual(rec["cold_audit"]["status"], "ADVISED")
            self.assertTrue(any("trigger_glob:src/critical.py" in t for t in rec["cold_audit"]["triggers"]))

            # 2. Tampering cold_audit block to triggered=False and recomputing SHA fails verify_review_receipt
            tampered = json.loads(json.dumps(rec))
            tampered["cold_audit"]["triggered"] = False
            tampered["cold_audit"]["triggers"] = []
            tampered["cold_audit"]["status"] = "NOT_TRIGGERED"
            tampered["receipt_sha256"] = compute_receipt_sha256(tampered)
            rec_path = root / ".git" / "tampered_receipt.json"
            rec_path.write_text(json.dumps(tampered) + "\n", encoding="utf-8")
            ver = verify_review_receipt(root, rec_path, expected_base_ref="main")
            self.assertFalse(ver["ok"])
            self.assertTrue(any("[ReceiptTampered]" in e and "cold_audit" in e for e in ver["errors"]), ver["errors"])

            # 3. Missing attestation file fails closed (ok=False) even under advise policy
            rec_missing_att = build_review_receipt(
                root,
                base_ref="main",
                cold_audit_attestation_path=root / ".git" / "does_not_exist.json",
            )
            self.assertFalse(rec_missing_att["cold_audit"]["ok"])
            self.assertEqual(rec_missing_att["cold_audit"]["status"], "INVALID_ATTESTATION")

            # 4. --record-cold-audit refuses to overwrite a git-tracked file
            rc_tr, _out_tr, err_tr = _run_rp_cli(
                [
                    "--repo-root",
                    str(root),
                    "--base-ref",
                    "main",
                    "--record-cold-audit",
                    str(root / ".agents" / "rule0.json"),
                ]
            )
            self.assertEqual(rc_tr, 1)
            self.assertIn("[ColdAuditTrackedPath]", err_tr)

    def test_review_pack_workflow_pr_body_attestation_and_detached_head_enforce(self) -> None:
        """Issue #295: verify rule0-review-pack.yml extracts PR-body attestation and evaluates PR_HEAD_SHA worktree."""
        from rule0._review_render import extract_receipt_payload_from_text

        wf_path = Path(__file__).resolve().parent.parent / "enforcement" / "github-actions" / "rule0-review-pack.yml"
        wf_text = wf_path.read_text(encoding="utf-8")
        # Workflow fetches PR body, creates detached PR_HEAD_SHA worktree upfront, extracts attestation, and never aborts before summary
        self.assertIn("git worktree add --detach \"$WT_DIR\" \"$PR_HEAD_SHA\"", wf_text)
        self.assertIn("--cold-audit-attestation \"$ATT_FILE\"", wf_text)
        self.assertIn("REVIEW_RC=0", wf_text)
        self.assertIn("cat \"$LIVE_RECEIPT\" >> \"$GITHUB_STEP_SUMMARY\"", wf_text)
        self.assertLess(
            wf_text.index("git worktree add --detach \"$WT_DIR\" \"$PR_HEAD_SHA\""),
            wf_text.index("--output \"$LIVE_RECEIPT\""),
        )
        self.assertLess(
            wf_text.index("pr_cold_audit_attestation.json"),
            wf_text.index("--output \"$LIVE_RECEIPT\""),
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve() / "repo"
            root.mkdir()
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "wf-enforce-295",
                        "rule0": {
                            "scan_dirs": ["src"],
                            "strict_src_dirs": ["src"],
                            "cold_audit_policy": "enforce",
                            "cold_audit_min_prod_loc": 200,
                        },
                        "worktree": {"default_branch": "main"},
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            (root / "src" / "base.py").write_text("BASE = 1\n", encoding="utf-8")
            _init_repo(root)
            _commit_all(root, "base commit")
            # Create origin/main ref mirroring CI remote-tracking ref
            base_sha = _git(root, "rev-parse", "HEAD").strip()
            _git(root, "update-ref", "refs/remotes/origin/main", base_sha)

            # Create PR branch introducing a new production module (triggers enforce cold audit)
            _git(root, "checkout", "-b", "feat/new-mod")
            (root / "src" / "feature.py").write_text("def run() -> int:\n    return 42\n", encoding="utf-8")
            _commit_all(root, "add new feature module")
            pr_head_sha = _git(root, "rev-parse", "HEAD").strip()

            # Developer seals attestation locally against `main` and generates embedded PR-body receipt
            att_local = root / ".git" / "cold_audit_attestation.json"
            rc_seal, _o1, e1 = _run_rp_cli(
                [
                    "--repo-root",
                    str(root),
                    "--base-ref",
                    "main",
                    "--record-cold-audit",
                    str(att_local),
                    "--p0-findings",
                    "0",
                    "--p1-findings",
                    "0",
                    "--auditor-notes",
                    "Diff-scoped cold audit passed",
                ]
            )
            self.assertEqual(rc_seal, 0, e1)
            pr_body_md = Path(td).resolve() / "pr_body.md"
            rc_gen, _o2, e2 = _run_rp_cli(
                [
                    "--repo-root",
                    str(root),
                    "--base-ref",
                    "main",
                    "--cold-audit-attestation",
                    str(att_local),
                    "--output",
                    str(pr_body_md),
                ]
            )
            self.assertEqual(rc_gen, 0, e2)
            att_local.unlink()

            # Advance main and create a synthetic GitHub Actions merge commit (HEAD != PR_HEAD_SHA)
            _git(root, "checkout", "main")
            (root / "README.md").write_text("# Main advanced\n", encoding="utf-8")
            _commit_all(root, "advance main")
            adv_sha = _git(root, "rev-parse", "HEAD").strip()
            _git(root, "update-ref", "refs/remotes/origin/main", adv_sha)
            _git(root, "checkout", "--detach", adv_sha)
            _git(root, "merge", "--no-ff", pr_head_sha, "-m", "Synthetic refs/pull/1/merge")

            # Extract embedded attestation from PR body exactly as rule0-review-pack.yml does
            extracted_payload = extract_receipt_payload_from_text(pr_body_md.read_text(encoding="utf-8"))
            self.assertIsNotNone(extracted_payload)
            extracted_att = Path(td).resolve() / "extracted_att.json"
            extracted_att.write_text(
                json.dumps(extracted_payload["cold_audit"]["attestation"], indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )

            # 1. Evaluating on synthetic merge commit fails closed (git_head_sha mismatch -> [ColdAuditStale])
            merge_out = Path(td).resolve() / "merge_receipt.md"
            rc_merge, _om, _em = _run_rp_cli(
                [
                    "--repo-root",
                    str(root),
                    "--base-ref",
                    "origin/main",
                    "--cold-audit-attestation",
                    str(extracted_att),
                    "--output",
                    str(merge_out),
                ]
            )
            self.assertEqual(rc_merge, 1)
            self.assertIn("[ColdAuditStale]", merge_out.read_text(encoding="utf-8"))

            # 2. Evaluating on detached PR_HEAD_SHA worktree against origin/main PASSES (both live & --verify-receipt!)
            wt_dir = Path(td).resolve() / "pr_head_wt"
            _git(root, "worktree", "add", "--detach", str(wt_dir), pr_head_sha)
            try:
                live_out = Path(td).resolve() / "live_pr_receipt.md"
                rc_live, _ol, el = _run_rp_cli(
                    [
                        "--repo-root",
                        str(wt_dir),
                        "--base-ref",
                        "origin/main",
                        "--cold-audit-attestation",
                        str(extracted_att),
                        "--output",
                        str(live_out),
                    ]
                )
                self.assertEqual(rc_live, 0, el)
                self.assertIn("PASSED", live_out.read_text(encoding="utf-8"))

                ver_ci = verify_review_receipt(wt_dir, pr_body_md, expected_base_ref="origin/main")
                self.assertTrue(ver_ci["ok"], ver_ci["errors"])

                # 3. Missing attestation fails closed (rc=1) AND still writes MISSING_ATTESTATION card for step summary
                miss_out = Path(td).resolve() / "missing_att_receipt.md"
                rc_miss, _omi, _emi = _run_rp_cli(
                    [
                        "--repo-root",
                        str(wt_dir),
                        "--base-ref",
                        "origin/main",
                        "--output",
                        str(miss_out),
                    ]
                )
                self.assertEqual(rc_miss, 1)
                self.assertTrue(miss_out.is_file())
                self.assertIn("MISSING_ATTESTATION", miss_out.read_text(encoding="utf-8"))
            finally:
                _git(root, "worktree", "remove", "--force", str(wt_dir))

    def test_receipt_marker_line_anchoring_standalone_attestation_and_comment_size_guard(self) -> None:
        """Issues #300 & #303: standalone-line marker anchoring, compact attestation block, and 60k comment guard."""
        from rule0._review_render import (
            COLD_AUDIT_ATTESTATION_BEGIN_MARKER,
            COLD_AUDIT_ATTESTATION_END_MARKER,
            PR_COMMENT_MAX_CHARS,
            RECEIPT_BEGIN_MARKER,
            RECEIPT_END_MARKER,
            extract_cold_audit_attestation_from_text,
            extract_receipt_payload_from_text,
            render_pr_comment_card,
        )

        repo_root = Path(__file__).resolve().parent.parent
        ci_wf = (repo_root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        rp_wf = (repo_root / "enforcement" / "github-actions" / "rule0-review-pack.yml").read_text(encoding="utf-8")

        # 1. ci.yml keeps standalone-line anchored grep while rule0-review-pack.yml uses unified BOM/CR Python parsing (#323)
        anchored_receipt = "grep -Eq '^[[:space:]]*<!-- rule0-review-receipt:begin -->[[:space:]]*$'"
        anchored_att = "grep -Eq '^[[:space:]]*<!-- rule0-cold-audit-attestation:begin -->[[:space:]]*$'"
        self.assertIn(anchored_receipt, ci_wf)
        self.assertNotIn(anchored_receipt, rp_wf)
        self.assertNotIn(anchored_att, rp_wf)
        self.assertIn('lstrip("\\ufeff")', rp_wf)
        self.assertIn("[ColdAuditParseError]", rp_wf)
        self.assertIn("HAS_RECEIPT_FLAG", rp_wf)
        self.assertNotIn('grep -Fq "<!-- rule0-review-receipt:begin -->"', ci_wf)
        self.assertNotIn('grep -Fq "<!-- rule0-review-receipt:begin -->"', rp_wf)
        self.assertIn("max_chars = 60000", rp_wf)

        # Verify actual grep -Eq behavior on inline mention vs real standalone CRLF marker
        with tempfile.TemporaryDirectory() as td:
            prose_only = Path(td) / "prose_only.md"
            prose_only.write_text(
                f"Fixing workflow grep for `{RECEIPT_BEGIN_MARKER}` inside prose.\n",
                encoding="utf-8",
            )
            p_inline = subprocess.run(
                ["grep", "-Eq", "^[[:space:]]*<!-- rule0-review-receipt:begin -->[[:space:]]*$", str(prose_only)],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertEqual(p_inline.returncode, 1)

            real_crlf = Path(td) / "real_crlf.md"
            real_crlf.write_bytes(f"PR summary\r\n  {RECEIPT_BEGIN_MARKER}  \r\n```json\r\n{{}}\r\n```\r\n".encode("utf-8"))
            p_real = subprocess.run(
                ["grep", "-Eq", "^[[:space:]]*<!-- rule0-review-receipt:begin -->[[:space:]]*$", str(real_crlf)],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertEqual(p_real.returncode, 0)

        # 2. extract_receipt_payload_from_text ignores inline prose mentions when a real block is present (and fails closed if absent)
        with self.assertRaises(ValueError):
            extract_receipt_payload_from_text(f"Mentions `{RECEIPT_BEGIN_MARKER}` inline only.")

        mixed_body = (
            f"Fixes `{RECEIPT_BEGIN_MARKER}` detection.\r\n\r\n"
            f"  {RECEIPT_BEGIN_MARKER}  \r\n"
            "```json\r\n"
            '{"schema_version": "1.0", "risk_tier": 0}\r\n'
            "```\r\n"
            f"{RECEIPT_END_MARKER}\r\n"
        )
        parsed = extract_receipt_payload_from_text(mixed_body)
        self.assertEqual(parsed["schema_version"], "1.0")
        self.assertEqual(parsed["risk_tier"], 0)

        # 3. Standalone compact cold-audit attestation extraction (#300) + fail-closed negative cases
        sample_att = {"schema_version": "1.0", "findings_p0": 0, "findings_p1": 0, "auditor_mode": "subagent"}
        att_body = (
            f"Mentions `{COLD_AUDIT_ATTESTATION_BEGIN_MARKER}` inline.\r\n\r\n"
            f"{COLD_AUDIT_ATTESTATION_BEGIN_MARKER}\r\n"
            "```json\r\n"
            + json.dumps(sample_att, indent=2)
            + "\r\n```\r\n"
            + f"{COLD_AUDIT_ATTESTATION_END_MARKER}\r\n"
        )
        self.assertEqual(extract_cold_audit_attestation_from_text(att_body), sample_att)
        self.assertIsNone(extract_cold_audit_attestation_from_text("Plain PR description with no blocks."))
        with self.assertRaises(ValueError):
            extract_cold_audit_attestation_from_text(
                f"{COLD_AUDIT_ATTESTATION_BEGIN_MARKER}\n```json\n{{not-json\n```\n{COLD_AUDIT_ATTESTATION_END_MARKER}\n"
            )
        with self.assertRaises(ValueError):
            extract_cold_audit_attestation_from_text(
                f"{COLD_AUDIT_ATTESTATION_BEGIN_MARKER}\n{COLD_AUDIT_ATTESTATION_BEGIN_MARKER}\n{COLD_AUDIT_ATTESTATION_END_MARKER}\n"
            )

        # 4. Sticky PR comment size guard (#300): preserves small cards, strips <details> JSON on >60k cards
        small_card = "# PR Review Receipt\n\nSummary.\n\n<details>\n```json\n{}\n```\n</details>\n"
        small_out = render_pr_comment_card(small_card)
        self.assertIn("<details>", small_out)

        huge_json = '{"nodes": ["' + ("x" * (PR_COMMENT_MAX_CHARS + 5000)) + '"]}'
        huge_card = f"# PR Review Receipt\n\nHuman summary.\n\n<details>\n```json\n{huge_json}\n```\n</details>\n"
        compact_out = render_pr_comment_card(huge_card)
        self.assertLessEqual(len(compact_out), PR_COMMENT_MAX_CHARS)
        self.assertIn("Human summary.", compact_out)
        self.assertNotIn("<details>", compact_out)
        self.assertIn("$GITHUB_STEP_SUMMARY", compact_out)
        with self.assertRaises(ValueError):
            render_pr_comment_card(small_card, max_chars=0)

    def test_diff_sha256_is_invariant_across_git_abbrev_and_diff_config(self) -> None:
        """Issue #311: diff_sha256 must be identical across developer clones (core.abbrev=8+) and CI (core.abbrev=7)."""
        from rule0._review_pillars import compute_commit_range_diff_sha256

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "diff-sha-invariant-311",
                        "rule0": {
                            "scan_dirs": ["src"],
                            "strict_src_dirs": ["src"],
                            "cold_audit_policy": "enforce",
                            "cold_audit_min_prod_loc": 200,
                        },
                        "worktree": {"default_branch": "main"},
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            (root / "src" / "alpha.py").write_text("VALUE = 1\n", encoding="utf-8")
            _init_repo(root)
            _commit_all(root, "initial commit")
            base_sha = _git(root, "rev-parse", "HEAD").strip()

            _git(root, "checkout", "-b", "feat/abbrev-check")
            (root / "src" / "alpha.py").write_text("VALUE = 2\n", encoding="utf-8")
            (root / "src" / "beta.py").write_text("def helper() -> str:\n    return 'ok'\n", encoding="utf-8")
            _commit_all(root, "modify alpha and add beta")
            head_sha = _git(root, "rev-parse", "HEAD").strip()

            # Baseline (default git config)
            sha_default = compute_commit_range_diff_sha256(root, base_sha, head_sha)
            self.assertEqual(len(sha_default), 64)

            # Mutate local git config across all environment-sensitive settings
            _git(root, "config", "core.abbrev", "7")
            sha_abbrev7 = compute_commit_range_diff_sha256(root, base_sha, head_sha)
            self.assertEqual(sha_abbrev7, sha_default)

            _git(root, "config", "core.abbrev", "12")
            _git(root, "config", "color.ui", "always")
            _git(root, "config", "color.diff", "always")
            _git(root, "config", "diff.algorithm", "histogram")
            _git(root, "config", "diff.mnemonicPrefix", "true")
            _git(root, "config", "diff.noprefix", "true")
            _git(root, "config", "diff.renames", "copies")
            _git(root, "config", "diff.interHunkContext", "20")
            _git(root, "config", "diff.submodule", "log")
            _git(root, "config", "diff.indentHeuristic", "false")
            _git(root, "config", "core.quotepath", "true")
            sha_tweaked = compute_commit_range_diff_sha256(root, base_sha, head_sha)
            self.assertEqual(sha_tweaked, sha_default)

            # Seal a cold-audit attestation under core.abbrev=12 + custom diff settings, then verify under core.abbrev=7
            att_path = root / ".git" / "att_311.json"
            rc_seal, _o1, e1 = _run_rp_cli(
                [
                    "--repo-root",
                    str(root),
                    "--base-ref",
                    "main",
                    "--record-cold-audit",
                    str(att_path),
                    "--p0-findings",
                    "0",
                    "--p1-findings",
                    "0",
                ]
            )
            self.assertEqual(rc_seal, 0, e1)
            receipt_md = Path(td).resolve() / "receipt_311.md"
            rc_gen, _o2, e2 = _run_rp_cli(
                [
                    "--repo-root",
                    str(root),
                    "--base-ref",
                    "main",
                    "--cold-audit-attestation",
                    str(att_path),
                    "--output",
                    str(receipt_md),
                ]
            )
            self.assertEqual(rc_gen, 0, e2)
            att_path.unlink()

            # Simulate fresh CI clone with core.abbrev=7 and default diff config
            _git(root, "config", "core.abbrev", "7")
            _git(root, "config", "--unset", "diff.algorithm")
            _git(root, "config", "--unset", "diff.mnemonicPrefix")
            _git(root, "config", "--unset", "diff.noprefix")
            _git(root, "config", "--unset", "diff.renames")
            ver = verify_review_receipt(root, receipt_md, expected_base_ref="main")
            self.assertTrue(ver["ok"], ver["errors"])

    def _run_workflow_pr_body_parser(
        self,
        body_bytes: bytes,
        *,
        include_step_summary: bool = True,
    ) -> tuple[int, str, str, bool, dict | None]:
        """Execute the exact PR-body parser block from enforcement/github-actions/rule0-review-pack.yml."""
        wf_path = Path(__file__).resolve().parent.parent / "enforcement" / "github-actions" / "rule0-review-pack.yml"
        wf_text = wf_path.read_text(encoding="utf-8")
        start_marker = 'ATT_FILE="$RUNNER_TEMP/pr_cold_audit_attestation.json"'
        end_marker = 'if [ -s "$ATT_FILE" ]; then'
        s_idx = wf_text.index(start_marker)
        e_idx = wf_text.index(end_marker, s_idx)
        raw_block = wf_text[s_idx:e_idx]
        # Strip the 10-space YAML run-block indentation while keeping Python heredoc lines at column 0
        dedented_lines = [line[10:] if line.startswith("          ") else line.lstrip(" ") for line in raw_block.splitlines()]
        script = "set -euo pipefail\nHAS_PR_BODY_RECEIPT='false'\n" + "\n".join(dedented_lines) + "\necho \"HAS_RECEIPT=$HAS_PR_BODY_RECEIPT\"\n"

        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td).resolve()
            pr_body = tdir / "pr_body_receipt.md"
            summary = tdir / "step_summary.md"
            pr_body.write_bytes(body_bytes)
            summary.write_text("", encoding="utf-8")
            env = {
                **dict(os.environ),
                "RUNNER_TEMP": str(tdir),
                "PR_BODY_FILE": str(pr_body),
            }
            if include_step_summary:
                env["GITHUB_STEP_SUMMARY"] = str(summary)
            else:
                env.pop("GITHUB_STEP_SUMMARY", None)
            proc = subprocess.run(
                ["bash", "-c", script],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=15.0,
            )
            att_file = tdir / "pr_cold_audit_attestation.json"
            att_data = json.loads(att_file.read_text(encoding="utf-8")) if att_file.is_file() else None
            has_receipt = "HAS_RECEIPT=true" in proc.stdout
            return proc.returncode, proc.stderr, summary.read_text(encoding="utf-8"), has_receipt, att_data

    def test_review_pack_workflow_unified_parser_bom_cr_crlf_and_inline_prose(self) -> None:
        """Issue #323: unified Python pass handles BOM, CRLF, bare CR, inline prose, and embedded receipts."""
        from rule0._review_render import (
            COLD_AUDIT_ATTESTATION_BEGIN_MARKER,
            COLD_AUDIT_ATTESTATION_END_MARKER,
            RECEIPT_BEGIN_MARKER,
            RECEIPT_END_MARKER,
        )

        # 1. Plain PR body and inline/backticked prose mentions do not trigger receipt or attestation detection
        rc_plain, err_plain, sum_plain, has_plain, att_plain = self._run_workflow_pr_body_parser(
            b"Normal PR description without any governance blocks.\n"
        )
        self.assertEqual(rc_plain, 0, err_plain)
        self.assertFalse(has_plain)
        self.assertIsNone(att_plain)
        self.assertEqual(sum_plain, "")

        inline_prose = (
            f"Fixing `{RECEIPT_BEGIN_MARKER}` and `{COLD_AUDIT_ATTESTATION_BEGIN_MARKER}` / "
            f"`{COLD_AUDIT_ATTESTATION_END_MARKER}` parsing.\n"
        ).encode("utf-8")
        rc_inl, err_inl, sum_inl, has_inl, att_inl = self._run_workflow_pr_body_parser(inline_prose)
        self.assertEqual(rc_inl, 0, err_inl)
        self.assertFalse(has_inl)
        self.assertIsNone(att_inl)
        self.assertEqual(sum_inl, "")

        # 2. UTF-8 BOM-prefixed standalone cold-audit attestation with CRLF succeeds and writes ATT_FILE
        sample_att = {"schema_version": "1.0", "findings_p0": 0, "findings_p1": 0, "auditor_mode": "subagent"}
        bom_att_body = (
            "\ufeff"
            f"{COLD_AUDIT_ATTESTATION_BEGIN_MARKER}\r\n"
            "```json\r\n"
            + json.dumps(sample_att)
            + "\r\n```\r\n"
            f"{COLD_AUDIT_ATTESTATION_END_MARKER}\r\n"
        ).encode("utf-8")
        rc_bom, err_bom, sum_bom, has_bom, att_bom = self._run_workflow_pr_body_parser(bom_att_body)
        self.assertEqual(rc_bom, 0, err_bom)
        self.assertFalse(has_bom)
        self.assertEqual(att_bom, sample_att)
        self.assertEqual(sum_bom, "")

        # 3. Bare CR (\r) + UTF-8 BOM embedded receipt propagates HAS_PR_BODY_RECEIPT=true and extracts attestation
        embedded_payload = {"schema_version": "1.0", "cold_audit": {"attestation": sample_att}}
        bare_cr_body = (
            "\ufeff"
            f"Summary\r{RECEIPT_BEGIN_MARKER}\r```json\r"
            + json.dumps(embedded_payload)
            + f"\r```\r{RECEIPT_END_MARKER}\r"
        ).encode("utf-8")
        rc_cr, err_cr, sum_cr, has_cr, att_cr = self._run_workflow_pr_body_parser(bare_cr_body)
        self.assertEqual(rc_cr, 0, err_cr)
        self.assertTrue(has_cr)
        self.assertEqual(att_cr, sample_att)
        self.assertEqual(sum_cr, "")

    def test_review_pack_workflow_malformed_standalone_attestation_fails_fast(self) -> None:
        """Issue #323: malformed standalone attestation markers/JSON fail fast with [ColdAuditParseError]."""
        from rule0._review_render import (
            COLD_AUDIT_ATTESTATION_BEGIN_MARKER,
            COLD_AUDIT_ATTESTATION_END_MARKER,
            RECEIPT_BEGIN_MARKER,
            RECEIPT_END_MARKER,
        )

        valid_embedded = (
            f"{RECEIPT_BEGIN_MARKER}\n```json\n"
            + json.dumps({"schema_version": "1.0", "cold_audit": {"attestation": {"findings_p0": 0}}})
            + f"\n```\n{RECEIPT_END_MARKER}\n"
        )
        malformed_cases = [
            ("unpaired_begin", f"{COLD_AUDIT_ATTESTATION_BEGIN_MARKER}\n```json\n{{\"a\": 1}}\n```\n"),
            ("orphan_end", f"PR notes\n{COLD_AUDIT_ATTESTATION_END_MARKER}\n"),
            ("bom_orphan_end", f"\ufeff{COLD_AUDIT_ATTESTATION_END_MARKER}\r"),
            (
                "duplicate_begin",
                f"{COLD_AUDIT_ATTESTATION_BEGIN_MARKER}\n{COLD_AUDIT_ATTESTATION_BEGIN_MARKER}\n"
                f"{{\"a\": 1}}\n{COLD_AUDIT_ATTESTATION_END_MARKER}\n",
            ),
            (
                "inverted_markers",
                f"{COLD_AUDIT_ATTESTATION_END_MARKER}\n{{\"a\": 1}}\n{COLD_AUDIT_ATTESTATION_BEGIN_MARKER}\n",
            ),
            ("empty_block", f"{COLD_AUDIT_ATTESTATION_BEGIN_MARKER}\n```json\n```\n{COLD_AUDIT_ATTESTATION_END_MARKER}\n"),
            ("invalid_json", f"{COLD_AUDIT_ATTESTATION_BEGIN_MARKER}\n{{not-json\n{COLD_AUDIT_ATTESTATION_END_MARKER}\n"),
            (
                "non_finite_nan",
                f"{COLD_AUDIT_ATTESTATION_BEGIN_MARKER}\n{{\"findings_p0\": NaN}}\n{COLD_AUDIT_ATTESTATION_END_MARKER}\n",
            ),
            (
                "non_dict_list",
                f"{COLD_AUDIT_ATTESTATION_BEGIN_MARKER}\n[1, 2, 3]\n{COLD_AUDIT_ATTESTATION_END_MARKER}\n",
            ),
            ("empty_dict", f"{COLD_AUDIT_ATTESTATION_BEGIN_MARKER}\n{{}}\n{COLD_AUDIT_ATTESTATION_END_MARKER}\n"),
            (
                "embedded_receipt_plus_malformed_standalone",
                valid_embedded + f"\n{COLD_AUDIT_ATTESTATION_BEGIN_MARKER}\n{{bad\n{COLD_AUDIT_ATTESTATION_END_MARKER}\n",
            ),
        ]
        for label, body_text in malformed_cases:
            with self.subTest(case=label):
                rc, err, summary, _has_rec, att_data = self._run_workflow_pr_body_parser(body_text.encode("utf-8"))
                self.assertNotEqual(rc, 0, f"{label}: expected non-zero exit")
                self.assertIn("[ColdAuditParseError]", err, f"{label}: missing stderr diagnostic")
                self.assertIn("[ColdAuditParseError]", summary, f"{label}: missing step summary diagnostic")
                self.assertIsNone(att_data, f"{label}: must not write ATT_FILE on parse failure")

        # Unset GITHUB_STEP_SUMMARY must still fail cleanly with PARSE_RC=1 and [ColdAuditParseError] (no unbound variable)
        rc_unset, err_unset, _sum_unset, _has_unset, att_unset = self._run_workflow_pr_body_parser(
            f"{COLD_AUDIT_ATTESTATION_BEGIN_MARKER}\n{{bad\n{COLD_AUDIT_ATTESTATION_END_MARKER}\n".encode("utf-8"),
            include_step_summary=False,
        )
        self.assertEqual(rc_unset, 1)
        self.assertIn("[ColdAuditParseError]", err_unset)
        self.assertNotIn("unbound variable", err_unset.lower())
        self.assertIsNone(att_unset)

    def test_verify_receipt_ignores_untracked_skip_dirs_but_fails_closed_otherwise(self) -> None:
        """Issue #325 (standalone, zero sdid): --verify-receipt ignores untracked skip_dirs only."""
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as out_td:
            root = Path(td).resolve()
            ext_dir = Path(out_td).resolve()
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "skip-dirs-325-standalone",
                        "rule0": {
                            "scan_dirs": ["src"],
                            "strict_src_dirs": ["src"],
                            "skip_dirs": [".git", "__pycache__", ".venv", "build", "runtime_out", "artifacts/local"],
                        },
                        "worktree": {"default_branch": "main"},
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            (root / "src" / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
            (root / "runtime_out").mkdir()
            (root / "runtime_out" / "committed.txt").write_text("baseline\n", encoding="utf-8")
            _init_repo(root)
            _commit_all(root, "initial commit")

            _git(root, "checkout", "-b", "feat/skip-dirs-verify")
            (root / "src" / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
            _commit_all(root, "update value")

            receipt_md = ext_dir / "receipt.md"
            rc_gen, _og, eg = _run_rp_cli(
                ["--repo-root", str(root), "--base-ref", "main", "--output", str(receipt_md)]
            )
            self.assertEqual(rc_gen, 0, eg)

            # 1. Untracked runtime directories inside configured rule0.skip_dirs pass --verify-receipt & generation
            (root / "build" / "sub").mkdir(parents=True)
            (root / "build" / "sub" / "artifact.bin").write_text("bin\n", encoding="utf-8")
            (root / ".venv").mkdir()
            (root / ".venv" / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
            (root / "runtime_out" / "untracked_run.json").write_text('{"ok": true}\n', encoding="utf-8")
            (root / "artifacts" / "local").mkdir(parents=True)
            (root / "artifacts" / "local" / "cache.txt").write_text("cached\n", encoding="utf-8")

            ver_ok = verify_review_receipt(root, receipt_md, expected_base_ref="main")
            self.assertTrue(ver_ok["ok"], ver_ok["errors"])
            rc_ver_cli, _ov, ev = _run_rp_cli(
                ["--repo-root", str(root), "--base-ref", "main", "--verify-receipt", str(receipt_md)]
            )
            self.assertEqual(rc_ver_cli, 0, ev)

            # 2. Untracked file outside skip_dirs fails closed with [ReceiptDirtyTree]
            scratch = root / "scratch.txt"
            scratch.write_text("stray\n", encoding="utf-8")
            ver_scratch = verify_review_receipt(root, receipt_md, expected_base_ref="main")
            self.assertFalse(ver_scratch["ok"])
            self.assertTrue(any("[ReceiptDirtyTree]" in e for e in ver_scratch["errors"]), ver_scratch["errors"])
            scratch.unlink()

            # 3. Untracked sibling outside multi-segment skip_dirs prefix fails closed
            sibling = root / "artifacts" / "stray.txt"
            sibling.write_text("stray\n", encoding="utf-8")
            ver_sib = verify_review_receipt(root, receipt_md, expected_base_ref="main")
            self.assertFalse(ver_sib["ok"])
            self.assertTrue(any("[ReceiptDirtyTree]" in e for e in ver_sib["errors"]), ver_sib["errors"])
            sibling.unlink()

            # 4. Untracked symlink inside untracked parent matching a skip_dirs prefix fails closed (#325 S1)
            import shutil
            from unittest import mock
            from rule0._review_pillars import _dir_tree_contains_only_skip_dirs

            shutil.rmtree(root / "artifacts")
            (root / "artifacts").mkdir()
            (root / "artifacts" / "local").symlink_to(root / "src")
            ver_symlink_skip = verify_review_receipt(root, receipt_md, expected_base_ref="main")
            self.assertFalse(ver_symlink_skip["ok"])
            self.assertTrue(
                any("[ReceiptDirtyTree]" in e for e in ver_symlink_skip["errors"]),
                ver_symlink_skip["errors"],
            )
            (root / "artifacts" / "local").unlink()
            (root / "artifacts" / "local").mkdir()
            (root / "artifacts" / "local" / "cache.txt").write_text("cached\n", encoding="utf-8")

            # 5. Unreadable subdirectory during os.walk (onerror callback) fails closed (#325 S1)
            def _failing_walk(top: Path, *, followlinks: bool = False, onerror=None):
                _ = (top, followlinks)
                if onerror is not None:
                    onerror(PermissionError("simulated unreadable subdir"))
                yield (str(root / "artifacts"), ["local"], [])

            with mock.patch("rule0._review_pillars.os.walk", side_effect=_failing_walk):
                self.assertFalse(
                    _dir_tree_contains_only_skip_dirs(root, "artifacts", set(), ("artifacts/local",))
                )

            # 6. POSIX literal-backslash filename spoofing a skip_dirs prefix fails closed (#325 S2)
            if os.name != "nt":
                spoof = root / "build\\evil.py"
                spoof.write_text("SPOOF = 1\n", encoding="utf-8")
                ver_spoof = verify_review_receipt(root, receipt_md, expected_base_ref="main")
                self.assertFalse(ver_spoof["ok"])
                self.assertTrue(
                    any("[ReceiptDirtyTree]" in e for e in ver_spoof["errors"]),
                    ver_spoof["errors"],
                )
                spoof.unlink()

            # 7. Modified tracked file inside a skip_dirs directory STILL fails closed with [ReceiptDirtyTree]
            (root / "runtime_out" / "committed.txt").write_text("mutated\n", encoding="utf-8")
            ver_tracked_in_skip = verify_review_receipt(root, receipt_md, expected_base_ref="main")
            self.assertFalse(ver_tracked_in_skip["ok"])
            self.assertTrue(
                any("[ReceiptDirtyTree]" in e for e in ver_tracked_in_skip["errors"]),
                ver_tracked_in_skip["errors"],
            )
            # Even passing --allow-dirty on CLI must NOT allow --verify-receipt to bypass tracked edits
            rc_allow_dirty, _oa, ea = _run_rp_cli(
                ["--repo-root", str(root), "--base-ref", "main", "--allow-dirty", "--verify-receipt", str(receipt_md)]
            )
            self.assertEqual(rc_allow_dirty, 1)
            self.assertIn("[ReceiptDirtyTree]", ea)


if __name__ == "__main__":
    unittest.main()
