"""Dual-profile regression tests for Cold-Audit P0-P2 hardening fixes.

Covers:
  1. P0: Canonical `git diff` prefix/ext-diff pinning (`build_canonical_git_diff_cmd`) across
     `guard.py`, `_guard_layer_gravity.py`, `_guard_test_mutation.py`, and `scorecard.py`
     under user `diff.noprefix=true` and `diff.mnemonicPrefix=true`.
  2. P1: `collect_diff_name_status` `diff.renames=false` pinning + `classify_boundary_hotspots`
     & `_review_cold_audit.py` rename defense-in-depth on `git mv` (Profile B monorepo).
  3. P1: `verify_review_receipt` `base_ref` alias fallback (`main` -> `origin/main`) in CI
     clones containing `tests/`.
  4. P2: Receipt schema `"const"` enforcement & `validate_cold_audit_attestation` schema parity
     (required `notes`, `additionalProperties: false`, fail-closed `INVALID_ATTESTATION`).
  5. P2: Antigravity & managed Git hook venv Python loop checks `import rule0` before `exec`.
  6. P2: Guard Stop-hook atomic stamp write & non-numeric `invocationNum` resilience.
  7. P2: `_review_pillars.py` multi-segment `skip_dirs` filtering for hotspots & test nodes.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

from rule0 import guard, review_pack
from rule0._cli_harnesses import build_antigravity_guard_command, render_managed_hook
from rule0._guard_context import parse_zero_invocation_num
from rule0._guard_layer_gravity import audit_diff_layer_gravity
from rule0._guard_test_mutation import collect_diff_changed_src_lines
from rule0._review_cold_audit import (
    build_cold_audit_attestation,
    evaluate_cold_audit_gate,
    validate_cold_audit_attestation,
)
from rule0._review_pillars import (
    _collect_diff_added_rule0_ok_hotspots,
    _collect_diff_touched_test_nodes,
    collect_diff_name_status,
)
from rule0._review_render import FALLBACK_REVIEW_RECEIPT_SCHEMA, validate_review_receipt_schema
from rule0.config import ProjectConfig, build_canonical_git_diff_cmd, load_config

REPO_ROOT = Path(__file__).resolve().parent.parent
CANONICAL_SCHEMA = json.loads(
    (REPO_ROOT / "spec" / "schemas" / "review_receipt.schema.json").read_text(encoding="utf-8")
)


def _git(cwd: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
        timeout=15.0,
    )
    return proc.stdout.strip()


def _commit_all(cwd: Path, msg: str) -> str:
    _git(cwd, "add", "-A")
    _git(cwd, "commit", "-m", msg)
    return _git(cwd, "rev-parse", "HEAD")


class TestColdAuditHardeningDualProfile(unittest.TestCase):
    def test_diff_guards_immune_to_git_noprefix_and_mnemonic_prefix_profile_a(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _git(root, "init", "-b", "main")
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "prefix-test",
                        "rule0": {
                            "scan_dirs": ["src"],
                            "strict_src_dirs": ["src"],
                            "layer_gravity": {
                                "stacks": {
                                    "app": [
                                        {"name": "db", "paths": ["src/db/*.py"]},
                                        {"name": "api", "paths": ["src/api.py"]},
                                    ]
                                },
                                "forbidden_imports_above_layer": [
                                    {"stack": "app", "layer": "db", "modules": ["sqlite3"]}
                                ],
                            },
                        },
                        "test_audit": {"test_dirs": ["tests"]},
                    }
                ),
                encoding="utf-8",
            )
            (root / "src" / "api.py").write_text(
                "def compute(x: int) -> int:\n    return x\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_api.py").write_text(
                "import unittest\nfrom src.api import compute\n\n"
                "class TestApi(unittest.TestCase):\n"
                "    def test_compute(self):\n"
                "        self.assertEqual(compute(2), 2)\n",
                encoding="utf-8",
            )
            _commit_all(root, "base")

            # Introduce Rule 0 broad-except, Layer Gravity sqlite3 import, and mutable branch
            (root / "src" / "api.py").write_text(
                "import sqlite3\n\n"
                "def compute(x: int) -> int:\n"
                "    try:\n"
                "        if x > 0:\n"
                "            return x + 1\n"
                "        return 0\n"
                "    except Exception:\n"
                "        pass\n"
                "    return -1\n",
                encoding="utf-8",
            )
            cfg = load_config(root, require_config=True)

            for git_cfg_key in ("diff.noprefix", "diff.mnemonicPrefix"):
                _git(root, "config", "diff.noprefix", "false")
                _git(root, "config", "diff.mnemonicPrefix", "false")
                _git(root, "config", git_cfg_key, "true")

                diff_viols = guard.audit_diff_rule0_invariants(root, base_ref="main", config=cfg, use_cache=False)
                self.assertTrue(
                    any("broad" in v.lower() or "except" in v.lower() for v in diff_viols),
                    f"{git_cfg_key}=true bypassed guard diff check: {diff_viols}",
                )

                lg_viols = audit_diff_layer_gravity(root, cfg, resolved_base="main")
                self.assertTrue(
                    any("LayerGravityImport" in v and "sqlite3" in v for v in lg_viols),
                    f"{git_cfg_key}=true bypassed layer_gravity diff check: {lg_viols}",
                )

                _mb, mut_lines = collect_diff_changed_src_lines(
                    root, base_ref="main", strict_src_dirs=("src",)
                )
                self.assertIn("src/api.py", mut_lines, f"{git_cfg_key}=true broke mutation diff lines: {mut_lines}")
                self.assertTrue(mut_lines["src/api.py"], mut_lines)

            cmd = build_canonical_git_diff_cmd(root, ["--unified=0"])
            self.assertIn("diff.noprefix=false", cmd)
            self.assertIn("diff.mnemonicPrefix=false", cmd)
            self.assertIn("diff.renames=false", cmd)
            self.assertIn("--no-ext-diff", cmd)

    def test_git_mv_boundary_and_cold_audit_cannot_be_bypassed_profile_b(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _git(root, "init", "-b", "main")
            _git(root, "config", "diff.renames", "true")
            (root / ".agents").mkdir()
            (root / "backend" / "src").mkdir(parents=True)
            (root / "frontend" / "src").mkdir(parents=True)
            (root / "docs").mkdir()
            (root / "enforcement" / "git-hooks").mkdir(parents=True)
            (root / "tests").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "profile-b-rename",
                        "rule0": {
                            "scan_dirs": ["backend/src"],
                            "strict_src_dirs": ["backend/src"],
                            "cold_audit_policy": "enforce",
                            "cold_audit_min_prod_loc": 500,
                        },
                        "test_audit": {"test_dirs": ["tests"]},
                    }
                ),
                encoding="utf-8",
            )
            (root / "enforcement" / "git-hooks" / "pre-commit").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (root / "docs" / "draft.py").write_text("def prod_fn(x: int) -> int:\n    return x * 2\n", encoding="utf-8")
            (root / "frontend" / "src" / "app.ts").write_text("export const x = 1;\n", encoding="utf-8")
            (root / "tests" / "test_ok.py").write_text(
                "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(1, 1)\n",
                encoding="utf-8",
            )
            base_sha = _commit_all(root, "base")

            _git(root, "checkout", "-b", "feat/rename-bypass-attempt")
            _git(root, "mv", "enforcement/git-hooks/pre-commit", "docs/old_hook.txt")
            _git(root, "mv", "docs/draft.py", "backend/src/prod_mod.py")
            head_sha = _commit_all(root, "refactor: move hook and promote draft")

            # collect_diff_name_status pins diff.renames=false so moves surface as D + A
            entries = collect_diff_name_status(root, base_sha, head_sha)
            statuses = {(st, new_p) for st, _old_p, new_p in entries}
            self.assertIn(("D", "enforcement/git-hooks/pre-commit"), statuses)
            self.assertIn(("A", "backend/src/prod_mod.py"), statuses)

            rec = review_pack.build_review_receipt(root, base_ref="main")
            hs_kinds = {(h["kind"], h["path"]) for h in rec["attention_hotspots"]}
            self.assertIn(("security_or_hook_boundary", "enforcement/git-hooks/pre-commit"), hs_kinds)
            cold = rec["cold_audit"]
            self.assertTrue(cold["triggered"], cold)
            self.assertFalse(cold["ok"], cold)
            self.assertEqual(cold["status"], "MISSING_ATTESTATION")
            self.assertIn("backend/src/prod_mod.py", cold["new_prod_modules"])

            # Defense-in-depth: classify_boundary_hotspots also inspects old_p if raw R100 entry is passed
            direct_hs = review_pack.classify_boundary_hotspots(
                root,
                merge_base_sha=base_sha,
                git_head_sha=head_sha,
                diff_entries=[("R100", "enforcement/git-hooks/pre-commit", "docs/old_hook.txt")],
                nodes_by_id={},
                test_dirs=("tests",),
            )
            self.assertTrue(
                any(
                    h["kind"] == "security_or_hook_boundary" and h["path"] == "enforcement/git-hooks/pre-commit"
                    for h in direct_hs
                ),
                direct_hs,
            )

    def test_verify_receipt_base_ref_alias_fallback_with_tests_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base_td = Path(td).resolve()
            bare = base_td / "origin.git"
            dev = base_td / "dev"
            ci = base_td / "ci"
            receipt_file = base_td / "receipt.md"

            _git(base_td, "init", "--bare", str(bare))
            _git(base_td, "clone", str(bare), str(dev))
            _git(dev, "checkout", "-b", "main")
            (dev / ".agents").mkdir()
            (dev / "src").mkdir()
            (dev / "tests").mkdir()
            (dev / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "alias-ci-demo",
                        "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
                        "test_audit": {"test_dirs": ["tests"]},
                    }
                ),
                encoding="utf-8",
            )
            (dev / "src" / "math_ops.py").write_text("def double(n: int) -> int:\n    return n * 2\n", encoding="utf-8")
            (dev / "tests" / "test_math.py").write_text(
                "import unittest\nfrom src.math_ops import double\n\n"
                "class TestMath(unittest.TestCase):\n"
                "    def test_double(self):\n"
                "        self.assertEqual(double(3), 6)\n",
                encoding="utf-8",
            )
            _commit_all(dev, "base")
            _git(dev, "push", "-u", "origin", "main")

            _git(dev, "checkout", "-b", "feat/alias")
            (dev / "src" / "math_ops.py").write_text("def double(n: int) -> int:\n    return n + n\n", encoding="utf-8")
            _commit_all(dev, "feat: add instead of multiply")
            _git(dev, "push", "-u", "origin", "feat/alias")

            # Developer generates receipt locally against `main`
            rec = review_pack.build_review_receipt(dev, base_ref="main")
            receipt_file.write_text(review_pack.render_review_receipt_markdown(rec), encoding="utf-8")

            # CI clone checks out PR branch without a local `main` branch (only `origin/main`)
            _git(base_td, "clone", "--branch", "feat/alias", str(bare), str(ci))
            ver = review_pack.verify_review_receipt(ci, receipt_path=receipt_file, expected_base_ref="origin/main")
            self.assertTrue(ver["ok"], ver["errors"])

    def test_receipt_schema_const_and_cold_audit_attestation_parity(self) -> None:
        head = "a" * 40
        mb = "b" * 40
        diff_sha = "c" * 64
        valid_att = build_cold_audit_attestation(
            git_head_sha=head,
            base_ref="main",
            merge_base_sha=mb,
            diff_sha256=diff_sha,
            findings_p0=0,
            findings_p1=0,
            notes="clean",
        )
        self.assertEqual(
            validate_cold_audit_attestation(
                valid_att,
                expected_head_sha=head,
                expected_merge_base_sha=mb,
                expected_diff_sha256=diff_sha,
                expected_base_ref="main",
            ),
            [],
        )

        # Negative parity: missing `notes` and extra unknown key both rejected fail-closed
        missing_notes = {k: v for k, v in valid_att.items() if k != "notes"}
        errs_missing = validate_cold_audit_attestation(
            missing_notes,
            expected_head_sha=head,
            expected_merge_base_sha=mb,
            expected_diff_sha256=diff_sha,
        )
        self.assertTrue(any("notes" in e for e in errs_missing), errs_missing)

        extra_key_att = {**valid_att, "extra_field": "unexpected"}
        errs_extra = validate_cold_audit_attestation(
            extra_key_att,
            expected_head_sha=head,
            expected_merge_base_sha=mb,
            expected_diff_sha256=diff_sha,
        )
        self.assertTrue(any("extra_field" in e for e in errs_extra), errs_extra)

        # Schema validator enforces `const` on cold_audit.attestation.schema_version
        bad_const_receipt = {
            "schema_version": "1.0",
            "git_head_sha": head,
            "base_ref": "main",
            "merge_base_sha": mb,
            "diff_sha256": diff_sha,
            "risk_tier": 0,
            "risk_reasons": ["ok"],
            "attention_hotspots": [],
            "pillar_design": {
                "ok": True,
                "workflow_mode": "iterative",
                "lineage": [],
                "boundaries": {
                    "ok": True,
                    "graph_import_violations": [],
                    "module_coverage_violations": [],
                    "polyglot_root_violations": [],
                },
                "api_drift": {
                    "ok": True,
                    "changed_symbols": [],
                    "changed_schemas": [],
                    "no_spec_change_ack": False,
                    "violations": [],
                },
                "tamper_alerts": {
                    "amended_accepted_specs": [],
                    "anti_spec_or_trigger_edits": [],
                    "touched_hazards": [],
                },
                "index_hygiene": {
                    "ok": True,
                    "index_fresh": True,
                    "pending_fragments": [],
                    "violations": [],
                },
                "violations": [],
            },
            "pillar_testing": {
                "ok": True,
                "verified_test_nodes": [],
                "negative_test_nodes": [],
                "added_rule0_ok_count": 0,
                "deleted_or_skipped_tests": [],
                "mock_targets": [],
                "static_audit": None,
                "mutation_audit": None,
                "violations": [],
            },
            "pillar_evaluation": {
                "applicable": False,
                "ok": True,
                "status": "NOT_APPLICABLE",
                "baseline_run_id": None,
                "candidate_run_id": None,
                "split_audit_status": "NOT_APPLICABLE",
                "env_world_sha256_match": None,
                "git_dirty": None,
                "layer_diffs": None,
                "violations": [],
            },
            "cold_audit": {
                "policy": "enforce",
                "triggered": True,
                "triggers": ["new_prod_module:src/a.py"],
                "added_prod_loc": 10,
                "new_prod_modules": ["src/a.py"],
                "attestation": {**valid_att, "schema_version": "999.0"},
                "ok": True,
                "status": "PASSED",
                "violations": [],
            },
            "receipt_sha256": "d" * 64,
        }
        for schema in (CANONICAL_SCHEMA, FALLBACK_REVIEW_RECEIPT_SCHEMA):
            errs = validate_review_receipt_schema(bad_const_receipt, schema=schema)
            self.assertTrue(any("!= const '1.0'" in e for e in errs), errs)

        # evaluate_cold_audit_gate returns INVALID_ATTESTATION with attestation=None (no schema crash)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _git(root, "init", "-b", "main")
            (root / "src").mkdir()
            (root / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
            s1 = _commit_all(root, "base")
            (root / "src" / "a.py").write_text("x = 2\n", encoding="utf-8")
            s2 = _commit_all(root, "chg")
            cfg = ProjectConfig()
            res = evaluate_cold_audit_gate(
                root,
                cfg,
                merge_base_sha=s1,
                git_head_sha=s2,
                diff_sha256=diff_sha,
                diff_entries=[("M", "src/a.py", "src/a.py")],
                attention_hotspots=[],
                added_rule0_ok_count=0,
                attestation=extra_key_att,
            )
            self.assertFalse(res["ok"])
            self.assertEqual(res["status"], "INVALID_ATTESTATION")
            self.assertIsNone(res["attestation"])

    def test_hooks_probe_import_rule0_before_exec_and_guard_resilience(self) -> None:
        ag_cmd = build_antigravity_guard_command((".venv",))
        self.assertIn('"$py" -c "import rule0" >/dev/null 2>&1', ag_cmd)
        hook_script = render_managed_hook("pre-commit")
        self.assertIn('"$py_cand" -c "import rule0" >/dev/null 2>&1', hook_script)

        # Live shell test on POSIX: venv Python lacking rule0 must fall through rather than failing immediately
        if os.name != "nt":
            with tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                _git(root, "init", "-b", "main")
                fake_bin = root / ".venv" / "bin"
                fake_bin.mkdir(parents=True)
                fake_py = fake_bin / "python"
                # Fake python that exits 1 on `import rule0` (simulating app-only venv)
                fake_py.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
                fake_py.chmod(fake_py.stat().st_mode | stat.S_IXUSR)

                fallback_bin = root / "fallback_bin"
                fallback_bin.mkdir()
                fake_rule0 = fallback_bin / "rule0"
                fake_rule0.write_text('#!/bin/sh\necho "FALLBACK_OK:$*"\nexit 0\n', encoding="utf-8")
                fake_rule0.chmod(fake_rule0.stat().st_mode | stat.S_IXUSR)

                proc = subprocess.run(
                    ["sh", "-c", ag_cmd],
                    cwd=root,
                    env={**os.environ, "PATH": f"{fallback_bin}:/usr/bin:/bin"},
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=10.0,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn("FALLBACK_OK:guard --repo-root", proc.stdout)

        # Finding #8: non-numeric invocationNum does not raise ValueError; atomic stamp leaves no .tmp
        self.assertFalse(parse_zero_invocation_num("not-a-number"))
        self.assertTrue(parse_zero_invocation_num(0))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            out = guard.handle_hook_payload(
                {"hookEventName": "PreInvocation", "invocationNum": "not-a-number"},
                repo_root=root,
                config=ProjectConfig(),
            )
            self.assertEqual(out, {})
            stamp_p = root / ".git" / "rule0_last_green.sha256"
            guard._write_stamp_atomic(stamp_p, "abc123")
            self.assertEqual(stamp_p.read_text(encoding="utf-8"), "abc123")
            self.assertEqual(list(stamp_p.parent.glob("*.tmp.*")), [])

    def test_review_pillars_multi_segment_skip_dirs_filtering(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _git(root, "init", "-b", "main")
            (root / "tests" / "vendor" / "gen").mkdir(parents=True)
            (root / "tests" / "test_keep.py").write_text("x = 1\n", encoding="utf-8")
            base_sha = _commit_all(root, "base")

            (root / "tests" / "vendor" / "gen" / "test_skip.py").write_text(
                "def test_ignored():\n    x = 1  # rule0-ok: vendor\n    assert x == 1\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_keep.py").write_text(
                "def test_kept():\n    x = 1  # rule0-ok: kept\n    assert x != 0\n",
                encoding="utf-8",
            )
            head_sha = _commit_all(root, "add tests")
            entries = collect_diff_name_status(root, base_sha, head_sha)

            hotspots = _collect_diff_added_rule0_ok_hotspots(
                root,
                merge_base_sha=base_sha,
                git_head_sha=head_sha,
                diff_entries=entries,
                skip_dirs={"tests/vendor/gen"},
            )
            self.assertEqual([h["path"] for h in hotspots], ["tests/test_keep.py"])

            pos_nodes, neg_nodes = _collect_diff_touched_test_nodes(
                root,
                git_head_sha=head_sha,
                diff_entries=entries,
                test_dirs=("tests",),
                skip_dirs={"tests/vendor/gen"},
            )
            self.assertEqual(pos_nodes, ["tests/test_keep.py::test_kept"])
            self.assertEqual(neg_nodes, ["tests/test_keep.py::test_kept"])


if __name__ == "__main__":
    unittest.main()
