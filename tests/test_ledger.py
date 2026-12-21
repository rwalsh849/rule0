"""Unit tests for rule0.ledger JSONL ledger, provenance, and golden checkpoint vault."""

from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
import unittest

from rule0.ledger import (
    audit_ledger_prf1,
    audit_ledger_split_provenance,
    check_metrics_prf1_consistency,
    collect_git_provenance,
    detect_suspicious_metric_jumps,
    flatten_numeric_metrics,
    load_ledger_entries,
    lock_checkpoint,
    restore_locked_checkpoint,
    sanitize_mlflow_key,
    upsert_experiment_run,
    verify_eval_against_locked_checkpoint,
    verify_ledger_file,
    verify_locked_checkpoints,
)
from rule0.split_audit import compute_split_audit_sha256


class TestLedgerCore(unittest.TestCase):
    def test_strict_finite_json_and_upsert_idempotency(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ledger = Path(td) / "experiment_ledger.jsonl"
            with self.assertRaises(ValueError):
                upsert_experiment_run(
                    {"run_id": "bad-nan", "status": "ablation", "metrics": {"score": float("nan")}},
                    ledger_path=ledger,
                )

            upsert_experiment_run(
                {"run_id": "run-001", "status": "baseline", "metrics": {"f1": 0.8123456}},
                ledger_path=ledger,
            )
            upsert_experiment_run(
                {"run_id": "run-001", "status": "promoted", "metrics": {"f1": 0.901}},
                ledger_path=ledger,
            )
            rows = load_ledger_entries(ledger)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["status"], "promoted")
            self.assertEqual(rows[0]["metrics"]["f1"], 0.901)
            self.assertTrue(verify_ledger_file(ledger)["ok"])

    def test_checkpoint_vault_lock_verify_tamper_and_restore(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bench = root / "bench"
            vault = root / "vault"
            (root / "models").mkdir()
            bench.mkdir()

            artifact = root / "models" / "detector.bin"
            artifact.write_bytes(b"golden-weights-v1")

            ledger = bench / "experiment_ledger.jsonl"
            upsert_experiment_run(
                {"run_id": "run-gold", "status": "promoted", "metrics": {"mAP": 0.92}},
                ledger_path=ledger,
            )
            entry = lock_checkpoint(
                "gold_v1",
                run_id="run-gold",
                component="detector",
                artifact_relpaths=["models/detector.bin"],
                bench_dir=bench,
                repo_root=root,
                vault_root=vault,
            )
            self.assertEqual(entry["lock_id"], "gold_v1")
            self.assertTrue(verify_locked_checkpoints(bench, vault_root=vault, require_vault_files=True)["ok"])

            # Protected run_id cannot be overwritten silently
            with self.assertRaises(ValueError):
                upsert_experiment_run(
                    {"run_id": "run-gold", "status": "ablation", "metrics": {"mAP": 0.5}},
                    ledger_path=ledger,
                )

            # Corrupt working copy and restore cleanly from read-only vault
            artifact.write_bytes(b"corrupted-experiment")
            restored = restore_locked_checkpoint("gold_v1", bench_dir=bench, repo_root=root, vault_root=vault)
            self.assertEqual(restored, ["models/detector.bin"])
            self.assertEqual(artifact.read_bytes(), b"golden-weights-v1")

    def test_git_provenance_and_metric_flattening(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "t@e.com"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "T"], check=True, capture_output=True)
            (root / "src").mkdir()
            (root / "src" / "a.py").write_text("A = 1\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "init"], check=True, capture_output=True)

            clean_prov = collect_git_provenance(root, watch_paths=("src",))
            self.assertFalse(clean_prov["git_tree_dirty"])
            self.assertTrue(len(clean_prov["git_commit_sha"]) >= 7)

            (root / "src" / "a.py").write_text("A = 2\n", encoding="utf-8")
            dirty_prov = collect_git_provenance(root, watch_paths=("src",))
            self.assertTrue(dirty_prov["git_tree_dirty"])
            self.assertTrue(bool(dirty_prov["code_diff_sha256"]))

        flat = flatten_numeric_metrics({"eval": {"p@1": 0.95, "flag": True, "bad": float("inf")}})
        self.assertEqual(flat, {"eval.p_at_1": 0.95})
        self.assertEqual(sanitize_mlflow_key("a<->b %"), "a_vs_b_pct")

    def test_lock_and_verify_prefer_default_ledger_jsonl_filename(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bench = root / "experiments"
            vault = root / "vault"
            (root / "models").mkdir()
            bench.mkdir()
            artifact = root / "models" / "m.bin"
            artifact.write_bytes(b"weights")
            ledger = bench / "ledger.jsonl"
            upsert_experiment_run(
                {"run_id": "run-std", "status": "promoted", "metrics": {"acc": 0.91}},
                ledger_path=ledger,
            )
            lock_checkpoint(
                "std_v1",
                run_id="run-std",
                component="model",
                artifact_relpaths=["models/m.bin"],
                bench_dir=bench,
                repo_root=root,
                vault_root=vault,
            )
            self.assertTrue(verify_locked_checkpoints(bench, vault_root=vault, require_vault_files=True)["ok"])

    def test_prf1_harmonic_mean_consistency_guard(self) -> None:
        # Exact motivating mixed-matcher defect from Issue #13
        bad_metrics = {
            "precision_at_035": 0.8037,
            "recall_at_035": 0.4538,
            "f1_at_035": 0.6531,
        }
        issues = check_metrics_prf1_consistency(bad_metrics, run_id="run-mix")
        self.assertEqual(len(issues), 1)
        self.assertIn("[LedgerPrecisionRecallF1Mismatch]", issues[0])
        self.assertIn("expected_f1=0.5801", issues[0])

        # Valid fraction, zero, percentage, prefixed, unqualified, nested, and partial keys pass
        good_metrics = {
            "precision_at_035": 0.8037,
            "recall_at_035": 0.4538,
            "f1_at_035": 0.5801,
            "iou50_precision_at_035": 0.8037,
            "iou50_recall_at_035": 0.4538,
            "iou50_f1_at_035": 0.5801,
            "precision": 0.0,
            "recall": 0.0,
            "f1": 0.0,
            "only_precision_at_090": 0.99,
            "val": {"macro_precision": 80.4, "macro_recall": 45.4, "macro_f1": 58.0},
        }
        self.assertEqual(check_metrics_prf1_consistency(good_metrics, run_id="run-ok"), [])

        # Percentage mismatch, bool/string member, and nested mismatch all fail closed
        self.assertEqual(
            len(check_metrics_prf1_consistency({"precision": 80.4, "recall": 45.4, "f1": 65.3}, run_id="pct-bad")),
            1,
        )
        self.assertEqual(
            len(check_metrics_prf1_consistency({"precision": 0.8, "recall": 0.8, "f1": True}, run_id="bool-bad")),
            1,
        )
        self.assertEqual(
            len(
                check_metrics_prf1_consistency(
                    {"nested": {"precision_at_05": 0.9, "recall_at_05": 0.1, "f1_at_05": 0.5}},
                    run_id="nested-bad",
                )
            ),
            1,
        )

        with tempfile.TemporaryDirectory() as td:
            ledger = Path(td) / "ledger.jsonl"
            # upsert_experiment_run fails closed before writing
            with self.assertRaises(ValueError) as ctx:
                upsert_experiment_run(
                    {"run_id": "run-bad", "status": "ablation", "metrics": bad_metrics},
                    ledger_path=ledger,
                )
            self.assertIn("[LedgerPrecisionRecallF1Mismatch]", str(ctx.exception))
            self.assertFalse(ledger.exists())

            # Raw JSONL row with mismatch fails both verify_ledger_file and audit_ledger_prf1
            upsert_experiment_run(
                {"run_id": "run-good", "status": "baseline", "metrics": good_metrics},
                ledger_path=ledger,
            )
            with ledger.open("a", encoding="utf-8") as fh:
                fh.write(
                    '{"run_id": "run-legacy-bad", "status": "ablation", '
                    '"metrics": {"precision_at_035": 0.8037, "recall_at_035": 0.4538, "f1_at_035": 0.6531}}\n'
                )
            vres = verify_ledger_file(ledger)
            self.assertFalse(vres["ok"])
            self.assertTrue(any("[LedgerPrecisionRecallF1Mismatch]" in x for x in vres["issues"]))
            self.assertTrue(any("[LedgerPrecisionRecallF1Mismatch]" in x for x in audit_ledger_prf1(ledger)))

    def test_checkpoint_train_groups_split_provenance_gate_and_jump_advisory(self) -> None:
        def _make_clean_audit(train_groups: list[str], eval_groups: list[str], train_count: int = 100) -> dict:
            blk = {
                "schema_version": "1.0",
                "zero_leakage_verified": True,
                "hash_algorithm": "sha256",
                "train_count": train_count,
                "eval_count": 20,
                "train_groups": train_groups,
                "eval_groups": eval_groups,
                "train_split_manifest_sha256": "abc123",
                "eval_split_manifest_sha256": "def456",
                "content_hash_overlaps": 0,
                "group_overlaps": 0,
                "perceptual_overlaps": 0,
                "issues": [],
            }
            blk["audit_sha256"] = compute_split_audit_sha256(blk)
            return blk

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bench = root / "experiments"
            vault = root / "vault"
            (root / "models").mkdir()
            bench.mkdir()
            model = root / "models" / "det.bin"
            model.write_bytes(b"det-weights")
            ledger = bench / "ledger.jsonl"

            clean_sa = _make_clean_audit(["site_a", "site_b"], ["site_holdout"])
            upsert_experiment_run(
                {
                    "run_id": "base-clean",
                    "status": "baseline",
                    "params": {"architecture": "det_v1", "imgsz": 640},
                    "metrics": {"map50": 0.3940},
                    "split_audit": clean_sa,
                },
                ledger_path=ledger,
            )
            upsert_experiment_run(
                {
                    "run_id": "jump-suspect",
                    "status": "promoted",
                    "params": {"architecture": "det_v1", "imgsz": 640},
                    "metrics": {"map50": 0.8351},
                },
                ledger_path=ledger,
            )
            upsert_experiment_run(
                {
                    "run_id": "jump-explained-res",
                    "status": "ablation",
                    "params": {"architecture": "det_v1", "imgsz": 1280},
                    "metrics": {"map50": 0.85},
                },
                ledger_path=ledger,
            )

            # Checkpoint locks train_groups automatically from split_audit and verifies eval disjointness
            lk = lock_checkpoint(
                "base_v1",
                run_id="base-clean",
                component="detector",
                artifact_relpaths=["models/det.bin"],
                bench_dir=bench,
                repo_root=root,
                vault_root=vault,
            )
            self.assertEqual(lk["train_groups"], ["site_a", "site_b"])
            self.assertEqual(lk["train_split_manifest_sha256"], "abc123")
            self.assertTrue(verify_eval_against_locked_checkpoint("base_v1", ["site_c"], bench_dir=bench)["ok"])
            self.assertFalse(verify_eval_against_locked_checkpoint("base_v1", ["site_b"], bench_dir=bench)["ok"])

            # Ratcheted split_audit gate catches promoted run missing split_audit unless exempted
            viols = audit_ledger_split_provenance(ledger)
            self.assertTrue(any("[LedgerSplitAuditMissing]" in v and "jump-suspect" in v for v in viols))
            self.assertEqual(audit_ledger_split_provenance(ledger, legacy_run_ids=["jump-suspect"]), [])

            # Jump advisory flags unexplained +44pp jump on matched baseline, ignores imgsz change
            jumps = detect_suspicious_metric_jumps(ledger, jump_threshold_pp=20.0)
            self.assertEqual(len(jumps), 1)
            self.assertIn("jump-suspect", jumps[0])
            self.assertIn("[LedgerMetricJumpAdvisory]", jumps[0])

            # Bare string train_groups rejected in lock_checkpoint
            with self.assertRaises(ValueError):
                lock_checkpoint(
                    "bad_tg",
                    run_id="base-clean",
                    component="detector",
                    artifact_relpaths=["models/det.bin"],
                    train_groups="site_a",  # type: ignore[arg-type]
                    bench_dir=bench,
                    repo_root=root,
                    vault_root=vault,
                )

            # Tampered locked_checkpoints.json content_sha256 fails closed
            import json as _json

            lock_file = bench / "locked_checkpoints.json"
            ldoc = _json.loads(lock_file.read_text(encoding="utf-8"))
            ldoc["locks"][0]["train_groups"] = ["site_other"]
            lock_file.write_text(_json.dumps(ldoc), encoding="utf-8")
            tamp_res = verify_eval_against_locked_checkpoint("base_v1", ["site_a"], bench_dir=bench)
            self.assertFalse(tamp_res["ok"])
            self.assertIn("eval_group_count", tamp_res)
            self.assertTrue(any("content_sha256" in i for i in tamp_res["issues"]))

            # Unknown lock_id includes counts consistently
            unk_res = verify_eval_against_locked_checkpoint("nope", ["site_a"], bench_dir=bench)
            self.assertFalse(unk_res["ok"])
            self.assertIn("eval_group_count", unk_res)
            self.assertIn("train_group_count", unk_res)

    def test_cli_check_split_audit_and_check_jumps(self) -> None:
        from contextlib import redirect_stdout
        import io
        import json as _json

        from rule0.ledger import main as ledger_main

        with tempfile.TemporaryDirectory() as td:
            ledger = Path(td) / "ledger.jsonl"
            clean_sa = {
                "schema_version": "1.0",
                "zero_leakage_verified": True,
                "hash_algorithm": "sha256",
                "train_count": 50,
                "eval_count": 10,
                "train_groups": ["g1"],
                "eval_groups": ["g2"],
                "train_split_manifest_sha256": "aaa",
                "eval_split_manifest_sha256": "bbb",
                "content_hash_overlaps": 0,
                "group_overlaps": 0,
                "perceptual_overlaps": 0,
                "issues": [],
            }
            clean_sa["audit_sha256"] = compute_split_audit_sha256(clean_sa)
            upsert_experiment_run(
                {
                    "run_id": "base-1",
                    "status": "baseline",
                    "params": {"architecture": "m1"},
                    "metrics": {"f1": 0.40},
                    "split_audit": clean_sa,
                },
                ledger_path=ledger,
            )
            upsert_experiment_run(
                {
                    "run_id": "promo-1",
                    "status": "promoted",
                    "params": {"architecture": "m1"},
                    "metrics": {"f1": 0.72},
                },
                ledger_path=ledger,
            )

            buf_fail = io.StringIO()
            with redirect_stdout(buf_fail):
                rc_fail = ledger_main(["--ledger", str(ledger), "--check-split-audit"])
            self.assertEqual(rc_fail, 1)
            doc_fail = _json.loads(buf_fail.getvalue())
            self.assertFalse(doc_fail["ok"])
            self.assertTrue(any("promo-1" in v for v in doc_fail["violations"]))

            buf_ok = io.StringIO()
            with redirect_stdout(buf_ok):
                rc_ok = ledger_main(
                    ["--ledger", str(ledger), "--check-split-audit", "--legacy-run-id", "promo-1"]
                )
            self.assertEqual(rc_ok, 0)
            self.assertTrue(_json.loads(buf_ok.getvalue())["ok"])

            buf_jump = io.StringIO()
            with redirect_stdout(buf_jump):
                rc_jump = ledger_main(["--ledger", str(ledger), "--check-jumps", "--jump-threshold-pp", "5.0"])
            self.assertEqual(rc_jump, 0)
            doc_jump = _json.loads(buf_jump.getvalue())
            self.assertGreaterEqual(doc_jump["advisory_count"], 1)

    def test_prf1_skips_macro_weighted_harmonic_check_but_keeps_finite_and_binary_checks(self) -> None:
        from rule0.ledger import check_metrics_prf1_consistency

        # Mathematically valid macro/weighted metrics where F1 != harmonic mean(P, R)
        self.assertEqual(
            check_metrics_prf1_consistency(
                {
                    "macro_precision": 0.75,
                    "macro_recall": 0.75,
                    "macro_f1": 0.667,
                    "weighted_precision": 0.80,
                    "weighted_recall": 0.60,
                    "weighted_f1": 0.55,
                    "macro": {"precision": 0.75, "recall": 0.75, "f1": 0.667},
                }
            ),
            [],
        )
        # Non-finite / non-numeric values inside macro_* MUST still fail closed
        bad_macro = check_metrics_prf1_consistency(
            {"macro_precision": 0.75, "macro_recall": float("nan"), "macro_f1": 0.667}
        )
        self.assertTrue(any("LedgerPrecisionRecallF1Mismatch" in v for v in bad_macro), bad_macro)
        # Standard binary and micro_* triples MUST still enforce harmonic mean
        bad_micro = check_metrics_prf1_consistency(
            {"micro_precision": 0.90, "micro_recall": 0.90, "micro_f1": 0.50}
        )
        self.assertTrue(any("LedgerPrecisionRecallF1Mismatch" in v for v in bad_micro), bad_micro)

    def test_restore_locked_checkpoint_verifies_sha_and_confines_vault_relpath(self) -> None:
        import json as _json
        from rule0.ledger import (
            LOCKED_CHECKPOINTS_FILENAME,
            _lock_payload_for_hash,
            compute_canonical_json_sha256,
            lock_checkpoint,
            render_ledger_markdown,
            write_ledger_markdown,
        )

        with tempfile.TemporaryDirectory() as td:
            base = Path(td).resolve()
            repo = base / "repo"
            bench = repo / "experiments"
            vault = base / "vault"
            bench.mkdir(parents=True)
            artifact = repo / "model.bin"
            artifact.write_bytes(b"weights")
            ledger = bench / "ledger.jsonl"
            upsert_experiment_run(
                {"run_id": "r-lock", "status": "promoted", "metrics": {"f1": 0.85}},
                ledger_path=ledger,
            )
            lock_checkpoint(
                "lk-1",
                run_id="r-lock",
                component="core",
                artifact_relpaths=["model.bin"],
                bench_dir=bench,
                ledger_filename="ledger.jsonl",
                repo_root=repo,
                vault_root=vault,
            )
            manifest_path = bench / LOCKED_CHECKPOINTS_FILENAME
            orig_doc = _json.loads(manifest_path.read_text(encoding="utf-8"))

            # 1. Tampered content_sha256 fails closed
            bad_sha_doc = _json.loads(_json.dumps(orig_doc))
            bad_sha_doc["locks"][0]["content_sha256"] = "0" * 64
            manifest_path.write_text(_json.dumps(bad_sha_doc), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "content_sha256"):
                restore_locked_checkpoint("lk-1", bench_dir=bench, repo_root=repo, vault_root=vault)

            # 2. Traversal vault_relpath fails closed even when content_sha256 is recomputed
            escape_file = base / "secret.txt"
            escape_file.write_bytes(b"secret")
            trav_doc = _json.loads(_json.dumps(orig_doc))
            trav_doc["locks"][0]["artifacts"][0]["vault_relpath"] = "../../secret.txt"
            trav_doc["locks"][0]["content_sha256"] = compute_canonical_json_sha256(
                _lock_payload_for_hash(trav_doc["locks"][0])
            )
            manifest_path.write_text(_json.dumps(trav_doc), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "escapes vault_dir"):
                restore_locked_checkpoint("lk-1", bench_dir=bench, repo_root=repo, vault_root=vault)

            # 3. Deterministic Markdown ledger renderer & CLI
            md_out = bench / "LEDGER.md"
            md_text = render_ledger_markdown(load_ledger_entries(ledger), title="Demo Ledger")
            self.assertIn("# Demo Ledger", md_text)
            self.assertIn("`r-lock`", md_text)
            self.assertIn("f1=0.85", md_text)
            write_ledger_markdown(ledger, md_out, title="Demo Ledger")
            self.assertEqual(md_out.read_text(encoding="utf-8"), md_text)

            from contextlib import redirect_stdout
            import io
            from rule0.ledger import main as ledger_main
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = ledger_main(["--ledger", str(ledger), "--render-markdown", str(bench / "CLI_LEDGER.md")])
            self.assertEqual(rc, 0)
            self.assertTrue((bench / "CLI_LEDGER.md").is_file())

            # 4. render_ledger_markdown reads flat git_commit_sha / git_tree_dirty (matching collect_git_provenance)
            md_flat = render_ledger_markdown(
                [
                    {"run_id": "r-clean", "status": "baseline", "git_commit_sha": "abcdef1234567890", "git_tree_dirty": False},
                    {"run_id": "r-dirty", "status": "ablation", "git_commit_sha": "9999888877776666", "git_tree_dirty": True},
                ]
            )
            self.assertIn("`abcdef1234`", md_flat)
            self.assertNotIn("`abcdef1234` (dirty)", md_flat)
            self.assertIn("`9999888877` (dirty)", md_flat)

            # 5. verify_locked_checkpoints also confines vault_relpath inside vault_dir
            v_res = verify_locked_checkpoints(bench, vault_root=vault, ledger_filename="ledger.jsonl", require_vault_files=True)
            self.assertFalse(v_res["ok"])
            self.assertTrue(any("escapes vault_dir" in m for m in v_res["issues"]), v_res["issues"])

    def test_scoped_split_audit_gating_and_outcome_schema_drift(self) -> None:
        from contextlib import redirect_stdout
        import io
        import json as _json

        from rule0.ledger import main as ledger_main

        def _clean_sa() -> dict:
            blk = {
                "schema_version": "1.0",
                "zero_leakage_verified": True,
                "hash_algorithm": "sha256",
                "train_count": 40,
                "eval_count": 10,
                "train_groups": ["g_train"],
                "eval_groups": ["g_eval"],
                "train_split_manifest_sha256": "111",
                "eval_split_manifest_sha256": "222",
                "content_hash_overlaps": 0,
                "group_overlaps": 0,
                "perceptual_overlaps": 0,
                "issues": [],
            }
            blk["audit_sha256"] = compute_split_audit_sha256(blk)
            return blk

        with tempfile.TemporaryDirectory() as td:
            ledger = Path(td) / "ledger.jsonl"
            rows = [
                # Valid ML promoted row with split_audit
                {
                    "run_id": "ml-ok",
                    "status": "promoted",
                    "phase": "ml_eval",
                    "run_kind": "ml_eval",
                    "split_audit": _clean_sa(),
                },
                # ML promoted row missing split_audit
                {
                    "run_id": "ml-missing",
                    "status": "promoted",
                    "phase": "ml_train",
                    "run_kind": "ml_train",
                },
                # Non-ML promoted benchmark (no dataset split)
                {
                    "run_id": "sim-bench",
                    "status": "promoted",
                    "phase": "physics_sim",
                    "run_kind": "system_bench",
                },
                # Untagged promoted row
                {
                    "run_id": "untagged-promo",
                    "status": "promoted",
                },
                # Non-promoted row with benign outcome metadata (must NOT trigger drift)
                {
                    "run_id": "ablation-pass",
                    "status": "ablation",
                    "outcome": "pass",
                },
                # Canonical promoted row that also carries redundant outcome: promoted + valid split_audit
                {
                    "run_id": "ml-both-ok",
                    "status": "promoted",
                    "outcome": "promoted",
                    "phase": "ml_eval",
                    "run_kind": "ml_eval",
                    "split_audit": _clean_sa(),
                },
            ]
            ledger.write_text("\n".join(_json.dumps(r) for r in rows) + "\n", encoding="utf-8")

            # 1. Backwards-compatible default (all filters empty): flags ml-missing, sim-bench, untagged-promo
            default_viols = audit_ledger_split_provenance(ledger)
            self.assertEqual(len(default_viols), 3, default_viols)
            joined_default = "\n".join(default_viols)
            self.assertIn("ml-missing", joined_default)
            self.assertIn("sim-bench", joined_default)
            self.assertIn("untagged-promo", joined_default)
            self.assertNotIn("ml-ok", joined_default)
            self.assertNotIn("ml-both-ok", joined_default)
            self.assertNotIn("ablation-pass", joined_default)

            # 2. exempt_phases skips physics_sim but keeps ml-missing and untagged-promo fail-closed
            ex_phase_viols = audit_ledger_split_provenance(ledger, exempt_phases=["physics_sim"])
            self.assertEqual(len(ex_phase_viols), 2, ex_phase_viols)
            self.assertFalse(any("sim-bench" in v for v in ex_phase_viols))
            self.assertTrue(any("ml-missing" in v for v in ex_phase_viols))
            self.assertTrue(any("untagged-promo" in v for v in ex_phase_viols))

            # 3. exempt_run_kinds skips system_bench while keeping ml-missing and untagged-promo
            ex_kind_viols = audit_ledger_split_provenance(ledger, exempt_run_kinds=["system_bench"])
            self.assertEqual(len(ex_kind_viols), 2, ex_kind_viols)
            self.assertFalse(any("sim-bench" in v for v in ex_kind_viols))

            # 4. required_phases scopes strictly to matching phases
            req_phase_ok = audit_ledger_split_provenance(ledger, required_phases=["ml_eval"])
            self.assertEqual(req_phase_ok, [])
            req_phase_hit = audit_ledger_split_provenance(ledger, required_phases=["ml_eval", "ml_train"])
            self.assertEqual(len(req_phase_hit), 1, req_phase_hit)
            self.assertIn("ml-missing", req_phase_hit[0])

            # 5. required_run_kinds scopes strictly to matching run_kinds
            req_kind_ok = audit_ledger_split_provenance(ledger, required_run_kinds=["ml_eval"])
            self.assertEqual(req_kind_ok, [])
            req_kind_hit = audit_ledger_split_provenance(ledger, required_run_kinds=["ml_train"])
            self.assertEqual(len(req_kind_hit), 1, req_kind_hit)
            self.assertIn("ml-missing", req_kind_hit[0])

            # 6. Combined required_phases + exempt_run_kinds (exemption overrides required phase)
            combo_viols = audit_ledger_split_provenance(
                ledger,
                required_phases=["ml_train", "physics_sim"],
                exempt_run_kinds=["system_bench"],
            )
            self.assertEqual(len(combo_viols), 1, combo_viols)
            self.assertIn("ml-missing", combo_viols[0])

            # 7. Conjunctive required_phases + required_run_kinds
            conj_ok = audit_ledger_split_provenance(
                ledger,
                required_phases=["ml_train"],
                required_run_kinds=["ml_eval"],
            )
            self.assertEqual(conj_ok, [])

            # 8. Contradictory overlap & bare-string arguments fail closed with ValueError
            with self.assertRaises(ValueError):
                audit_ledger_split_provenance(ledger, required_phases=["ml_eval"], exempt_phases=["ml_eval"])
            with self.assertRaises(ValueError):
                audit_ledger_split_provenance(ledger, required_run_kinds=["ml_eval"], exempt_run_kinds=["ml_eval"])
            with self.assertRaises(ValueError):
                audit_ledger_split_provenance(ledger, required_phases="ml_eval")  # type: ignore[arg-type]

            # 9. CLI flags on rule0/ledger.py --check-split-audit
            buf_ok = io.StringIO()
            with redirect_stdout(buf_ok):
                rc_ok = ledger_main(
                    ["--ledger", str(ledger), "--check-split-audit", "--required-phase", "ml_eval"]
                )
            self.assertEqual(rc_ok, 0)
            self.assertTrue(_json.loads(buf_ok.getvalue())["ok"])

            buf_fail = io.StringIO()
            with redirect_stdout(buf_fail):
                rc_fail = ledger_main(
                    [
                        "--ledger",
                        str(ledger),
                        "--check-split-audit",
                        "--required-phase",
                        "ml_train",
                        "--exempt-run-kind",
                        "system_bench",
                    ]
                )
            self.assertEqual(rc_fail, 1)
            doc_fail = _json.loads(buf_fail.getvalue())
            self.assertFalse(doc_fail["ok"])
            self.assertTrue(any("ml-missing" in v for v in doc_fail["violations"]))

            # 10. Problem 2: fail-closed [LedgerSchemaDrift] on outcome-vs-status drift & bad types
            drift_ledger = Path(td) / "drift.jsonl"
            drift_rows = [
                {"run_id": "drift-missing-status", "outcome": "promoted"},
                {"run_id": "drift-blank-status", "status": "  ", "outcome": "promoted"},
                {"run_id": "drift-conflict", "status": "ablation", "outcome": "promoted"},
                {"run_id": "drift-casing", "status": "PROMOTED"},
                {"run_id": "bad-phase-type", "status": "promoted", "phase": 42},
                {"run_id": "bad-kind-type", "status": "promoted", "run_kind": ["ml"]},
            ]
            drift_ledger.write_text("\n".join(_json.dumps(r) for r in drift_rows) + "\n", encoding="utf-8")

            drift_viols = audit_ledger_split_provenance(
                drift_ledger,
                exempt_phases=["physics_sim"],
                exempt_run_kinds=["system_bench"],
            )
            joined_drift = "\n".join(drift_viols)
            for rid in (
                "drift-missing-status",
                "drift-blank-status",
                "drift-conflict",
                "drift-casing",
                "bad-phase-type",
                "bad-kind-type",
            ):
                self.assertTrue(
                    any("[LedgerSchemaDrift]" in v and rid in v for v in drift_viols),
                    f"Missing [LedgerSchemaDrift] for {rid}: {joined_drift}",
                )

            # verify_ledger_file / --verify also catches outcome-vs-status drift fail-closed
            vres = verify_ledger_file(drift_ledger)
            self.assertFalse(vres["ok"])
            self.assertTrue(
                any("[LedgerSchemaDrift]" in v and "drift-missing-status" in v for v in vres["issues"]),
                vres["issues"],
            )
            buf_verify = io.StringIO()
            with redirect_stdout(buf_verify):
                rc_verify = ledger_main(["--ledger", str(drift_ledger), "--verify"])
            self.assertEqual(rc_verify, 1)
            self.assertIn("[LedgerSchemaDrift]", buf_verify.getvalue())

    def test_verify_ledger_requires_canonical_status_and_catches_all_outcome_drift(self) -> None:
        import json as _json

        with tempfile.TemporaryDirectory() as td:
            drift_ledger = Path(td) / "all_drift.jsonl"
            drift_rows = [
                {"run_id": "missing-status"},
                {"run_id": "null-status", "status": None},
                {"run_id": "blank-status", "status": "  "},
                {"run_id": "int-status", "status": 42},
                {"run_id": "case-ablation", "status": "ABLATION"},
                {"run_id": "case-promoted", "status": "PROMOTED"},
                {"run_id": "unknown-status", "status": "bogus"},
                {"run_id": "outcome-only-deadend", "outcome": "rejected_dead_end"},
                {"run_id": "outcome-only-promo", "outcome": "promoted"},
                {"run_id": "rev-conflict", "status": "promoted", "outcome": "rejected_dead_end"},
                {"run_id": "fwd-conflict", "status": "ablation", "outcome": "promoted"},
                {"run_id": "outcome-case", "status": "promoted", "outcome": "PROMOTED"},
                {"run_id": "bad-outcome-type", "status": "promoted", "outcome": ["promoted"]},
            ]
            drift_ledger.write_text("\n".join(_json.dumps(r) for r in drift_rows) + "\n", encoding="utf-8")
            vres = verify_ledger_file(drift_ledger)
            self.assertFalse(vres["ok"])
            for row in drift_rows:
                rid = row["run_id"]
                self.assertTrue(
                    any("[LedgerSchemaDrift]" in iss and rid in iss for iss in vres["issues"]),
                    f"Missing [LedgerSchemaDrift] for {rid}: {vres['issues']}",
                )
            sa_viols = audit_ledger_split_provenance(drift_ledger)
            for rid in ("missing-status", "outcome-only-deadend", "rev-conflict"):
                self.assertTrue(
                    any("[LedgerSchemaDrift]" in v and rid in v for v in sa_viols),
                    f"Missing [LedgerSchemaDrift] in audit_ledger_split_provenance for {rid}: {sa_viols}",
                )

            # Benign non-status outcome metadata and matching redundant outcome pass cleanly
            ok_ledger = Path(td) / "ok.jsonl"
            ok_rows = [
                {"run_id": "benign-meta", "status": "ablation", "outcome": "pass"},
                {"run_id": "benign-deadend-meta", "status": "rejected_dead_end", "outcome": "fail"},
                {"run_id": "redundant-match", "status": "promoted", "outcome": "promoted"},
                {"run_id": "null-outcome", "status": "baseline", "outcome": None},
                {"run_id": "blank-outcome", "status": "baseline", "outcome": "   "},
            ]
            ok_ledger.write_text("\n".join(_json.dumps(r) for r in ok_rows) + "\n", encoding="utf-8")
            ok_res = verify_ledger_file(ok_ledger)
            self.assertTrue(ok_res["ok"], ok_res["issues"])
            self.assertEqual(ok_res["issues"], [])

    def test_cli_verify_no_check_prf1_and_lock_checkpoint_watch_paths(self) -> None:
        from contextlib import redirect_stdout
        import io
        import json as _json

        from rule0.ledger import main as ledger_main, write_ledger_markdown

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            bench = root / "bench"
            vault = root / "vault"
            (root / "src").mkdir()
            (root / "custom").mkdir()
            (root / "models").mkdir()
            bench.mkdir()
            (root / "src" / "a.py").write_text("A = 1\n", encoding="utf-8")
            (root / "custom" / "b.py").write_text("B = 1\n", encoding="utf-8")
            (root / "models" / "w.bin").write_bytes(b"weights")

            subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "t@e.com"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "T"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root), "commit", "-m", "init"], check=True, capture_output=True)

            # 1. --no-check-prf1 skips harmonic-mean mismatch during --verify
            ledger = bench / "ledger.jsonl"
            ledger.write_text(
                _json.dumps(
                    {
                        "run_id": "bad-prf1",
                        "status": "ablation",
                        "metrics": {"precision": 0.80, "recall": 0.45, "f1": 0.65},
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            buf_fail = io.StringIO()
            with redirect_stdout(buf_fail):
                rc_fail = ledger_main(["--ledger", str(ledger), "--verify"])
            self.assertEqual(rc_fail, 1)
            self.assertIn("[LedgerPrecisionRecallF1Mismatch]", buf_fail.getvalue())

            buf_skip = io.StringIO()
            with redirect_stdout(buf_skip):
                rc_skip = ledger_main(["--ledger", str(ledger), "--verify", "--no-check-prf1"])
            self.assertEqual(rc_skip, 0)
            self.assertTrue(_json.loads(buf_skip.getvalue())["ok"])

            # 2. write_ledger_markdown leaves no leftover temp files via _atomic_write_text
            md_path = bench / "nested" / "SUMMARY.md"
            write_ledger_markdown(ledger, md_path, title="Summary")
            self.assertTrue(md_path.is_file())
            self.assertEqual(list(md_path.parent.glob("*.tmp")), [])

            # 3. lock_checkpoint forwards optional watch_paths to collect_git_provenance
            (root / "src" / "a.py").write_text("A = 2\n", encoding="utf-8")
            lk_clean = lock_checkpoint(
                "watch_clean",
                run_id="bad-prf1",
                component="m",
                artifact_relpaths=["models/w.bin"],
                watch_paths=("custom",),
                bench_dir=bench,
                repo_root=root,
                vault_root=vault,
            )
            self.assertFalse(lk_clean["git_tree_dirty"])

            (root / "custom" / "b.py").write_text("B = 2\n", encoding="utf-8")
            lk_dirty = lock_checkpoint(
                "watch_dirty",
                run_id="bad-prf1",
                component="m",
                artifact_relpaths=["models/w.bin"],
                watch_paths=("custom",),
                bench_dir=bench,
                repo_root=root,
                vault_root=vault,
            )
            self.assertTrue(lk_dirty["git_tree_dirty"])


if __name__ == "__main__":
    unittest.main()
