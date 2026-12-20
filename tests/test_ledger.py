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


if __name__ == "__main__":
    unittest.main()
