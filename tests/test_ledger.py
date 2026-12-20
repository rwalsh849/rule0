"""Unit tests for rule0.ledger JSONL ledger, provenance, and golden checkpoint vault."""

from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
import unittest

from rule0.ledger import (
    collect_git_provenance,
    flatten_numeric_metrics,
    load_ledger_entries,
    lock_checkpoint,
    restore_locked_checkpoint,
    sanitize_mlflow_key,
    upsert_experiment_run,
    verify_ledger_file,
    verify_locked_checkpoints,
)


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


if __name__ == "__main__":
    unittest.main()
