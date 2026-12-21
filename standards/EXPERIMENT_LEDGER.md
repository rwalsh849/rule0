# Experiment Ledger & Golden Checkpoint Standard

> Harness-agnostic scientific reproducibility rules backed by `rule0/ledger.py`. For iterative modeling methodology (grouped splits, synthetic grounding, ablation attribution, `Tier 0–3` retraining, capacity-wall stop rule, and regime-conditional routing), see [`ML_HILL_CLIMBING.md`](ML_HILL_CLIMBING.md).

---

## 1. Core Rules

1. **Consult Before Running:** Inspect the repository's JSONL experiment ledger and benchmark history notes before designing ablations so prior `baseline`, `pareto_tradeoff`, and `rejected_dead_end` findings are never repeated.
2. **Log Both Wins and Negative Results:** Record every meaningful ablation, baseline, Pareto trade-off, promoted run, and rejected dead end with honest metrics, git/artifact SHA-256 provenance, `hypothesis`, and `finding`.
3. **Strict Finite JSON (`allow_nan=False`):** Never write `NaN` or `Inf` into any ledger file; never hand-edit aggregate summaries outside the ledger pipeline.
4. **Zero Holdout Leakage:** Never tune thresholds, hyperparameters, or rules against designated zero-shot holdout benchmarks.
5. **Golden Checkpoint Vault Locking:** Before retraining or overwriting a promoted model artifact along an investigative track, create an immutable SHA-256 lock (`locked_checkpoints.json` + read-only vault copy via `rule0/ledger.py`) so known-good artifacts can always be verified and restored cleanly.

---

## 2. Canonical `status` Field & Mixed-Ledger `split_audit` Scoping

1. **Canonical `status` Field (Fail-Closed Against Schema Drift):** Every ledger row MUST record promotion state in the canonical `"status"` field (`"promoted"`, `"baseline"`, `"pareto_tradeoff"`, `"ablation"`, or `"rejected_dead_end"`). When `ledger.require_split_audit_for_promoted: true` is enabled (or via `rule0/ledger.py --verify` / `--check-split-audit`), rows carrying `"outcome": "promoted"` without canonical `"status": "promoted"` — or non-canonical status casing such as `"PROMOTED"` — fail closed with `[LedgerSchemaDrift]` rather than silently bypassing the gate.
2. **Scoped `split_audit` Gating for Mixed ML + Non-ML Ledgers:** Repositories that log both supervised ML train/eval runs and non-ML system benchmarks (e.g., physics simulations, fault matrices, latency sweeps) in a single append-only ledger can tag rows with optional `"phase"` and/or `"run_kind"` string metadata (e.g. `"run_kind": "ml_eval"` vs `"run_kind": "system_bench"`) and configure scoping filters under `ledger` in `.agents/rule0.json` (or matching repeatable flags on `rule0/ledger.py --check-split-audit`):
   - `split_audit_required_phases` / `--required-phase` — opt-in allowlist of `"phase"` values requiring verified `split_audit` on promoted rows.
   - `split_audit_exempt_phases` / `--exempt-phase` — opt-out denylist of non-ML `"phase"` values exempt from `split_audit`.
   - `split_audit_required_run_kinds` / `--required-run-kind` — opt-in allowlist of `"run_kind"` values requiring verified `split_audit` on promoted rows.
   - `split_audit_exempt_run_kinds` / `--exempt-run-kind` — opt-out denylist of non-ML `"run_kind"` values exempt from `split_audit`.
3. **Evaluation Semantics & Fail-Closed Disjointness:**
   - **Defaults (all four lists empty):** Every `status == "promoted"` row outside `split_audit_legacy_run_ids` MUST carry a verified `split_audit` block.
   - **Disjointness:** Any overlap between `split_audit_required_phases` and `split_audit_exempt_phases`, or between `split_audit_required_run_kinds` and `split_audit_exempt_run_kinds`, fails closed at config load (`ConfigError`) and audit time (`ValueError`).
   - **Precedence & Conjunction:** Explicit exemptions (`exempt_*`) skip matching promoted rows; every non-empty required filter (`required_*`) must match (conjunctive). Prefer `exempt_*` when untagged promoted rows should remain fail-closed; use `required_*` when only specific ML phases or run kinds involve dataset splits. Never fabricate dummy `split_audit` blocks for non-ML runs (Rule 0 violation).

```json
{
  "ledger": {
    "require_split_audit_for_promoted": true,
    "split_audit_required_phases": ["ml_train", "ml_eval"],
    "split_audit_exempt_run_kinds": ["system_bench", "physics_sim"]
  }
}
```
