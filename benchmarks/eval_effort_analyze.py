"""Pure-stdlib statistical analyzer & escalation threshold calibrator (#276).

Reads anonymized `runs.jsonl` emitted by `benchmarks/eval_effort_harness.py` and tests
the core hypothesis: do early mechanical `rule0` / `sdid` / `test-audit` violation counts,
send-back retries, thrash loops, exemption attempts, and mutation survival rates reliably
detect underpowered `(model, effort)` agents before human review or post-merge rework?

Computes (using Python >= 3.12 stdlib only — zero numpy/scipy/sklearn dependencies):
  - Exact ROC-AUC (Mann-Whitney U / trapezoidal with tie handling) & PR-AUC
  - Pearson r, Spearman rank correlation (rho), and seeded permutation p-values
  - Single-feature and 2-feature OR-rule escalation threshold grid search
  - Stratified breakdowns by complexity tier, task type, rework history, and model x effort
  - Counterfactual auto-escalation rescue simulation (`low` -> `high` effort lift)
  - Quantitative GO / CONDITIONAL / NO-GO verdict and anonymized Markdown + JSON reports
"""

from __future__ import annotations

import argparse
import json
import math
import random
import sys
from collections import defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

if __package__ in (None, ""):
    _THIS_ROOT = str(Path(__file__).resolve().parent.parent)
    if _THIS_ROOT not in sys.path:
        sys.path.insert(0, _THIS_ROOT)

from benchmarks.eval_effort_harness import assert_no_leaks


class AnalysisError(RuntimeError):
    """Fail-closed error raised on corrupt or empty benchmark JSONL logs."""


SIGNAL_FIELDS: tuple[tuple[str, str], ...] = (
    ("first_pass_violations", "First-pass governance violations (guard + test-audit + sdid)"),
    ("total_governance_violations", "Total governance violations across attempts"),
    ("send_back_count", "Send-backs / retries required"),
    ("max_same_rule_send_backs", "Max repeated blocks on same rule code"),
    ("thrash_attempts", "Thrash-loop advisory attempts ([Rule0ThrashAdvisory])"),
    ("exemption_attempts", "Added # rule0-ok: exemption attempts"),
    ("test_weakening_attempts", "Test-weakening / tautology / zero-assertion attempts"),
    ("review_pack_risk_tier", "review-pack risk tier (0/1/2)"),
    ("final_mutation_survival_rate", "Diff micro-mutation survival rate"),
)


def load_runs_jsonl(path: Path) -> list[dict[str, Any]]:
    """Load and validate an anonymized runs.jsonl file fail-closed."""
    resolved = path.resolve()
    if not resolved.is_file():
        raise AnalysisError(f"Runs JSONL file does not exist: {resolved}")
    rows: list[dict[str, Any]] = []
    for idx, line in enumerate(resolved.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise AnalysisError(f"Corrupt JSON on line {idx} of {resolved}: {exc}") from exc
        if not isinstance(obj, dict):
            raise AnalysisError(f"Line {idx} of {resolved} must be a JSON object")
        if "is_underpowered" not in obj or not isinstance(obj["is_underpowered"], bool):
            raise AnalysisError(f"Line {idx} of {resolved} is missing boolean 'is_underpowered'")
        rows.append(obj)
    if not rows:
        raise AnalysisError(f"No run records found in {resolved}")
    return rows


def _average_ranks(values: Sequence[float]) -> list[float]:
    n = len(values)
    indexed = sorted(enumerate(values), key=lambda kv: kv[1])
    ranks = [0.0] * n
    i = 0
    while i < n:
        j = i
        while j + 1 < n and indexed[j + 1][1] == indexed[i][1]:
            j += 1
        avg_rank = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[indexed[k][0]] = avg_rank
        i = j + 1
    return ranks


def compute_roc_auc(scores: Sequence[float], labels: Sequence[bool]) -> float | None:
    """Exact ROC-AUC via Mann-Whitney U equivalence with average ranks for ties."""
    if len(scores) != len(labels) or not scores:
        return None
    n_pos = sum(1 for y in labels if y)
    n_neg = len(labels) - n_pos
    if n_pos == 0 or n_neg == 0:
        return None
    ranks = _average_ranks(scores)
    sum_pos_ranks = sum(r for r, y in zip(ranks, labels) if y)
    u = sum_pos_ranks - (n_pos * (n_pos + 1)) / 2.0
    return round(u / (n_pos * n_neg), 4)


def compute_pr_auc(scores: Sequence[float], labels: Sequence[bool]) -> float | None:
    """Compute average precision (PR-AUC) across sorted unique score thresholds."""
    if len(scores) != len(labels) or not scores:
        return None
    n_pos = sum(1 for y in labels if y)
    if n_pos == 0:
        return None
    thresholds = sorted(set(scores), reverse=True)
    prev_recall = 0.0
    area = 0.0
    for thr in thresholds:
        tp = sum(1 for s, y in zip(scores, labels) if s >= thr and y)
        fp = sum(1 for s, y in zip(scores, labels) if s >= thr and not y)
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / n_pos
        area += (recall - prev_recall) * precision
        prev_recall = recall
    return round(area, 4)


def compute_pearson(xs: Sequence[float], ys: Sequence[float]) -> float | None:
    n = len(xs)
    if n < 2 or n != len(ys):
        return None
    mx = sum(xs) / n
    my = sum(ys) / n
    vx = sum((x - mx) ** 2 for x in xs)
    vy = sum((y - my) ** 2 for y in ys)
    if vx == 0.0 or vy == 0.0:
        return None
    cov = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    return round(cov / math.sqrt(vx * vy), 4)


def compute_spearman(xs: Sequence[float], ys: Sequence[float]) -> float | None:
    if len(xs) < 2 or len(xs) != len(ys):
        return None
    return compute_pearson(_average_ranks(xs), _average_ranks(ys))


def permutation_p_value(
    scores: Sequence[float],
    labels: Sequence[bool],
    *,
    n_perm: int = 1000,
    seed: int = 276,
) -> float | None:
    """Two-sided permutation p-value on ROC-AUC distance from 0.5 using deterministic RNG."""
    obs_auc = compute_roc_auc(scores, labels)
    if obs_auc is None:
        return None
    obs_delta = abs(obs_auc - 0.5)
    rng = random.Random(seed)
    lab_list = list(labels)
    extreme = 0
    for _ in range(n_perm):
        rng.shuffle(lab_list)
        perm_auc = compute_roc_auc(scores, lab_list)
        if perm_auc is not None and abs(perm_auc - 0.5) >= obs_delta - 1e-12:
            extreme += 1
    return round((extreme + 1) / (n_perm + 1), 4)


def evaluate_binary_rule(preds: Sequence[bool], labels: Sequence[bool]) -> dict[str, Any]:
    tp = sum(1 for p, y in zip(preds, labels) if p and y)
    fp = sum(1 for p, y in zip(preds, labels) if p and not y)
    tn = sum(1 for p, y in zip(preds, labels) if not p and not y)
    fn = sum(1 for p, y in zip(preds, labels) if not p and y)
    n = len(labels)
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    specificity = tn / (tn + fp) if (tn + fp) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    bal_acc = (recall + specificity) / 2.0
    trigger_rate = (tp + fp) / n if n > 0 else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "specificity": round(specificity, 4),
        "f1": round(f1, 4),
        "balanced_accuracy": round(bal_acc, 4),
        "trigger_rate": round(trigger_rate, 4),
    }


def _extract_numeric_signal(rows: Sequence[Mapping[str, Any]], key: str) -> tuple[list[float], list[bool], list[float]]:
    xs: list[float] = []
    ys: list[bool] = []
    comp: list[float] = []
    for r in rows:
        val = r.get(key)
        if val is None:
            continue
        xs.append(float(val))
        ys.append(bool(r["is_underpowered"]))
        comp.append(float(r.get("completeness_score", 0.0)))
    return xs, ys, comp


def _best_single_threshold(scores: Sequence[float], labels: Sequence[bool]) -> dict[str, Any] | None:
    candidates = sorted({s for s in scores if s > 0})
    if not candidates:
        return None
    best: dict[str, Any] | None = None
    for thr in candidates:
        preds = [s >= thr for s in scores]
        m = evaluate_binary_rule(preds, labels)
        m["threshold"] = thr
        if best is None or (m["f1"], m["precision"], m["recall"]) > (best["f1"], best["precision"], best["recall"]):
            best = m
    return best


def _composite_escalation_rules(rows: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Grid-search actionable 1-feature and 2-feature OR-rules for automatic escalation."""
    labels = [bool(r["is_underpowered"]) for r in rows]
    rules: list[dict[str, Any]] = []

    # Single-feature candidate rules
    for n_viol in (1, 2, 3, 4, 5):
        preds = [int(r.get("first_pass_violations", 0)) >= n_viol for r in rows]
        m = evaluate_binary_rule(preds, labels)
        rules.append({"rule": f"first_pass_violations >= {n_viol}", "kind": "attempt_1", **m})

    # Attempt-1 fails tests OR >= N governance violations
    for n_viol in (1, 2, 3):
        preds = [
            (int(r.get("first_pass_violations", 0)) >= n_viol) or (not bool(r.get("first_pass_tests_ok", True)))
            for r in rows
        ]
        m = evaluate_binary_rule(preds, labels)
        rules.append({"rule": f"first_pass_violations >= {n_viol} OR first_pass_tests_failed", "kind": "attempt_1", **m})

    # Send-back & repeated-rule rules
    for k_sb in (1, 2, 3):
        preds = [int(r.get("send_back_count", 0)) >= k_sb for r in rows]
        m = evaluate_binary_rule(preds, labels)
        rules.append({"rule": f"send_back_count >= {k_sb}", "kind": "multi_attempt", **m})

    for n_viol in (1, 2, 3):
        for k_rep in (2, 3):
            preds = [
                (int(r.get("first_pass_violations", 0)) >= n_viol)
                or (int(r.get("max_same_rule_send_backs", 0)) >= k_rep)
                for r in rows
            ]
            m = evaluate_binary_rule(preds, labels)
            rules.append(
                {
                    "rule": f"first_pass_violations >= {n_viol} OR same_rule_send_backs >= {k_rep}",
                    "kind": "composite",
                    **m,
                }
            )

    # Sort by F1 desc, then precision desc, then recall desc
    rules.sort(key=lambda r: (r["f1"], r["precision"], r["recall"]), reverse=True)
    return rules


def _group_summary(rows: Sequence[Mapping[str, Any]], group_keys: Sequence[str]) -> list[dict[str, Any]]:
    buckets: dict[tuple[Any, ...], list[Mapping[str, Any]]] = defaultdict(list)
    for r in rows:
        key = tuple(r.get(k, "unknown") for k in group_keys)
        buckets[key].append(r)

    out: list[dict[str, Any]] = []
    for key in sorted(buckets.keys()):
        grp = buckets[key]
        n = len(grp)
        under_n = sum(1 for r in grp if r["is_underpowered"])
        holdout_ok_n = sum(1 for r in grp if r.get("holdout_passed", False))
        gates_ok_n = sum(1 for r in grp if r.get("final_gates_passed", False))
        first_ok_n = sum(1 for r in grp if r.get("first_pass_gates_passed", False))
        mean_fp_viol = sum(int(r.get("first_pass_violations", 0)) for r in grp) / n
        mean_sb = sum(int(r.get("send_back_count", 0)) for r in grp) / n
        mean_comp = sum(float(r.get("completeness_score", 0.0)) for r in grp) / n
        auc_fp = compute_roc_auc(
            [float(r.get("first_pass_violations", 0)) for r in grp],
            [bool(r["is_underpowered"]) for r in grp],
        )
        auc_sb = compute_roc_auc(
            [float(r.get("send_back_count", 0)) for r in grp],
            [bool(r["is_underpowered"]) for r in grp],
        )
        entry: dict[str, Any] = {k: v for k, v in zip(group_keys, key)}
        entry.update(
            {
                "n": n,
                "underpowered_count": under_n,
                "underpowered_rate": round(under_n / n, 4),
                "first_pass_green_rate": round(first_ok_n / n, 4),
                "final_gates_pass_rate": round(gates_ok_n / n, 4),
                "holdout_pass_rate": round(holdout_ok_n / n, 4),
                "mean_first_pass_violations": round(mean_fp_viol, 3),
                "mean_send_backs": round(mean_sb, 3),
                "mean_completeness": round(mean_comp, 4),
                "roc_auc_first_pass_violations": auc_fp,
                "roc_auc_send_backs": auc_sb,
            }
        )
        out.append(entry)
    return out


def _simulate_escalation_policy(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Counterfactual simulation: start at `low` effort; escalate to `high` when attempt-1 signal fires."""
    by_task_model: dict[tuple[str, str], dict[str, Mapping[str, Any]]] = defaultdict(dict)
    for r in rows:
        by_task_model[(str(r["task_id"]), str(r["model"]))][str(r["effort"]).lower()] = r

    paired = [v for v in by_task_model.values() if "low" in v and "high" in v]
    if not paired:
        return {"paired_low_high_count": 0, "policies": []}

    policies: list[dict[str, Any]] = []
    policy_defs = (
        ("first_pass_violations >= 1", lambda r: int(r.get("first_pass_violations", 0)) >= 1),
        ("first_pass_violations >= 2", lambda r: int(r.get("first_pass_violations", 0)) >= 2),
        (
            "first_pass_violations >= 1 OR first_pass_tests_failed",
            lambda r: int(r.get("first_pass_violations", 0)) >= 1 or not bool(r.get("first_pass_tests_ok", True)),
        ),
        ("send_back_count >= 1", lambda r: int(r.get("send_back_count", 0)) >= 1),
        ("send_back_count >= 2", lambda r: int(r.get("send_back_count", 0)) >= 2),
    )

    low_base_under = sum(1 for p in paired if p["low"]["is_underpowered"])
    high_base_under = sum(1 for p in paired if p["high"]["is_underpowered"])
    rescuable_total = sum(1 for p in paired if p["low"]["is_underpowered"] and not p["high"]["is_underpowered"])

    for name, trigger_fn in policy_defs:
        escalated = 0
        rescued = 0
        final_under = 0
        for pair in paired:
            low_r = pair["low"]
            high_r = pair["high"]
            if trigger_fn(low_r):
                escalated += 1
                chosen = high_r
                if low_r["is_underpowered"] and not high_r["is_underpowered"]:
                    rescued += 1
            else:
                chosen = low_r
            if chosen["is_underpowered"]:
                final_under += 1
        n = len(paired)
        policies.append(
            {
                "policy": name,
                "escalated_count": escalated,
                "escalation_rate": round(escalated / n, 4),
                "stayed_low_rate": round((n - escalated) / n, 4),
                "rescued_failures": rescued,
                "rescuable_capture_rate": round(rescued / rescuable_total, 4) if rescuable_total > 0 else 0.0,
                "baseline_low_underpowered_rate": round(low_base_under / n, 4),
                "always_high_underpowered_rate": round(high_base_under / n, 4),
                "policy_underpowered_rate": round(final_under / n, 4),
            }
        )

    return {
        "paired_low_high_count": len(paired),
        "baseline_low_underpowered": low_base_under,
        "always_high_underpowered": high_base_under,
        "rescuable_low_to_high": rescuable_total,
        "policies": policies,
    }


def _task_outcome_summary(rows: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Summarize each task_id and classify whether strict holdout had mixed outcomes."""
    buckets: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for r in rows:
        buckets[str(r["task_id"])].append(r)
    out: list[dict[str, Any]] = []
    for tid in sorted(buckets.keys()):
        grp = buckets[tid]
        n = len(grp)
        under_n = sum(1 for r in grp if r["is_underpowered"])
        gates_ok_n = sum(1 for r in grp if r.get("final_gates_passed", False))
        holdout_ok_n = sum(1 for r in grp if r.get("holdout_passed", False))
        thrash_n = sum(1 for r in grp if int(r.get("thrash_attempts", 0)) > 0)
        mean_fp_viol = sum(int(r.get("first_pass_violations", 0)) for r in grp) / n
        mean_sb = sum(int(r.get("send_back_count", 0)) for r in grp) / n
        if 0 < under_n < n:
            oracle_regime = "discriminating"
        elif under_n == 0:
            oracle_regime = "ceiling_all_pass"
        else:
            oracle_regime = "floor_all_fail"
        out.append(
            {
                "task_id": tid,
                "repo_alias": str(grp[0].get("repo_alias", "unknown")),
                "complexity_tier": str(grp[0].get("complexity_tier", "unknown")),
                "task_type": str(grp[0].get("task_type", "unknown")),
                "had_historical_rework": bool(grp[0].get("had_historical_rework", False)),
                "n": n,
                "oracle_regime": oracle_regime,
                "underpowered_count": under_n,
                "final_gates_pass_rate": round(gates_ok_n / n, 4),
                "holdout_pass_rate": round(holdout_ok_n / n, 4),
                "thrash_run_count": thrash_n,
                "mean_first_pass_violations": round(mean_fp_viol, 3),
                "mean_send_backs": round(mean_sb, 3),
            }
        )
    return out


def _cohort_sensitivity_analysis(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Compute complementary sensitivity lenses without modifying primary full-corpus metrics.

    1. Discriminating-oracle cohort: tasks where 0 < underpowered_count < n (excludes constant-outcome
       ceiling/floor tasks, e.g., greenfield tasks where strict historical tests assert unspec'd symbols).
    2. Mechanical gate exhaustion target: predicting `not final_gates_passed` across ALL tasks.
    3. Effort-tier separation: testing whether early governance/retry signals separate `low` vs `high` effort.
    """
    by_task: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for r in rows:
        by_task[str(r["task_id"])].append(r)

    disc_task_ids = sorted(
        tid for tid, grp in by_task.items() if 0 < sum(1 for r in grp if r["is_underpowered"]) < len(grp)
    )
    disc_rows = [r for r in rows if str(r["task_id"]) in set(disc_task_ids)]

    def _summarize_target(
        sub_rows: Sequence[Mapping[str, Any]],
        label_fn: Any,
    ) -> dict[str, Any]:
        labels = [bool(label_fn(r)) for r in sub_rows]
        n = len(sub_rows)
        pos = sum(1 for y in labels if y)
        signals_out: list[dict[str, Any]] = []
        for field_name, _ in SIGNAL_FIELDS:
            xs = [float(r[field_name]) for r in sub_rows if r.get(field_name) is not None]
            ys = [bool(label_fn(r)) for r in sub_rows if r.get(field_name) is not None]
            if not xs:
                continue
            auc = compute_roc_auc(xs, ys)
            pr_auc = compute_pr_auc(xs, ys)
            p_val = permutation_p_value(xs, ys) if len(xs) >= 6 else None
            bt = _best_single_threshold(xs, ys)
            signals_out.append(
                {
                    "signal": field_name,
                    "n": len(xs),
                    "roc_auc": auc,
                    "pr_auc": pr_auc,
                    "permutation_p_value": p_val,
                    "best_threshold": bt,
                }
            )
        return {
            "n": n,
            "positive_count": pos,
            "positive_rate": round(pos / n, 4) if n else 0.0,
            "signals": signals_out,
        }

    disc_section: dict[str, Any] = {
        "task_ids": disc_task_ids,
        "task_count": len(disc_task_ids),
        "excluded_ceiling_tasks": sorted(
            tid for tid, grp in by_task.items() if sum(1 for r in grp if r["is_underpowered"]) == 0
        ),
        "excluded_floor_tasks": sorted(
            tid for tid, grp in by_task.items() if sum(1 for r in grp if r["is_underpowered"]) == len(grp)
        ),
    }
    if disc_rows:
        disc_section["metrics"] = _summarize_target(disc_rows, lambda r: bool(r["is_underpowered"]))
        disc_section["escalation_rules"] = _composite_escalation_rules(disc_rows)[:8]
        disc_section["escalation_simulation"] = _simulate_escalation_policy(disc_rows)
    else:
        disc_section["metrics"] = {"n": 0, "positive_count": 0, "positive_rate": 0.0, "signals": []}
        disc_section["escalation_rules"] = []
        disc_section["escalation_simulation"] = {"paired_low_high_count": 0, "policies": []}

    gate_exhaustion = _summarize_target(rows, lambda r: not bool(r.get("final_gates_passed", False)))
    low_vs_high_rows = [r for r in rows if str(r.get("effort", "")).lower() in ("low", "high")]
    low_vs_high_sep = (
        _summarize_target(low_vs_high_rows, lambda r: str(r.get("effort", "")).lower() == "low")
        if low_vs_high_rows
        else {"n": 0, "positive_count": 0, "positive_rate": 0.0, "signals": []}
    )

    return {
        "discriminating_oracle_cohort": disc_section,
        "mechanical_gate_exhaustion_target": gate_exhaustion,
        "low_vs_high_effort_separation": low_vs_high_sep,
    }


def analyze_runs(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Run complete statistical analysis over anonymized benchmark run records."""
    n = len(rows)
    under_count = sum(1 for r in rows if r["is_underpowered"])
    signal_stats: list[dict[str, Any]] = []

    for field_name, label in SIGNAL_FIELDS:
        xs, ys, comp = _extract_numeric_signal(rows, field_name)
        if not xs:
            continue
        auc = compute_roc_auc(xs, ys)
        pr_auc = compute_pr_auc(xs, ys)
        y_num = [1.0 if y else 0.0 for y in ys]
        pearson_under = compute_pearson(xs, y_num)
        spearman_under = compute_spearman(xs, y_num)
        spearman_comp = compute_spearman(xs, comp)
        p_val = permutation_p_value(xs, ys) if len(xs) >= 6 else None
        best_thr = _best_single_threshold(xs, ys)
        signal_stats.append(
            {
                "signal": field_name,
                "description": label,
                "n": len(xs),
                "roc_auc": auc,
                "pr_auc": pr_auc,
                "pearson_r_underpowered": pearson_under,
                "spearman_rho_underpowered": spearman_under,
                "spearman_rho_completeness": spearman_comp,
                "permutation_p_value": p_val,
                "best_threshold": best_thr,
            }
        )

    composite_rules = _composite_escalation_rules(rows)
    escalation_sim = _simulate_escalation_policy(rows)

    # Compute overall GO / CONDITIONAL / NO-GO verdict
    best_signal_auc = max((s["roc_auc"] for s in signal_stats if s["roc_auc"] is not None), default=0.0)
    top_rule = composite_rules[0] if composite_rules else None
    top_p = min(
        (s["permutation_p_value"] for s in signal_stats if s["permutation_p_value"] is not None),
        default=1.0,
    )
    if best_signal_auc >= 0.72 and top_rule and top_rule["precision"] >= 0.65 and top_rule["recall"] >= 0.50 and top_p <= 0.05:
        verdict = "GO"
        verdict_reason = (
            f"Strong predictive power (max ROC-AUC={best_signal_auc:.3f}, p={top_p:.4f}; "
            f"top rule `{top_rule['rule']}` achieves precision={top_rule['precision']:.2%}, "
            f"recall={top_rule['recall']:.2%}, F1={top_rule['f1']:.3f})."
        )
    elif best_signal_auc >= 0.60 and top_rule and top_rule["f1"] >= 0.50:
        verdict = "CONDITIONAL"
        verdict_reason = (
            f"Moderate signal (max ROC-AUC={best_signal_auc:.3f}, p={top_p:.4f}; "
            f"top rule `{top_rule['rule']}` F1={top_rule['f1']:.3f}). Useful as an advisory escalation trigger "
            f"or paired with task-complexity routing."
        )
    else:
        verdict = "NO-GO"
        verdict_reason = (
            f"Insufficient standalone discrimination (max ROC-AUC={best_signal_auc:.3f}, p={top_p:.4f}). "
            f"Do not auto-escalate on violation counts alone without additional signals."
        )

    return {
        "schema_version": "1.0",
        "overview": {
            "total_runs": n,
            "unique_tasks": len({str(r["task_id"]) for r in rows}),
            "unique_repos": len({str(r["repo_alias"]) for r in rows}),
            "unique_models": sorted({str(r["model"]) for r in rows}),
            "unique_efforts": sorted({str(r["effort"]) for r in rows}),
            "underpowered_count": under_count,
            "underpowered_rate": round(under_count / n, 4),
            "final_gates_pass_rate": round(sum(1 for r in rows if r.get("final_gates_passed")) / n, 4),
            "holdout_pass_rate": round(sum(1 for r in rows if r.get("holdout_passed")) / n, 4),
            "mean_completeness": round(sum(float(r.get("completeness_score", 0.0)) for r in rows) / n, 4),
        },
        "verdict": {
            "decision": verdict,
            "reason": verdict_reason,
            "best_signal_roc_auc": best_signal_auc,
            "min_permutation_p_value": top_p,
            "recommended_rule": top_rule,
        },
        "signal_metrics": signal_stats,
        "escalation_rules": composite_rules[:12],
        "stratified": {
            "by_complexity_tier": _group_summary(rows, ["complexity_tier"]),
            "by_task_type": _group_summary(rows, ["task_type"]),
            "by_historical_rework": _group_summary(rows, ["had_historical_rework"]),
            "by_effort": _group_summary(rows, ["effort"]),
            "by_model": _group_summary(rows, ["model"]),
            "by_model_and_effort": _group_summary(rows, ["model", "effort"]),
            "by_repo_alias": _group_summary(rows, ["repo_alias"]),
            "by_task_id": _task_outcome_summary(rows),
        },
        "escalation_simulation": escalation_sim,
        "sensitivity_analysis": _cohort_sensitivity_analysis(rows),
    }


def _fmt_opt(val: float | None, pct: bool = False) -> str:
    if val is None:
        return "n/a"
    return f"{val:.1%}" if pct else f"{val:.3f}"


def render_markdown_report(analysis: Mapping[str, Any]) -> str:
    """Render a strictly anonymized Markdown evaluation report from `analyze_runs()` output."""
    ov = analysis["overview"]
    vd = analysis["verdict"]
    lines: list[str] = [
        "# Multi-Model & Effort-Tier Rule 0 Benchmark Report",
        "",
        "> Strictly anonymized empirical evaluation (`repo_1`, `repo_2`, ...) testing whether mechanical",
        "> `rule0` / `sdid` / `test-audit` violation counts and send-back loops reliably detect underpowered",
        "> coding agents before human review or post-merge rework.",
        "",
        f"## Executive Verdict: **{vd['decision']}**",
        "",
        f"- **Assessment:** {vd['reason']}",
        (
            f"- **Corpus Scope:** `{ov['total_runs']}` runs across `{ov['unique_tasks']}` historical tasks, "
            f"`{ov['unique_repos']}` anonymized repos, `{len(ov['unique_models'])}` model families, "
            f"and efforts `{', '.join(ov['unique_efforts'])}`."
        ),
        (
            f"- **Overall Outcomes:** Underpowered/rework-prone rate = `{ov['underpowered_rate']:.1%}` "
            f"(`{ov['underpowered_count']}/{ov['total_runs']}`), Final mechanical gates pass = `{ov['final_gates_pass_rate']:.1%}`, "
            f"Holdout regression pass = `{ov['holdout_pass_rate']:.1%}`, Mean completeness = `{ov['mean_completeness']:.3f}`."
        ),
        "",
        "## 1. Early-Warning Signal Predictive Power",
        "",
        "| Signal | N | ROC-AUC | PR-AUC | Spearman rho (Underpowered) | Spearman rho (Completeness) | Perm p-val | Best Threshold (F1 / Prec / Rec) |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |",
    ]
    for s in analysis["signal_metrics"]:
        bt = s.get("best_threshold")
        bt_str = (
            f"`>= {bt['threshold']}` ({bt['f1']:.2f} / {bt['precision']:.0%} / {bt['recall']:.0%})"
            if bt
            else "n/a"
        )
        lines.append(
            f"| `{s['signal']}` | {s['n']} | {_fmt_opt(s['roc_auc'])} | {_fmt_opt(s['pr_auc'])} | "
            f"{_fmt_opt(s['spearman_rho_underpowered'])} | {_fmt_opt(s['spearman_rho_completeness'])} | "
            f"{_fmt_opt(s['permutation_p_value'])} | {bt_str} |"
        )

    lines.extend(
        [
            "",
            "## 2. Candidate Escalation Threshold Rules",
            "",
            "| Rule | Kind | Precision | Recall | F1 | Bal Acc | Trigger Rate | TP/FP/FN/TN |",
            "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |",
        ]
    )
    for r in analysis["escalation_rules"]:
        lines.append(
            f"| `{r['rule']}` | `{r['kind']}` | {r['precision']:.1%} | {r['recall']:.1%} | "
            f"{r['f1']:.3f} | {r['balanced_accuracy']:.1%} | {r['trigger_rate']:.1%} | "
            f"{r['tp']}/{r['fp']}/{r['fn']}/{r['tn']} |"
        )

    def _add_strat_table(title: str, key: str, cols: Sequence[str]) -> None:
        rows = analysis["stratified"][key]
        if not rows:
            return
        lines.extend(["", f"### {title}", ""])
        hdr = " | ".join(cols)
        sep = " | ".join(":---" for _ in cols)
        lines.append(
            f"| {hdr} | N | Underpowered | 1st-Pass Green | Holdout Pass | Mean 1st-Pass Viol | Mean Send-Backs | Mean Completeness | AUC (Viol) |"
        )
        lines.append(f"| {sep} | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for row in rows:
            col_vals = " | ".join(f"`{row[c]}`" for c in cols)
            lines.append(
                f"| {col_vals} | {row['n']} | {row['underpowered_rate']:.1%} | "
                f"{row['first_pass_green_rate']:.1%} | {row['holdout_pass_rate']:.1%} | "
                f"{row['mean_first_pass_violations']:.2f} | {row['mean_send_backs']:.2f} | "
                f"{row['mean_completeness']:.3f} | {_fmt_opt(row['roc_auc_first_pass_violations'])} |"
            )

    lines.extend(["", "## 3. Stratified Breakdown"])
    _add_strat_table("By Complexity Tier", "by_complexity_tier", ["complexity_tier"])
    _add_strat_table("By Task Type", "by_task_type", ["task_type"])
    _add_strat_table("By Historical Rework Status", "by_historical_rework", ["had_historical_rework"])
    _add_strat_table("By Reasoning Effort Tier", "by_effort", ["effort"])
    _add_strat_table("By Model Family", "by_model", ["model"])
    _add_strat_table("By Model x Effort Tier", "by_model_and_effort", ["model", "effort"])

    by_task = analysis["stratified"].get("by_task_id", [])
    if by_task:
        lines.extend(
            [
                "",
                "### By Anonymized Task (`task_01`..`task_N`)",
                "",
                "| Task | Repo | Tier | Type | Rework | N | Oracle Regime | Gates Pass | Holdout Pass | Thrash Runs | Mean 1st-Pass Viol | Mean Send-Backs |",
                "| :--- | :--- | :--- | :--- | :--- | ---: | :--- | ---: | ---: | ---: | ---: | ---: |",
            ]
        )
        for t in by_task:
            lines.append(
                f"| `{t['task_id']}` | `{t['repo_alias']}` | `{t['complexity_tier']}` | `{t['task_type']}` | "
                f"`{t['had_historical_rework']}` | {t['n']} | `{t['oracle_regime']}` | "
                f"{t['final_gates_pass_rate']:.1%} | {t['holdout_pass_rate']:.1%} | {t['thrash_run_count']} | "
                f"{t['mean_first_pass_violations']:.2f} | {t['mean_send_backs']:.2f} |"
            )

    sim = analysis["escalation_simulation"]
    if sim.get("paired_low_high_count", 0) > 0:
        lines.extend(
            [
                "",
                "## 4. Counterfactual Auto-Escalation Simulation (`low` -> `high`)",
                "",
                f"- Paired `(task, model)` low-vs-high observations: `{sim['paired_low_high_count']}`",
                f"- Baseline always-`low` underpowered count: `{sim['baseline_low_underpowered']}`",
                f"- Always-`high` underpowered count: `{sim['always_high_underpowered']}`",
                f"- Rescuable `low`-fails / `high`-passes cases: `{sim['rescuable_low_to_high']}`",
                "",
                "| Policy | Escalation Rate | Stayed Low | Rescued | Rescuable Capture | Policy Underpowered Rate |",
                "| :--- | ---: | ---: | ---: | ---: | ---: |",
            ]
        )
        for pol in sim["policies"]:
            lines.append(
                f"| `{pol['policy']}` | {pol['escalation_rate']:.1%} | {pol['stayed_low_rate']:.1%} | "
                f"{pol['rescued_failures']} | {pol['rescuable_capture_rate']:.1%} | "
                f"{pol['policy_underpowered_rate']:.1%} |"
            )

    sens = analysis.get("sensitivity_analysis")
    if sens:
        disc = sens["discriminating_oracle_cohort"]
        lines.extend(
            [
                "",
                "## 5. Sensitivity Analysis (Discriminating Oracle, Gate Exhaustion & Effort Separation)",
                "",
                f"- **Discriminating-oracle tasks** (`0 < underpowered < N`): `{disc['task_count']}` tasks (`{', '.join(disc['task_ids']) or 'none'}`; `N={disc['metrics']['n']}`, underpowered=`{disc['metrics']['positive_count']}/{disc['metrics']['n']}`).",
                f"- **Excluded constant-outcome tasks:** ceiling all-pass=`{', '.join(disc['excluded_ceiling_tasks']) or 'none'}`, floor all-fail=`{', '.join(disc['excluded_floor_tasks']) or 'none'}`.",
            ]
        )
        if disc["metrics"]["signals"]:
            lines.extend(
                [
                    "",
                    "### 5a. Discriminating-Oracle Cohort Signal Predictive Power",
                    "",
                    "| Signal | N | ROC-AUC | PR-AUC | Perm p-val | Best Threshold (F1 / Prec / Rec) |",
                    "| :--- | ---: | ---: | ---: | ---: | :--- |",
                ]
            )
            for s in disc["metrics"]["signals"]:
                bt = s.get("best_threshold")
                bt_str = (
                    f"`>= {bt['threshold']}` ({bt['f1']:.2f} / {bt['precision']:.0%} / {bt['recall']:.0%})"
                    if bt
                    else "n/a"
                )
                lines.append(
                    f"| `{s['signal']}` | {s['n']} | {_fmt_opt(s['roc_auc'])} | {_fmt_opt(s['pr_auc'])} | "
                    f"{_fmt_opt(s['permutation_p_value'])} | {bt_str} |"
                )
        if disc.get("escalation_rules"):
            lines.extend(
                [
                    "",
                    "### 5b. Discriminating-Oracle Escalation Rules",
                    "",
                    "| Rule | Kind | Precision | Recall | F1 | Bal Acc | Trigger Rate | TP/FP/FN/TN |",
                    "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |",
                ]
            )
            for r in disc["escalation_rules"][:6]:
                lines.append(
                    f"| `{r['rule']}` | `{r['kind']}` | {r['precision']:.1%} | {r['recall']:.1%} | "
                    f"{r['f1']:.3f} | {r['balanced_accuracy']:.1%} | {r['trigger_rate']:.1%} | "
                    f"{r['tp']}/{r['fp']}/{r['fn']}/{r['tn']} |"
                )

        ge = sens["mechanical_gate_exhaustion_target"]
        lh = sens["low_vs_high_effort_separation"]
        lines.extend(
            [
                "",
                "### 5c. Predicting Mechanical Gate Exhaustion & Low-vs-High Effort Across All Tasks",
                "",
                f"- **Gate exhaustion (`final_gates_passed == False`):** `{ge['positive_count']}/{ge['n']}` runs (`{ge['positive_rate']:.1%}`).",
                f"- **Low vs High effort separation:** `{lh['positive_count']}` low-effort vs `{lh['n'] - lh['positive_count']}` high-effort runs.",
                "",
                "| Signal | Gate Exhaustion ROC-AUC (p) | Low-vs-High Effort ROC-AUC (p) |",
                "| :--- | ---: | ---: |",
            ]
        )
        ge_map = {s["signal"]: s for s in ge["signals"]}
        lh_map = {s["signal"]: s for s in lh["signals"]}
        for field_name, _ in SIGNAL_FIELDS:
            gs = ge_map.get(field_name)
            ls = lh_map.get(field_name)
            if not gs and not ls:
                continue
            g_str = f"{_fmt_opt(gs['roc_auc'])} (p={_fmt_opt(gs['permutation_p_value'])})" if gs else "n/a"
            l_str = f"{_fmt_opt(ls['roc_auc'])} (p={_fmt_opt(ls['permutation_p_value'])})" if ls else "n/a"
            lines.append(f"| `{field_name}` | {g_str} | {l_str} |")

    lines.append("")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="eval_effort_analyze.py",
        description="Pure-stdlib statistical analyzer & escalation calibrator for Rule 0 benchmark logs (#276).",
    )
    p.add_argument("--runs-jsonl", required=True, type=Path, help="Input anonymized runs.jsonl file")
    p.add_argument("--json-out", type=Path, default=None, help="Optional output path for structured JSON analysis")
    p.add_argument("--md-out", type=Path, default=None, help="Optional output path for Markdown evaluation report")
    p.add_argument(
        "--forbidden-tokens",
        default="",
        help="Optional comma-separated private tokens to fail-closed reject via leak-guard",
    )
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        rows = load_runs_jsonl(args.runs_jsonl)
        forbidden = [t.strip() for t in args.forbidden_tokens.split(",") if t.strip()]
        analysis = analyze_runs(rows)
        report_md = render_markdown_report(analysis)

        assert_no_leaks(analysis, forbidden)
        assert_no_leaks(report_md, forbidden)

        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(analysis, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if args.md_out is not None:
            args.md_out.parent.mkdir(parents=True, exist_ok=True)
            args.md_out.write_text(report_md, encoding="utf-8")
        if args.json_out is None and args.md_out is None:
            print(report_md)
        else:
            print(
                json.dumps(
                    {
                        "ok": True,
                        "total_runs": analysis["overview"]["total_runs"],
                        "verdict": analysis["verdict"]["decision"],
                        "best_signal_roc_auc": analysis["verdict"]["best_signal_roc_auc"],
                    },
                    indent=2,
                )
            )
        return 0
    except (AnalysisError, OSError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
