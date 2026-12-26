# Rule 0 Multi-Model & Effort-Tier Benchmark Toolkit

> Pure-stdlib local benchmark harness and statistical analyzer for testing whether mechanical `rule0` / `sdid` / `test-audit` violation counts, retry/thrash loops, and send-backs reliably detect underpowered coding agents before human review or post-merge rework.

## Components

- `benchmarks/eval_effort_harness.py` — Isolated Git worktree replay harness, per-attempt mechanical gate evaluator (`rule0 guard`, `rule0 test-audit`, `sdid spec`, `rule0 review-pack`, test suite, diff micro-mutation), holdout / post-rework test overlay evaluator, leak-guard sanitizer, and JSONL logger.
- `benchmarks/eval_effort_analyze.py` — Pure-stdlib statistical analyzer computing exact ROC-AUC, PR-AUC, Spearman/Pearson correlations, permutation p-values, single- and multi-signal escalation threshold grid search, counterfactual `low` -> `high` escalation lift simulation, discriminating-oracle & effort-separation sensitivity analysis, and anonymized JSON + Markdown reports.
- `benchmarks/reports/issue_276_empirical_report.md` — Strictly anonymized 144-run empirical benchmark report (`12` historical issues x `4` model families x `3` effort tiers across `4` anonymized repos).
- `benchmarks/reports/issue_276_runs_anonymized.jsonl` — Strictly anonymized, leak-checked 144-run empirical dataset (`issue_276_analysis.json` contains the full structured statistical output).

## Anonymization & Safety Guarantees

1. **Zero Pollution of Live Repositories:** Every replay runs inside an isolated detached `git worktree` checked out at exact `base_commit`, and holdout evaluation runs inside a separate throwaway worktree cleaned up in `finally`.
2. **Exact Historical Context Replay:** Agents receive only the original pre-issue prompt and repository state at `base_commit` — zero future commits, zero rework hints, and zero holdout test files.
3. **Fail-Closed Leak Guard:** Both `eval_effort_harness.py` and `eval_effort_analyze.py` refuse to write any public JSONL/JSON/Markdown artifact containing configured `forbidden_leak_tokens`, local host paths, or non-allowlisted GitHub repository URLs.

## Quick Usage

### 1. Validate a Local Manifest (Keep Private Repo Mappings Outside Git)

```bash
python3 benchmarks/eval_effort_harness.py validate-manifest \
  --manifest /path/to/local_manifest.json
```

### 2. Automated Matrix Run (Pluggable Agent CLI)

```bash
python3 benchmarks/eval_effort_harness.py run \
  --manifest /path/to/local_manifest.json \
  --models "model-a,model-b" \
  --efforts "low,medium,high" \
  --agent-cmd "my-agent --model {model} --effort {effort} --prompt {prompt_file} --feedback {feedback_file} --cwd {worktree}" \
  --worktree-root /tmp/rule0_bench_wt \
  --output-dir /tmp/rule0_bench_out
```

### 3. Step-by-Step Interactive / Subagent Protocol

```bash
python3 benchmarks/eval_effort_harness.py prepare \
  --manifest /path/to/local_manifest.json --task-id task_01 --model model-a --effort low \
  --worktree-root /tmp/rule0_bench_wt

# ... agent edits files in worktree ...

python3 benchmarks/eval_effort_harness.py evaluate-attempt \
  --manifest /path/to/local_manifest.json --state-file <state.json> --attempts-jsonl attempts.jsonl

python3 benchmarks/eval_effort_harness.py evaluate-holdout \
  --manifest /path/to/local_manifest.json --state-file <state.json>

python3 benchmarks/eval_effort_harness.py finalize \
  --manifest /path/to/local_manifest.json --state-file <state.json> --runs-jsonl runs.jsonl

python3 benchmarks/eval_effort_harness.py cleanup --state-file <state.json>
```

### 4. Statistical Analysis & Report Generation

```bash
python3 benchmarks/eval_effort_analyze.py \
  --runs-jsonl /tmp/rule0_bench_out/runs.jsonl \
  --json-out /tmp/rule0_bench_out/analysis.json \
  --md-out /tmp/rule0_bench_out/report.md
```
