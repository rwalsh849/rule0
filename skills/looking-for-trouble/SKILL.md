---
name: looking-for-trouble
description: Proactive full-codebase and live-system audit combining cold-start domain-probe calibration, GitHub issue history harvest, deterministic Rule 0 AST/swallower sweeps, cold-context deep review, standardized 4-bucket P0-P2 triage, and the Defect-to-Defense feedback loop.
---

# Looking-for-Trouble Proactive Audit (`looking-for-trouble`)

Execute the unified methodology defined in `standards/LOOKING_FOR_TROUBLE.md` paired with the repository's domain probe checklist (`rule0.domain_probes_doc`, default `docs/agents/DOMAIN_PROBES.md`).

## Step 0 — Cold-Start Domain-Probe Calibration (If Checklist Is Missing)

Check whether the configured domain probes file (`rule0.domain_probes_doc`, default `docs/agents/DOMAIN_PROBES.md`) exists:
- **If present:** Load it and proceed directly to Step 1.
- **If missing (cold start on a newly attached repository):** Do **not** guess generic probes in silence. Run the read-only discovery pass from `skills/adopt-rule0/SKILL.md` Step 2 (inspect architecture, external dependencies, safety/data/runtime boundaries, and recent bug commits/issues), draft a starter `docs/agents/DOMAIN_PROBES.md` (using the 4-line probe schema), and confirm it with the user before running Step 3.

## Step 1 — Baseline Commit, Historical Memory & Defense-Loop Harvest

1. Record the audited release/commit SHA and diff against `origin/main` (and `origin/integrate/train` if active).
2. Pull recent open & closed GitHub issues (`gh issue list --state all --limit 100 --json number,title,state,labels,url`; on **public** repositories include `--author @me` per `standards/GITHUB_WORKFLOW.md` §5) plus any experiment ledger / changelog history so already-tracked or fixed items are never duplicated.
3. **Defect-to-Defense Harvest:** Inspect recently closed `P0`/`P1` bug or incident issues/PRs since the last audit. Note any recurring failure class discovered *outside* `looking-for-trouble` that is not yet covered by `scripts/rule0_repo_checks.py` or `docs/agents/DOMAIN_PROBES.md` — include it in Step 3's sibling sweep and propose promoting it in Step 4.
4. **Fail closed:** If the baseline SHA or issue history cannot be fetched, report the baseline as unverified and do not claim findings as confirmed `NEW`.

## Step 2 — Deterministic Rule 0 & Swallower Sweep

```bash
python3 <rule0>/rule0/guard.py --repo-root . --check --no-cache
python3 <rule0>/rule0/guard.py --repo-root . --list-swallowers <scan_dirs>
python3 <rule0>/rule0/guard.py --repo-root . --list-data-swallowers <scan_dirs>
```

*(On brownfield repos using `ratchet_caps`, also run `--baseline-report` to verify whether any cap can be tightened downward or any clean directory locked in `locked_clean_paths`.)*

## Step 3 — Cold-Context Deep Domain Probes (Symptom-Seeded Adversarial Passes)

Dispatch zero-backstory read-only review pass(es) across the repository's configured source directories, `docs/agents/DOMAIN_PROBES.md`, and any newly harvested sibling failure classes from Step 1. For large or critical runtime surfaces, prefer **2–3 narrow symptom-seeded adversarial passes** (e.g., Pass 1: *"Assume a worker/request hangs, deadlocks, or escapes its timeout/signal — trace how to break it"*; Pass 2: *"Assume a crash/retry happens mid-write or handoff — trace how state corrupts or silently drops work"*) over one broad *"scan everything"* pass. Enforce the **Presumption-of-Guilt + Proof-of-Breakage / Disproved-Hypotheses Contract** (`standards/LOOKING_FOR_TROUBLE.md` §1.3): every `P0`/`P1` requires a concrete causal execution trace (`Trigger -> File:Line A -> Propagation -> File:Line B -> Impact`), and a clean pass must list the exact attack hypotheses tested and disproved. Whenever the repository includes simulators, stateful test doubles, or safety/control/concurrency/boundary-envelope subsystems, run the 3-question **Test-Until-Failure & Harness-Honesty Audit Gate** (`standards/LOOKING_FOR_TROUBLE.md` §6 — negative harness calibration, constraint fidelity, and ledger-persisted failure thresholds). Write any temporary audit scripts strictly outside the Git working tree.

## Step 4 — Four-Bucket `P0`–`P2` Report, Defense-Loop Proposals & Approval Gate

Bucket every confirmed finding anchored to exact `file:line`, upstream trigger, and concrete impact into:
1. **`NEW`** (`P0` → `P1` → `P2`, with `area:*`, T-shirt size, target files, queue lane, and Rule 0 pre-edit contract)
2. **`Existing Open Issue`** (clickable URL + newly measured blast radius)
3. **`Fixed on main / integrate/train`** (fixing SHA/PR, no new ticket)
4. **`Regressed`** (clickable URL to closed issue + repro proof)

Include a concise **Defense-Loop Candidates** section proposing any newly discovered failure class to promote into `scripts/rule0_repo_checks.py`, `docs/agents/DOMAIN_PROBES.md`, or upstream `rule0` (and any already-automated probe ready to prune from `DOMAIN_PROBES.md`).

Present numbered proposed actions and wait for explicit user approval before creating or commenting on GitHub issues or mutating probe files (unless explicitly pre-authorized).

---

## Mode B — Pre-Merge Diff-Scoped Cold Audit (Tier-1 High-Risk PRs, `#289`)

Use Mode B **before merging** when `rule0 review-pack` reports `Cold-Audit: ADVISED` or `MISSING_ATTESTATION` (triggered by high added production LOC, new production modules, `cold_audit_trigger_globs`, new `# rule0-ok:` exemptions, security/CI/hazard hotspots, or plugin triggers):

1. **Generate the Tailored Failure-Inversion Brief & Dispatch One Fresh Zero-Context Read-Only Subagent** with **strictly bounded inputs** (~10k–25k tokens instead of full-repo ~150k+):
   - Generate a deterministic, diff-tailored adversarial brief via:
     ```bash
     rule0 review-pack --repo-root . --base-ref <base> --cold-audit-brief
     ```
     (pass `--allow-dirty` before committing or `--json` for structured consumption) and seed the subagent prompt with its **Presumption-of-Guilt Attack Hypotheses**, **2-Hop Boundary Pull** targets, and **Disproved-Hypotheses** output contract.
   - Only `git diff <base-ref>...HEAD` (the PR diff),
   - The repository's `docs/agents/DOMAIN_PROBES.md` (if present),
   - Surgical SDID invariants (when SDID is installed) via the exact subcommand **`sdid spec --repo-root . --context-for <path>`** (always include the `spec` subcommand — never invoke bare `sdid --repo-root .`),
   - **Linked Git worktrees:** untracked virtualenvs (`.venv/`, `.local_env/`) are not inherited from the primary checkout. Always pass the resolved primary-checkout `rule0` and `sdid` executable paths (e.g., `<primary-checkout>/.venv/bin/rule0`, `<primary-checkout>/.venv/bin/sdid`, resolved via `git rev-parse --git-common-dir`) in the subagent prompt so the auditor runs them directly instead of probing relative `.venv/bin/*` paths.
   - Do **not** pass the implementing agent's chat transcript or rationalizations.
2. **Presumption-of-Guilt Failure Inversion & 2-Hop Boundary Pull (`P0`/`P1` Only):**
   - Instruct the auditor to **assume a latent `P0`/`P1` bug exists** in the diff and work backward from concrete failure symptoms (timeout/signal/cancellation mid-callee, crash/partial state, concurrency/fork/lock races, fail-open fallbacks, path/symlink/numeric/boundary hazards, and missing negative tests).
   - **2-Hop Boundary Pull:** Whenever the diff touches `signal`, `timeout`, `subprocess`, `multiprocessing`/`fork`, locks, or `except`, the auditor MUST inspect outside the diff hunk: raised/caught exception base classes (`BaseException` vs `Exception`), process-wide `signal.signal(...)` handlers in the entrypoint, and direct callee `except` blocks.
   - **Proof-of-Breakage Gate (Anti-Hallucination Valve):** Require a concrete causal trace (`Trigger -> File:Line A -> Propagation -> File:Line B -> Observable Failure`) for every `P0`/`P1` finding; explicitly allow `P0=0, P1=0` **only** with a **Disproved Attack Hypotheses** table citing the `file:line` defenses that defeated each attack.
   - When the diff touches simulators, harnesses, test doubles, or safety/control/boundary surfaces, also apply the 3-question Harness Honesty & Failure-Threshold check (`standards/LOOKING_FOR_TROUBLE.md` §6).
3. **Fix Before Merge & Seal Commit-Bound Attestation:**
   - Fix every confirmed `P0`/`P1` finding on the PR branch first, re-run `rule0 verify`, and then seal the commit-bound attestation outside the git-tracked working tree (e.g. `.git/cold_audit_attestation.json` so `--verify-receipt` never trips `[ReceiptDirtyTree]`):
     ```bash
     rule0 review-pack --repo-root . --base-ref <base> --record-cold-audit .git/cold_audit_attestation.json --p0-findings 0 --p1-findings 0 --auditor-notes "Diff-scoped cold audit passed"
     rule0 review-pack --repo-root . --base-ref <base> --cold-audit-attestation .git/cold_audit_attestation.json --output <receipt.md>
     ```
   - Any subsequent commit automatically invalidates the attestation's `git_head_sha` and `diff_sha256` fail-closed.
