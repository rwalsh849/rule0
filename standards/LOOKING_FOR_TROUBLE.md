# "Looking for Trouble" Proactive Audit Framework

> Shared methodology for structured codebase, infrastructure, and live-system audits. Each repository attaches its own domain-specific probe checklist (`docs/agents/DOMAIN_PROBES.md`, configurable via `rule0.domain_probes_doc`).

---

## 1. Core Audit Philosophy

1. **Cold-Start Calibration Before Probing:** What *"trouble"* means is project-specific. If the repository does not yet have a domain probe checklist (`docs/agents/DOMAIN_PROBES.md`), run Cold-Start Calibration (`skills/adopt-rule0/SKILL.md` Step 2) to derive project-specific probes from the architecture, failure surfaces, and commit/issue history before auditing.
2. **Historical Bug Memory First:** Inspect open and closed GitHub issues plus recent change logs/experiment ledgers before probing, so regressions, unpromoted defect classes, and sibling bugs across parallel modules are caught automatically.
3. **Deterministic Sweep First, Cold Deep Audit Second:** Run deterministic AST/swallower checks (`rule0/guard.py --check --no-cache`, `--list-swallowers`, `--list-data-swallowers`) first, then run a zero-backstory cold-context review across target subsystems.
4. **Zero Blind Duplicates or Unanchored Claims:** Reconcile the audited commit/release SHA against `origin/main` (and `origin/integrate/train` when active), deduplicate against open/closed issues, and anchor every confirmed defect to an exact `file:line`, upstream trigger, and concrete impact.

---

## 2. Hard Operational Guardrails

- **Read-Only Live Systems:** Never mutate live production hosts, databases, buckets, or control planes during an audit; ship fixes solely through PRs, CI, and authorized releases.
- **Scratch-Only Outputs:** Write temporary audit scripts, logs, and dumps outside the Git working tree (e.g., an ephemeral scratch directory), never inside tracked repo directories.
- **Explicit Approval Before GitHub Writes:** Present numbered proposed filings first unless the user explicitly authorized filing issues in advance.

---

## 3. Standardized Four-Bucket Triage

Classify every confirmed finding into **exactly one** bucket:

| Bucket | Definition | Action (After Approval) |
| :--- | :--- | :--- |
| **`NEW`** | Reproduces on target commit, absent from open issues, unfixed on `origin/main` / `integrate/train`. | Propose new issue (`P0`–`P2`) with `area:*`, T-shirt size, target files, and Rule 0 pre-edit contract. |
| **`Existing Open Issue`** | Already tracked; audit adds blast radius, reproducer, or sibling sites. | Propose evidence comment on existing issue (clickable link). |
| **`Fixed on main / integrate/train`** | Reproduces on deployed release, already fixed in undeployed commits. | Do **not** file a duplicate; cite fixing SHA/PR. |
| **`Regressed`** | Linked to a closed issue already shipped, yet reproducing again. | Propose reopening or filing a linked regression issue. |

---

## 4. `P0`–`P2` Root-Cause Report Schema

- **`P0`:** Safety/security breach, data corruption, outage, or broken core contract.
- **`P1`:** High-impact correctness, accuracy, or operational drift defect.
- **`P2`:** Localized hygiene or low-blast-radius issue.

Report structure: **Baseline & Scope** → **Bucket 1 (`NEW`, `P0`→`P2`)** → **Bucket 2 (`Existing Open Issue`)** → **Bucket 3 (`Fixed on main / train`)** → **Bucket 4 (`Regressed`)** → **Defense-Loop Candidates** → **Verified Passing Controls** → **Numbered Proposed Actions**.

---

## 5. Defect-to-Defense Feedback Loop (Continuous Hardening)

Most real defects are first discovered *outside* `looking-for-trouble` (production incidents, PR reviews, eval failures, dogfooding, or `ssc`). Every confirmed `P0`/`P1` bug or recurring `P2` failure class should climb as high up the **4-Rung Defense Ladder** as economical so sibling bugs cannot recur:

| Rung | Defense Artifact | When to Promote Here |
| :--- | :--- | :--- |
| **1. Regression Test** *(always)* | Unit / integration test | Locks down the exact bug instance. |
| **2. Deterministic Guard** *(preferred)* | `scripts/rule0_repo_checks.py` or `.rule0/rule0/guard.py` | Bug class is statically detectable (AST, imports, config schema, deploy bundle, file paths) → fails closed at commit/CI time forever. |
| **3. Domain Probe** | `docs/agents/DOMAIN_PROBES.md` | Bug class is semantic, runtime, or operational (silent empty results, frame/CRS drift, stale cache/index, OOM/cost spike) → checked by future cold audits across all sibling surfaces. |
| **4. Upstream `rule0`** | `rwalsh849/rule0` | Failure class is stack-agnostic and benefits every consumer repository. *(Never edit files inside `.rule0/` from a consumer repo; flag it once in `Follow-ups / Unlogged Discoveries:` as an optional upstream PR/issue candidate referencing `.rule0/CONTRIBUTING.md`.)* |

### Automatic Feedback Triggers
1. **`rule0-diff-audit` (PR fix time):** When auditing a PR that fixes a `P0`/`P1` or recurring bug, verify whether the failure class should be promoted to `rule0_repo_checks.py` or `DOMAIN_PROBES.md`.
2. **`session-shutdown-check` (`ssc` Category 1):** Flag any real bug class discovered during the session that is missing from `DOMAIN_PROBES.md` or `rule0_repo_checks.py`.
3. **`looking-for-trouble` (Step 1 History Harvest):** Scan recently closed bug/incident PRs & issues since the last audit for newly fixed `P0`/`P1` classes not yet represented in probes or static guards; sweep sibling modules immediately and propose adding the probe.

### Anti-Bloat & Probe Hygiene Rules
- **Class-level only:** Never add one-off typos; only add failure modes that can recur in another module, route, adapter, or release.
- **Graduate and prune:** Once a probe is automated as a deterministic guard in `rule0_repo_checks.py` or CI `pytest`, **delete** it from `DOMAIN_PROBES.md` so cold audits spend context exclusively on non-static risks.
- **4-line Probe Schema:** Keep every probe crisp:
  1. **Failure class:** One-line summary of the recurring defect class.
  2. **Origin:** Clickable issue/PR/incident link (or cold-start rationale).
  3. **Read-only check & sibling surfaces:** Exact read-only command/query and modules to sweep.
  4. **Fail criterion:** Unambiguous pass/fail signal.
