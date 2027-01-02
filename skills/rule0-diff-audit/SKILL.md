---
name: rule0-diff-audit
description: Cold-context adversarial Rule 0 diff audit and deterministic AST invariant gate before finishing code edits, committing, merging, or cutting a release.
---

# Rule 0 Adversarial Diff Audit (`rule0-diff-audit`)

Run this 3-step audit whenever production code or agent governance files changed and before wrapping up, committing, pushing, or merging.

## Step 0 — Fast Inner Loop & Worker Pre-Submit Self-Check

Before handing a PR off to the Cold-Context Diff Reviewer:
1. **Fast inner-loop vs. final-commit verification:** Iterate during development with targeted unit tests + `rule0 guard --check --check-diff` (fast), and run full `rule0 verify` + `rule0 review-pack` **once** right before final handoff rather than after every intermediate edit.
2. **4-Point Pre-Submit Self-Check (catches the most common cold-audit `FIX_NOW` blockers upfront):**
   - **Packaging & import closure:** If you added imports to a file shipped inside a deploy/worker tarball or wheel manifest, confirm every newly imported in-repo module (and its transitive deps) is listed in every affected manifest and no module performs `require_file=True` disk reads at import time.
   - **Repo-wide callsite sweep:** When moving/renaming a table, digest, status key, or shared contract, grep the entire repo for the old identifier and account for every reader, writer, pruner, repairer, and mid-cutover state.
   - **State & failure-order check:** Verify pre-mutation checks run strictly before mutations, empty/booting/delete-only states are handled honestly, and non-fatal post-swap cleanup never aborts watermark/receipt commits.
   - **Adversarial parser/regex inputs:** For any new or edited regex/parser, include negative tests covering short tokens, diacritics, trailing `\n` (`\Z` vs `$`), compound clauses, and multi-match strings.

## Step 1 — Deterministic AST & Diff Guards

Run against the target repository root:

```bash
python3 <rule0>/rule0/guard.py --repo-root . --check
python3 <rule0>/rule0/guard.py --repo-root . --check-diff
```

*(Pass `--no-cache` before merging/pushing to `main` or cutting a release; pass `--base-ref origin/integrate/train` when branching off a rolling integration train.)* Confirm exit code `0` and `0` violations.

## Step 2 — Zero-Backstory Cold-Context Diff Review (Risk-Sliced)

Because the authoring context develops sunk-cost bias, perform a cold review (using your harness's read-only subagent, a fresh review session, or an independent review pass) supplying **only**:
- Repository `AGENTS.md` + `standards/RULE0.md`
- Active diff and untracked files (`git status -sb`, `git diff <base>...HEAD`, `git diff`)
- **Minimal mechanical slices generated upfront** (zero new library code; run only what applies to the repo):
  1. **Risk, Hotspot & Failure-Inversion Brief Slice (PR / branch diffs):** Run `rule0 review-pack --repo-root . --base-ref <base> --allow-dirty --json` and `rule0 review-pack --repo-root . --base-ref <base> --allow-dirty --cold-audit-brief` to inspect `risk_tier`, every `attention_hotspots` item (`rule0_ok_exemption`, `hazard_touch`, `test_*`, `security_or_hook_boundary`, `ci_or_release_workflow`), and diff-tailored **Presumption-of-Guilt Attack Hypotheses** before reading surrounding files.
  2. **Spec & Reopen-Trigger Slice (when `spec/` exists):** Run `sdid spec --repo-root . --context-for <changed_files>` and `sdid spec --repo-root . --reopen-triggers` so the cold reviewer checks `anti_specs` and whether the diff silently trips an `accepted` decision's `reopen_triggers`.
  3. **Duplication & Untested-Guard Slice:** On changed source files, check diff hunks for newly copy-pasted `>= 12`-line blocks across siblings, orphaned `_private` helpers or unused imports introduced by refactoring, and run `rule0 test-audit --repo-root . --check-diff --base-ref <base>` (add `--mutate-diff --max-mutants 25` on focused feature/bug PRs).

**Presumption-of-Guilt & Falsification Framing (Do Not Scan Passively):**
- Assume a latent `P0`/`P1` defect exists in the diff and trace **backward** from concrete failure modes (timeout/signal/cancellation mid-callee, crash/partial state, concurrency/fork races, boundary/type/clock cliffs).
- **2-Hop Boundary Pull:** Whenever the diff touches `signal`, `timeout`, `subprocess`, `multiprocessing`/`fork`, locks, or `except`, inspect outside the diff hunk to check raised/caught exception base classes (`BaseException` vs `Exception`), process-wide `signal.signal(...)` handlers, and direct callee `except` blocks.
- **Proof-of-Breakage Gate:** Anchor every `P0`/`P1` finding to an exact causal execution trace (`Trigger -> File:Line A -> Propagation -> File:Line B -> Observable Failure`). Certifying `0` blocking findings is valid **only** alongside a concise **Disproved Attack Hypotheses** list citing the exact `file:line` defenses that defeated each attack.

Audit specifically for:
1. Safety, supervisor, pipeline, or schema bypasses and fail-open error handlers
2. Hardcoded local-machine paths or test/ID literals in production code
3. Unannotated broad `except Exception:` / bare `except:`, silent data-corruption swallowers, `="auto"` downgrades, or unjustified `# rule0-ok:` boundary comments
4. Cross-module private (`_`) imports or leftover backwards-compatibility shims
5. Weakened test assertions, mocks hiding failures, or simulator/test-double masking (silent clamping/auto-correcting/idealized shortcuts lacking a negative calibration test proving the harness fails honestly on bad input; `standards/RULE0.md` §7)
6. Repo-specific invariants declared in the project's `AGENTS.md` / `.agents/rule0.json`
7. **Error-to-Error-Class Generalization & Anti-Whack-a-Mole Check (Bug-Fix & Design-Fix PRs):** Whenever a diff fixes a design-time or development-time defect (`P0`/`P1` bug, CI/packaging failure, spec contradiction, or audit finding beyond a trivial typo), verify the 4-Step Class-Expansion Protocol (`standards/RULE0.md` §8): did the author sweep sibling call sites/modules for the same error class, add a class-level negative test or deterministic guard (`rule0` built-in opt-in guard, `rule0.layer_gravity`, or `scripts/rule0_repo_checks.py`), and register semantic classes in `docs/agents/DOMAIN_PROBES.md`? Flag **point-fix whack-a-mole patches** (fixing one site while leaving identical sibling sites unfixed or lacking class-level negative tests) as explicit `P1` / `FIX_NOW` findings.
8. **SDID Spec Drift Check (when `spec/` is configured):** Does this diff add a new `strict_src_dirs` module, safety invariant, or user-requested capability missing from `spec/`? Flag missing `system_graph.json` registration as `FIX_NOW` and missing `CAP-*`/`CONTRACT-*`/`DEC-*` distillation as `LOG_ISSUE` (or `FIX_NOW` for new modules).
9. **Cascading Layer Gravity Check:** For every state mutation, validation, authorization/tenant check, normalization, or hard constraint added in layer `L`: should it live in layer `L-1`?

Classify every finding and act immediately without asking `"should I fix or log this?"`:
- **`FIX_NOW`:** Fix every diff-introduced violation/fallback/shim AND any unambiguous `XS` pre-existing fallback in touched files right now, update callers/tests, and re-run Step 1.
- **`LOG_ISSUE`:** File a properly labeled GitHub issue for out-of-scope pre-existing fallbacks causing real safety, user, data, security, or cost harm.
- **`ASK_USER` (rare):** Surface under `### 🚨 Rule 0 Mandatory Fallback Flagging` only on genuine product/safety/UX trade-offs (`needs-decision` or explicit `"do the workaround"`).

### Parallel CI & Warm-Worker Fix Loop (Multi-Agent Execution)
- **Run PR CI in parallel with Cold Audit:** Dispatch or let PR CI run immediately when the PR opens (concurrently with the cold-context reviewer) so CI test failures and Cold-Audit `FIX_NOW` items merge into a **single** fix round instead of two serial cycles.
- **Reuse the warm implementing worker:** Keep the implementing subagent idle until Cold Audit + PR CI complete, then route `FIX_NOW` items and any CI failure back to that **same `conversationId`** via `send_message` instead of spawning a brand-new cold-start Fix Worker (preserves warm prompt cache and avoids cold workers breaking tests the original author understood).
- **Mode B `P1`-Oscillation Circuit-Breaker (`#401`):** Track blocking `P0`/`P1` counts across consecutive cold-audit rounds (`rule0 review-pack --check-cold-audit-oscillation <c1,c2,...>`). Whenever counts **rebound upward** without dropping below the pre-rebound minimum or **fail to strictly decrease across 2 consecutive transitions** (e.g., `5 -> 6`, `4 -> 3 -> 4`, `3 -> 3 -> 3`), **halt local patching immediately** and step back to a simpler structural design pattern (e.g., Trusted Choke-Point / Gateway + narrow AST ban, immutable value object, or table-driven FSM) before running another audit round.

## Step 3 — Stamp the Audited Diff Hash

```bash
python3 <rule0>/rule0/guard.py --repo-root . --stamp-diff
```
*(Pass `--artifact-dir "<ArtifactDir>"` when your harness uses an artifact directory.)*
