# Domain Probes for `rule0` (`LOOKING_FOR_TROUBLE.md`)

> Semantic, behavioral, and operational audit checklist for `rule0` itself. Statically checkable invariants (version parity, repo-wide pins, `rule0_config.schema.json` parity, CI workflow parity & `${{ inputs.* }}` injection, README layout parity, `DOMAIN_PROBES.md` presence) are enforced automatically by `scripts/rule0_self_checks.py` — do **not** duplicate them here.

## Probe 1 — CLI-to-Backend Wiring & Dead Promises
- **Failure class:** Features implemented in a backend/helper or advertised in docstrings that are not wired through CLI parsers/resolvers or return hardcoded empty placeholders.
- **Origin:** Cold-context audit at `vX.Y.Z` (e.g., `GitHubTrackerBackend(hydrate_blocked_by=False)` not exposed in `resolve_tracker()`/`build_parser()`, `mark_integrated()` returning `"newly_unblocked_on_train": []`, docstring listing unimplemented `reconcile-merged`).
- **Read-only check & sibling surfaces:** Compare module docstrings, `build_parser()` flags, and backend constructor kwargs across `rule0/queue.py`, `rule0/train.py`, `rule0/guard.py`, `rule0/spec.py`, `rule0/ledger.py`, `rule0/worktree.py`, and `examples/trackers/*.py`.
- **Fail criterion:** Any advertised subcommand, flag, or backend capability is unreachable via CLI, silently disabled by default without opt-in, or returns a hardcoded empty/stub result where downstream callers parse it.

## Probe 2 — Consumer-Repo Safety & Hidden Repository Assumptions
- **Failure class:** Destructive, sidelining, or fail-open behavior on consumer repositories that do not match the author's default layout (`main` branch, `.env.local`, no existing `.git/hooks/*`, Git submodule install).
- **Origin:** Cold-context audit (`install_hooks.sh` sidelining Python `pre-commit` hooks in `.git/hooks/`, `bootstrap.py` running `git reset --hard origin/main` / `git rebase origin/main` when `.env.local` is absent, hardcoded `origin/main` refs).
- **Read-only check & sibling surfaces:** Inspect `enforcement/git-hooks/install_hooks.sh`, `.github/workflows/rule0-ci.yml`, `rule0/bootstrap.py`, `rule0/guard.py`, `rule0/train.py`, `rule0/queue.py`, and `skills/adopt-rule0/SKILL.md` for hardcoded `origin/main`/`main`, implicit reset/rebase/delete operations, or fail-open skips.
- **Fail criterion:** Any installer/hook/workflow silently disables existing user tooling, resets/rebases branches without explicit opt-in, or silently skips enforcement when a repo uses `master` or another default branch.

## Probe 3 — Harness-Agnostic Core Boundary Creep (`DEC-002`)
- **Failure class:** Single-vendor harness internals or unbounded hook latency leaking into `rule0/` core CLIs or hot-path lifecycle hooks.
- **Origin:** `spec/decisions/DEC-002.md` and cold-context audit (`worktree.py` querying Antigravity's `conversation_summaries.db`, `bootstrap.py` emitting `injectSteps.systemMessage`, `guard.py` running `extra_check_commands` without a timeout).
- **Read-only check & sibling surfaces:** Audit `rule0/*.py` for harness-specific SQLite schemas, tool names, environment paths, or JSON payload shapes, and check `subprocess.run` calls on hot hook paths (`pre-commit`, `Stop`) for missing timeouts.
- **Fail criterion:** New core modules hardcode vendor-specific protocols without a portable fallback/adapter seam, or hot hooks can block indefinitely on external commands.

## Probe 4 — Cross-Platform & Polyglot Parity
- **Failure class:** OS-specific constants or Python-only assumptions lagging behind `rule0`'s documented cross-platform and multi-language capabilities.
- **Origin:** Cold-context audit (`probe_host_resources()` hardcoding `16384`-byte pages on macOS, `train.py` enforcing `type=int` issue IDs and hardcoding `pytest` despite alphanumeric tracker support and `spec.source_extensions`).
- **Read-only check & sibling surfaces:** Review `rule0/queue.py`, `rule0/train.py`, `rule0/worktree.py`, `rule0/hook_python.py`, and `rule0/ledger.py` for hardcoded page sizes, integer-only ticket parsing, POSIX-only shell assumptions, hardcoded `pytest`, or non-atomic `write_text` overwrites on mutable state files.
- **Fail criterion:** Any documented cross-platform or multi-language path breaks on Intel Macs, Linux, Windows, alphanumeric issue IDs, or non-`pytest` repositories, or overwrites state files non-atomically.

## Probe 5 — Pre-Release Zero-Context Cold-Agent Audit (Mandatory Release Gate)
- **Failure class:** Subtle documentation drift, half-generalized seams, or self-contradictions that maintainers overlook due to familiarity.
- **Origin:** Repeated cold-context subagent audits catching release-blocking mismatches missed during incremental PR work; now formalized in `standards/RELEASE_AND_DEPLOY.md` Section 7 and `AGENTS.md` Maintainer Invariant #5.
- **Read-only check & sibling surfaces:** Before tagging any minor or major release (or public release with surface changes), dispatch a zero-backstory read-only research subagent across the full repository using `skills/looking-for-trouble/SKILL.md` and this file.
- **Fail criterion:** Any unaddressed `P0`/`P1` bug, self-contradiction between `spec/`, docs, and code, or security anti-pattern remains untriaged before release tagging.

## Probe 6 — Submodule Mount, `src/`-Layout, Merge-Base, Pagination & Tamper-Seal Read Paths
- **Failure class:** Code that passes inside `rule0`'s own standalone repo but breaks when consumed as `<consumer>/.rule0/`, in PEP 517 `src/`-layout / `backend/`-rooted repos, on PR branches behind `main`, on APIs with `> 100` items, or skips integrity-hash verification on read/gate paths.
- **Origin:** Issue #28 (`hook_python.py`, `src/`-layout imports, `merge-base` diffs, label pagination) and Issue #30 pre-release cold audit (`verify_split_audit_block` allowing omitted `audit_sha256`, `verify_eval_against_locked_checkpoint` / `split_audit.py` skipping `content_sha256`).
- **Read-only check & sibling surfaces:** Sweep `rule0/hook_python.py`, `rule0/spec.py`, `rule0/guard.py`, `rule0/queue.py`, `rule0/ledger.py`, `rule0/split_audit.py`, `rule0/bootstrap.py`, and `examples/trackers/*.py` for `Path(__file__).parent.parent`, repo-relative-only import resolution, raw `git diff <base_ref>`, unpaginated endpoints, and any read/CLI path touching `audit_sha256` / `content_sha256` without failing closed on missing, `null`, or mismatched hashes.
- **Fail criterion:** Any path lookup breaks under `.rule0/` mounting, any `forbidden_deps` check misses `src/`/`backend/` absolute imports, any diff guard flags untouched commits from `main`, any list endpoint truncates silently at page 1, or any tamper-seal hash field can be omitted/`null`/altered without failing closed.
