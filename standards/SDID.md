# Spec-Driven Iterative Development (SDID)

> Harness-agnostic clean-room specification standard enforced mechanically via `rule0/spec.py` and audited via `skills/spec-distill-and-audit/SKILL.md`.

---

## 1. Core Philosophy: Why SDID (Spec-Driven Iterative Development)

Traditional Spec-Driven Development (SDD) assumes you can write a perfect specification up front before writing code (`write spec -> generate code`). In real-world software, empirical R&D, machine learning, robotics, hardware integration, and exploratory UI work, that assumption breaks down — physics, latency budgets, failure modes, edge cases, and operator workflows only emerge through trial and error against real data and real hardware. Conversely, leaving hard-won discoveries buried inside throwaway prototypes, glue scripts, or PR comments destroys institutional memory and invites agents to repeat failed experiments.

**Spec-Driven Iterative Development (SDID)** resolves both failure modes with a continuous two-stroke loop:

1. **Stroke 1 — Explore, Measure & Iterate First:** Prototype spikes, run ablations against real inputs, and log every win, Pareto trade-off, and rejected dead end in the append-only experiment ledger (`rule0/ledger.py`, `standards/EXPERIMENT_LEDGER.md`).
2. **Stroke 2 — Distill, Lock & Reopen on Evidence:** Distill verified physics, fail-closed invariants, UI-agnostic capabilities, typed schemas, stack-independent contracts, and evidence-anchored architectural decisions (including explicit `anti_specs` and falsifiable `reopen_triggers`) into `spec/`, verified mechanically by `rule0/spec.py` and audited via a **Cold Clean-Room Rebuild Audit**. Whenever new data trips a `reopen_trigger`, iterate back through Stroke 1 and update `spec/` cleanly.

Implementation code (`src/`, `frontend/`, `sim/`) may be refactored or regenerated at any time; `spec/` remains the stack-independent, UI-agnostic source of truth.

---

## 2. Five-Layer Clean-Room `spec/` Layout

```text
spec/
├── architecture/
│   └── system_graph.json          # Layer 1: Acyclic component DAG & forbidden dependency boundaries
├── schemas/
│   └── *.schema.json              # Layer 2: Typed JSON Schema contracts (title, type, properties)
├── capabilities/
│   └── CAP-*.md                   # Layer 3: UI-agnostic behavioral capabilities & operator affordances
├── decisions/
│   └── DEC-*.md                   # Layer 4: Evidence-backed ADRs, reopen_triggers & anti_specs
├── contracts/
│   └── CONTRACT-*.md              # Layer 5: Stack-independent wire, CLI, safety, or protocol contracts
├── spec_graph.json                # Compiled deterministic machine index (rule0/spec.py --compile-index)
└── SPEC_INDEX.md                  # Compiled deterministic human index (rule0/spec.py --compile-index)
```

---

## 3. Layer Contracts & YAML-Subset Frontmatter

`rule0/spec.py` parses frontmatter using a strict, fail-closed pure-stdlib YAML-subset parser (flat `key: value` pairs, quoted/unquoted scalars, `[a, b]` inline lists, and `- item` block lists; no nested mappings, no tabs, no unclosed fences).

### Layer 1 — `spec/architecture/system_graph.json`
- JSON object containing a non-empty `nodes` list.
- Required fields per node:
  - `id` (unique non-empty string), `name` (non-empty string)
  - `tier` (allowlist: `core`, `domain`, `service`, `adapter`, `interface`, `runtime`, `infra`, `data`, `eval`, `tooling`)
  - `purpose` (non-empty string)
  - `depends_on` (list of node IDs), `forbidden_deps` (list of node IDs), `capabilities` (list of `CAP-*` IDs)
  - `module_globs` *(optional list of repo-relative path globs, e.g. `["backend/app/**"]`)* — bridges `system_graph.json` directly to real Python AST import checking via `rule0/spec.py --check-graph-imports` or `spec.enforce_graph_imports: true` in `.agents/rule0.json` so `forbidden_deps` are enforced automatically on code imports. Also powers module-coverage drift prevention via `--check-module-coverage` (and optional `--disallow-ambiguous-ownership`), controlled in `.agents/rule0.json` by `spec.source_extensions` (default `[".py"]`; supports polyglot repos such as `[".ts", ".tsx"]`, `[".go"]`, `[".rs"]`), `spec.enforce_module_coverage` (default `false`), `spec.enforce_unique_module_ownership` (default `false`), `spec.module_coverage_ignore_globs` (default `["**/__init__.py"]`), and `spec.require_spec_touch_on_new_module` (default `false`, enforced in `rule0/guard.py --check-diff` so newly added `strict_src_dirs` modules must update `system_graph.json` and at least one of `capabilities/`, `contracts/`, `decisions/`, or `schemas/`).
- Invariants: no dangling node IDs, no self-edges, no cycles in `depends_on`, no direct or transitive `depends_on` edge reaching any node in `forbidden_deps`, and symmetric `capabilities` links with `CAP-*.md` (`owner_node`).

### Layer 2 — `spec/schemas/*.schema.json`
- Valid finite JSON object (`NaN`/`Infinity` forbidden) with required `title` (non-empty string), `type` (non-empty string), and `properties` (JSON object).

### Layer 3 — `spec/capabilities/CAP-*.md`
- **Required frontmatter:** `id` (must match filename stem), `title`, `status`, `owner_node` (must exist in `system_graph.json`), `tier` (in tier allowlist), `schemas` (list of repo-relative schema paths), `decisions` (list of `DEC-*` IDs), `contracts` (list of repo-relative contract paths), `source_issues` (list of issue numbers/IDs), `source_prs` (list of PR numbers/IDs).
- **Required body headings:**
  - `## Purpose & Behavior`
  - `## Fail-Closed Invariants`
  - `## Abstract Operator Affordances` *(describe operator intents and telemetry outputs without prescribing React/DOM/CLI widget frameworks)*
- All `schemas` and `contracts` paths MUST resolve strictly inside `--repo-root` (fail-closed path-traversal guard) and exist on disk.

### Layer 4 — `spec/decisions/DEC-*.md`
- **Required frontmatter:**
  - `id` (must match filename stem), `title`
  - `status` in `("accepted", "provisional", "pending_decision", "superseded", "rejected")`
  - `evidence_refs` (non-empty list of evidence references). Supports typed prefixes so ML/experimental and pure architecture/security ADRs coexist cleanly under `--verify-ledger` / `--ledger-path`:
    - `run:<run_id>` (or unprefixed `<run_id>`): verified against all configured/supplied JSONL ledgers (supports repeatable `--ledger-path` and glob patterns via `spec.ledger_paths` in `.agents/rule0.json`). An `accepted` decision cannot cite *only* `rejected_dead_end` ledger runs.
    - `pr:<N>`: positive integer or `owner/repo#N`.
    - `issue:<ref>`: positive integer, `owner/repo#N`, or alphanumeric ticket key (e.g., `ENG-142`, `LOCAL-1`, `bd-a1b2`).
    - `commit:<sha>`: 7–40 hex characters.
    - `doc:<rel_path>`, `test:<rel_path>`, `audit:<rel_path>`: must resolve strictly inside `--repo-root` and exist on disk.
  - `reopen_triggers` (non-empty list of concrete, falsifiable conditions that invalidate the decision)
  - `anti_specs` (list of explicitly rejected approaches/parameters that must NOT be rebuilt)
  - `capabilities` (list of `CAP-*` IDs, symmetric with `CAP.decisions`)
  - `source_issues`, `source_prs` (lists of issue/PR numbers/IDs)
- **Pending decisions & open questions (fail-closed anti-bloat fields):**
  - Use `status: pending_decision` for an entire unresolved ADR, or add optional `open_questions` (list of flat mapping entries) on any `DEC-*.md` (e.g., an `accepted` ADR carrying 1–2 unresolved `ASK_USER` choices).
  - Every `pending_decision` ADR and every `open_questions` entry MUST declare:
    - `default_in_code` (non-empty string): exact fail-closed default currently running, keeping clean-room rebuilds unambiguous while unresolved.
    - `blocking_for`: one of `"none"`, `"preprod"`, or `"release"`.
    - `options` (non-empty list of strings): candidate choices.
    - Optional `tracking_issue`: positive integer, `owner/repo#N`, alphanumeric ticket key (e.g., `ENG-142`, `bd-a1b2`), or `http(s)` URL linking to the corresponding `needs-decision` issue.
  - Each `open_questions` entry also requires `question` (non-empty string) and supports an optional unique `id` (defaults to `<DEC-ID>-OQ<N>`).
  - **Division of labor:** `spec/decisions/DEC-*.md` is the git-versioned source of truth for technical/architectural pending decisions, active fail-closed defaults, options, and resolution triggers. GitHub Issues (`needs-decision`) serve as the action queue / inbox / stakeholder discussion linking back to the `DEC-*` ID.
  - Compiled into the `## Pending Decisions & Open Questions` table in `spec/SPEC_INDEX.md` and `pending_decisions` array in `spec/spec_graph.json`. Query via `rule0/spec.py --pending-decisions` and enforce milestone gates with `--fail-on-blocking-decisions preprod|release` (exact `blocking_for` match; exits `1` on blockers).
- **Required body headings:**
  - `## Context & Evidence`
  - `## Decision`
  - `## Anti-Specs (Do Not Rebuild)`

### Layer 5 — `spec/contracts/` & Compiled Indexes
- Contracts (`CONTRACT-*.md` or structured contract specs referenced by `CAP-*.md`) define stack-independent protocol/safety/wire guarantees.
- `rule0/spec.py --compile-index` deterministically generates `spec/spec_graph.json` and `spec/SPEC_INDEX.md`.
- `rule0/spec.py --check-index-fresh` fails closed if either compiled index is missing or stale.

---

## 4. Historical Provenance & Coverage Reconstruction

When distilling an existing codebase retroactively into `spec/`, every `CAP-*.md` and `DEC-*.md` records `source_issues` and `source_prs` (positive integers or strings such as `[14, 27]` or `["#14"]`; numeric `#N` and `N` normalize identically). Use `rule0/spec.py --coverage-report` to audit which historical issues and PRs have been captured in `spec/`.

---

## 5. Cold Clean-Room Rebuild Audit Protocol

Before treating a `spec/` layer as locked:
1. Run `python3 <rule0>/rule0/spec.py --repo-root . --check --check-index-fresh --verify-ledger` (auto-discovering `spec_dir` and `ledger_paths` from `.agents/rule0.json`; add `--check-graph-imports` and `--check-module-coverage` when nodes declare `module_globs`).
2. Dispatch a **cold subagent** with read access **strictly limited to `spec/`** (never `src/`, `frontend/`, `scripts/`, or prior conversation context).
3. Ask the cold subagent to design a clean-room implementation and test plan from `spec/` alone, listing every ambiguity, missing invariant, implicit threshold, or UI framework assumption.
4. Resolve every gap inside `spec/` (never in chat-only prose) and re-compile the index.

---

## 6. Surgical Pre-Edit Context Retrieval (`--context-for`)

Before editing a module or resuming work after context compaction, agents can pull **only** the minimal relevant subgraph from `spec/` instead of loading the entire specification tree:

```bash
python3 <rule0>/rule0/spec.py --repo-root . --context-for <path_or_id> [--include-bodies] [--json]
```

- Accepts file paths (matched against node `module_globs` even before a new file exists on disk, or exact `CAP-*` / `DEC-*` / `schema` / `contract` paths) as well as exact node, `CAP-*`, or `DEC-*` IDs (repeatable).
- Returns only the owning node(s), direct `depends_on` / `dependent_nodes`, `forbidden_deps` (with their `module_globs`) / `forbidden_by`, relevant `CAP-*`, `DEC-*`, `anti_specs`, `pending_decisions` / `open_questions`, and referenced schemas/contracts. Fails closed on unknown targets, path escapes, or invalid spec state.
