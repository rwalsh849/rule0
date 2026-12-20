---
name: Generalization / Upstream Proposal
about: Propose a domain-neutral guard, skill, standard, or tracker template discovered in a consumer repo
labels: enhancement
---

## Origin & Problem Class
<!-- What recurring agent or engineering failure mode did this catch in practice? -->

## Why It Belongs Upstream in `rule0`
- [ ] Domain-neutral (no repo-specific names, stacks, or external SDKs required inside `rule0/`)
- [ ] Pure Python standard library (`>= 3.12`) or pure-Markdown standard/skill
- [ ] Opt-in or fail-closed behind typed `.agents/rule0.json` config (won't break existing consumers)

## Proposed Change & Scope
- **Target files:**
- **Upgrade impact on existing consumers:** `None (drop-in)` | `Opt-in config` | `Breaking (needs ### Upgrade Notes)`
- **Effort:** `XS` / `S` / `M` / `L` / `XL`
