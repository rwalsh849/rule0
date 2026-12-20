# Contributing to `rule0`

PRs and issues from both **humans and coding agents** are welcome. Most improvements start as a real failure mode caught in a consumer repository and generalized back here.

## Upstream to `rule0` vs. Keep Local

| Upstream to `rule0` (PR welcome!) | Keep Local in Your Repo |
| :--- | :--- |
| Domain-neutral failure mode that helps any repo | Stack- or domain-specific checks → `scripts/rule0_repo_checks.py` |
| Pure Python standard library (`>= 3.12`, zero runtime deps) | External SDKs / CLIs (Linear, Jira, Beads, etc.) → `queue.tracker_module` |
| Configurable via typed fields in `.agents/rule0.json` | Project-specific runtime invariants → `docs/agents/DOMAIN_PROBES.md` |
| Works across both Profile A (single-package) and Profile B (monorepo) | Anything branching on one consumer repository's name |

## Pull Request Bar

1. **Pure stdlib in `rule0/` and `scripts/`:** No third-party runtime dependencies.
2. **Zero consumer-repo hardcoding:** Put behavioral differences behind `.agents/rule0.json` (`rule0/config.py`).
3. **Dual-profile regression tests:** Add Profile A and/or Profile B coverage in `tests/` matching your change.
4. **Upgrade-safe releases (current users first):** When changing behavior, defaults, adapter rules, or schemas, add a `### Upgrade Notes` bullet in `CHANGELOG.md` and keep `adapters/antigravity/plugin.json`, `rule0/__init__.py`, `pyproject.toml`, `README.md`, `HARNESS_INTEGRATION.md`, `enforcement/github-actions/rule0-ci.yml`, `skills/adopt-rule0/SKILL.md`, and `CHANGELOG.md` in sync (enforced by `scripts/rule0_self_checks.py`).
5. **Pass checks locally:**
   ```bash
   python3 -m unittest discover -s tests -q
   python3 rule0/guard.py --repo-root . --check --no-cache
   python3 rule0/guard.py --repo-root . --check-diff --base-ref origin/main
   ```

## For Coding Agents Working in Consumer Repos

If you spot a generic guard, reusable tracker template, or generalizable gap while working inside a consumer repo:
- **Never** edit files inside the pinned `.rule0/` submodule from that consumer repo.
- Mention it once under `Follow-ups / Unlogged Discoveries:` as an optional **upstream `rule0` PR/issue candidate**, citing why it is domain-neutral and pointing the user to `.rule0/CONTRIBUTING.md`.
