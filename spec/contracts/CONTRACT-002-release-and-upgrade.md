# CONTRACT-002 — Release Synchronization, Upgrade Notes & Host Respect

## Scope
Applies to every tagged release of `rule0` and every consumer-facing setup/upgrade surface (`install_hooks.sh`, reusable CI, `AGENTS.md` templates, `CHANGELOG.md`).

## Mandatory Invariants
1. **Eight-File Release Version Parity:** Before any release tag `vX.Y.Z` is accepted, all of the following MUST match `X.Y.Z` / `vX.Y.Z` exactly (enforced mechanically by `scripts/rule0_self_checks.py`):
   - `adapters/antigravity/plugin.json` (`"version"`, canonical source)
   - `rule0/__init__.py` (`__version__`)
   - `pyproject.toml` (`[project].version`)
   - `README.md` (every `vX.Y.Z` pin)
   - `HARNESS_INTEGRATION.md` (every `vX.Y.Z` pin)
   - `enforcement/github-actions/rule0-ci.yml` (every `vX.Y.Z` pin)
   - `skills/adopt-rule0/SKILL.md` (every `vX.Y.Z` pin)
   - `CHANGELOG.md` (`## X.Y.Z` heading)
2. **Mandatory `### Upgrade Notes` Per Release:** Every `## X.Y.Z` section in `CHANGELOG.md` MUST contain a `### Upgrade Notes` subsection explicitly stating drop-in compatibility, new opt-in knobs, or required migration steps (including moved adapter rules or renamed schema strings).
3. **No Stale Tags or Silent Downgrades:** Any `vX.Y.Z` Git tag pointing at `HEAD` MUST equal `v<plugin.json.version>`, and `<plugin.json.version>` MUST NOT be lower than the highest reachable `vX.Y.Z` tag.
4. **Layout Documentation Parity:** Every public `rule0/*.py` module (excluding `__init__.py` and `_`-prefixed files), every `examples/*/` directory, and every `examples/trackers/*.py` template MUST be referenced in `README.md` (and `HARNESS_INTEGRATION.md` for tracker templates).
5. **Non-Clobbering, Repo-Relative Hook Setup:** `enforcement/git-hooks/install_hooks.sh` MUST resolve physical paths (`pwd -P`), configure a repo-relative `core.hooksPath` when inside the repo, and fail closed (exit non-zero) if `core.hooksPath` is already set to another value unless `--force` is explicitly passed.
6. **Hosted Callable CI Workflow Placement:** GitHub Actions `on: workflow_call` workflows MUST reside directly under `.github/workflows/` (`.github/workflows/rule0-ci.yml`); files under `enforcement/` are explicitly labeled copy-paste templates.
7. **Thin-Router `AGENTS.md` Budget:** Hard ceiling `< 24,000` bytes enforced by `guard_engine --check`; soft advisory target `<= 8,000` bytes and `< 3` fenced code blocks surfaced only via read-only `guard_engine --advise`.
