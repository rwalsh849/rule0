# Distribution & Release Channels Guide (`rule0`)

Operator and consumer reference for publishing and installing `rule0` across GitHub Releases, PyPI (`pip` / `pipx` / `uvx`), Homebrew, `pre-commit`, GitHub Actions Marketplace, and AI coding agent / IDE plugin ecosystems.

---

## 1. PyPI & TestPyPI Distribution (`pip` / `pipx` / `uvx`)

### Package Name Availability
- Verified on **`2026-12-21`**: package name **`rule0`** returned **HTTP `404` (available)** on both **PyPI** (`https://pypi.org/pypi/rule0/json`) and **TestPyPI** (`https://test.pypi.org/pypi/rule0/json`). No fallback package rename is required.

### Option A — Materialized & Version-Stamped Assets (No Submodule Required)
Because `rule0` is pure Python `>= 3.12` standard library (`dependencies = []`), `sdist` and `py3-none-any` wheel builds bundle `standards/`, `skills/`, `enforcement/git-hooks/`, `examples/`, `CHANGELOG.md`, and `adapters/antigravity/quota_audit.py` directly inside the package (read via `importlib.resources.files("rule0")`):
- **Submodule-free onboarding (`pip` / `pipx` / `uvx` / `brew`):** `rule0 init --level 1|2|3 --harness auto|claude|cursor|codex|antigravity` materializes only the chosen adoption Level's Markdown standards and Open Agent Skills into a version-stamped `.agents/rule0/` directory (`VERSION` + `MANIFEST.json`), generates non-clobbering native harness files (`.claude/settings.json` hook merge, `.cursor/rules/rule0.mdc`, root `AGENTS.md`, or `.agents/rules/rule0.md`), and installs lightweight `.git/hooks/` wrappers without requiring `.rule0/` as a Git submodule.
- **Upgrades & drift detection:** `rule0 guard --check` warns when `.agents/rule0/VERSION` lags behind the installed `rule0` package version; `rule0 sync` refreshes materialized assets, managed Git hooks, and recorded harness adapters in place.
- **Submodule compatibility:** Mounting `.rule0/` as a pinned Git submodule remains fully supported from the same single source of truth.

### 3-Step Operator Checklist to Enable OIDC Trusted Publishing
`.github/workflows/release.yml` ships with zero stored secrets and skips `publish-pypi` safely until explicitly enabled by the repository owner:

1. **Register Pending Trusted Publisher on PyPI (and optionally validate on TestPyPI first):**
   - In PyPI (`Account settings -> Publishing -> Add a new pending publisher`), set:
     - **PyPI Project Name:** `rule0`
     - **Owner:** `rwalsh849`
     - **Repository name:** `rule0`
     - **Workflow name:** `release.yml`
     - **Environment name:** `pypi`
2. **Create the `pypi` GitHub Environment:**
   - In GitHub (`Settings -> Environments -> New environment -> pypi`), restrict deployment branches/tags to **`v*` tags** and optionally add **Required reviewers** for human approval before irreversible PyPI publication.
3. **Flip `ENABLE_PYPI_PUBLISH=true`:**
   - In GitHub (`Settings -> Secrets and variables -> Actions -> Variables`), create repository variable `ENABLE_PYPI_PUBLISH` set to `true`. No `PYPI_API_TOKEN` or long-lived secret is ever created or stored.

Once enabled, consumers install or run ephemerally via:
```bash
pip install rule0
pipx install rule0
uvx --from rule0 rule0-guard --repo-root . --check
```

---

## 2. Automated GitHub Releases, Checksums & Provenance Attestations

[`.github/workflows/release.yml`](../.github/workflows/release.yml) runs automatically on `v*` tag pushes (and supports manual `workflow_dispatch` for an existing `vX.Y.Z` tag):

1. **`verify` Gate:** Blocks artifact creation unless unit tests + timing budgets + static test audits (`rule0/test_audit.py`), cold Rule 0 structural & self-check parity (`rule0/guard.py --check --no-cache`), and strict SDID self-spec validation via companion `rule0-sdid` (`sdid spec --strict-undeclared-deps --check-polyglot-roots --fail-on-pending-fragments`) all pass.
2. **`release` Job (`needs: verify`):**
   - **Fail-closed version parity:** Verifies the `vX.Y.Z` tag matches `pyproject.toml` (`[project].version`), `rule0/__init__.py` (`__version__`), and `adapters/antigravity/plugin.json` (`version`).
   - **Release notes extraction:** Parses `CHANGELOG.md` in Python to extract the exact `## X.Y.Z` section and fails closed if the `### Upgrade Notes` subsection is missing.
   - **Artifacts & checksums:** Builds `rule0-<version>.tar.gz` and `rule0-<version>-py3-none-any.whl` (`python3 -m build`), generates `dist/SHA256SUMS.txt`, and uploads those exact bytes to the GitHub Release (`softprops/action-gh-release@v3`) and downstream `publish-pypi` job.
   - **Isolated wheel smoke gate:** Installs `dist/*.whl` (`--no-deps --no-index`) into an isolated `$RUNNER_TEMP/wheel-smoke-venv` and verifies `rule0 --version`, `rule0 init --level 1 --harness claude,cursor,codex,antigravity`, `rule0 check --no-cache`, `rule0 upgrade-notes --from-version 0.18.0`, and `rule0 quota-audit --json` inside a clean `$RUNNER_TEMP/wheel-smoke-repo` outside `$GITHUB_WORKSPACE` (exercising packaged `rule0/_bundled_assets/` with zero source-checkout fallback) before uploading or attesting distributions.
   - **SLSA build provenance:** Generates cryptographic GitHub Artifact Attestations (`actions/attest-build-provenance@v4`). Consumers can verify downloaded release artifacts via:
     ```bash
     gh attestation verify rule0-*.whl --repo rwalsh849/rule0
     ```
3. **Environment Protection Policy:** Pushing a `v*` tag already follows the mandatory Pre-Release Zero-Context Cold Audit ([`standards/RELEASE_AND_DEPLOY.md`](../standards/RELEASE_AND_DEPLOY.md) Section 7), so GitHub Release creation runs automatically on verified tags while PyPI publication sits behind the `pypi` GitHub Environment. Operators who also want a manual click gate before creating GitHub Releases can attach a `github-release` environment with required reviewers to the `release` job.

---

## 3. Homebrew Distribution (`rwalsh849/homebrew-tap` -> `homebrew-core`)

### Phase 1 — Personal Tap (`rwalsh849/homebrew-tap`)
Because `homebrew-core` enforces public adoption thresholds on new repositories, ship Phase 1 via a personal tap (`brew install rwalsh849/tap/rule0`):

1. Create public GitHub repository `rwalsh849/homebrew-tap`.
2. Copy [`docs/homebrew/rule0.rb`](homebrew/rule0.rb) to `Formula/rule0.rb` in `rwalsh849/homebrew-tap`.
3. Replace the `url` version and `sha256` placeholder with the `.tar.gz` SHA-256 emitted in the GitHub Release's `SHA256SUMS.txt`.
4. Verify locally with `brew install --build-from-source ./Formula/rule0.rb && brew test rule0 && brew audit --strict rule0`.

### Automating Formula Bumps on Release
- **Option 1 (Manual / Semi-Automated CLI — zero cross-repo tokens):** Run `brew bump-formula-pr --url <release-sdist-url> --sha256 <sha256> rwalsh849/tap/rule0` after `release.yml` publishes `SHA256SUMS.txt`.
- **Option 2 (CI Automation via `release.yml`):** Add a post-release job using `mislav/bump-homebrew-formula-action@v3` authenticated with a fine-grained GitHub PAT (`HOMEBREW_TAP_TOKEN`) scoped **strictly** to `rwalsh849/homebrew-tap` (`contents: write` / `pull-requests: write`, gated behind a `homebrew` GitHub Environment).

### `homebrew-core` Graduation Criteria vs. `uvx` / `pipx`
Submit `Formula/r/rule0.rb` to `Homebrew/homebrew-core` only after meeting Homebrew's official acceptable-formula bar:
- **Notability threshold:** Public OSS adoption (`>= 75` GitHub stars, `>= 30` forks, or `>= 30` watchers) and `>= 30` days of stable tagged SemVer release history.
- **Zero resource blocks:** Because `rule0` has `dependencies = []` (pure Python `>= 3.12` stdlib), the formula needs zero generated `resource` stanzas (`brew update-python-resources` stays empty), making ongoing bottle maintenance trivial.

| Channel | Best For | Pros | Trade-Offs |
| :--- | :--- | :--- | :--- |
| **`uvx` / `pipx`** | Python & polyglot devs with `uv`/`pipx` installed | Zero tap maintenance; instant per-project version pinning (`uvx rule0@X.Y.Z`) | Requires Python/`uv`/`pipx` toolchain on PATH |
| **Homebrew (`brew`)** | macOS/Linux developers wanting a global system CLI | Familiar `brew install` / `brew upgrade`; manages `python@3.12` bottle automatically | Single global version per machine; requires formula SHA bumps per release |
| **`.rule0` Submodule** | Strict repo-pinned multi-agent teams | Immutable per-commit repo pin with zero external package manager needed | Git submodule ergonomics (`--recurse-submodules`) |

---

## 4. Ecosystem-Native Channels

### A. `pre-commit` Framework ([`.pre-commit-hooks.yaml`](../.pre-commit-hooks.yaml))
Repositories already using [`pre-commit`](https://pre-commit.com/) can run `rule0` without modifying `core.hooksPath`:

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/rwalsh849/rule0
    rev: vX.Y.Z # pin to a release tag or 40-char commit SHA
    hooks:
      - id: rule0-guard-diff
      - id: rule0-test-audit
      # Enable for Level 2+ SDID repositories:
      # - id: rule0-spec
      # Optional cold full-repo gate on pre-push:
      # - id: rule0-guard
      #   args: ["--repo-root", ".", "--check", "--no-cache"]
      #   stages: [pre-push]
```

### B. GitHub Actions Marketplace ([`action.yml`](../action.yml))
Consumers can embed `rule0` as a single step inside an existing CI job via the root composite [`action.yml`](../action.yml) (or continue calling the standalone reusable workflow `.github/workflows/rule0-ci.yml`):

```yaml
steps:
  - uses: actions/checkout@v7
    with:
      fetch-depth: 0

  - name: Run Rule 0 Guard & SDID Gate
    uses: rwalsh849/rule0@vX.Y.Z
    with:
      python-version: "3.12"
      check-diff: "true"
      spec-check: "auto" # 'true', 'false', or 'auto' (runs when spec/architecture/system_graph.json exists)
```

*(Marketplace publishing note: GitHub Actions Marketplace listing is activated on GitHub by checking **"Publish this Action to the GitHub Marketplace"** when editing or creating a tagged GitHub Release once `action.yml` with `branding:` is on the release tag.)*

### C. AI Coding Agent & IDE Plugin Ecosystems

Run `rule0 init --level 1 --harness auto` (or pass `--harness claude,cursor,codex,antigravity` explicitly) to generate non-clobbering native adapters and record them in `.agents/rule0/MANIFEST.json` for `rule0 sync`:

| Harness / IDE | Native Packaging Artifact | Distribution & Wiring Path |
| :--- | :--- | :--- |
| **Antigravity** | `.agents/rules/rule0.md` + [`adapters/antigravity/plugin.json`](../adapters/antigravity/plugin.json) + [`hooks.json`](../adapters/antigravity/hooks.json) | `rule0 init --level 1 --harness antigravity` emits `.agents/rules/rule0.md` alongside `.agents/rule0/`; full plugin bundle also ready for `.agents/plugins.json` workspace registration (`PreInvocation`, `PreToolUse`, `Stop` hooks + skills/rules). |
| **Claude Code** | `.claude/settings.json` (`PreToolUse`/`Stop` hooks) + Open Agent Skills (`skills/*/SKILL.md`) | `rule0 init --level 1 --harness claude` cleanly merges `hooks.PreToolUse` and `hooks.Stop` entries invoking `rule0 guard --repo-root .` without erasing existing user settings or hooks (failing closed on invalid JSON). |
| **Cursor** | `.cursor/rules/rule0.mdc` thin pointer | `rule0 init --level 1 --harness cursor` creates a non-clobbering `.cursor/rules/rule0.mdc` rule pointing to `.agents/rule0/standards/RULE0.md` and `rule0 guard --check`. |
| **OpenAI Codex** | Root `AGENTS.md` + Open Agent Skills (`skills/*/SKILL.md`) | `rule0 init --level 1 --harness codex` (or `--harness auto` fallback) emits a concise non-clobbering `AGENTS.md` Thin-Router snippet alongside portable Git hooks and GitHub Actions CI. |

#### Positioning: Standalone First — Works Underneath OpenSpec, GitHub Spec Kit & BMAD
`rule0` is packaged first and foremost as **standalone, harness-agnostic mechanical guardrails** (Level 1 AST/diff/test/hook enforcement) with opt-in Level 2–3 SDID and experiment-ledger tooling via companion [`rwalsh849/rule0-sdid`](https://github.com/rwalsh849/rule0-sdid). Teams already using **OpenSpec**, **GitHub Spec Kit**, or **BMAD** for pre-code feature specifications can install `rule0` Level 1 (plus optional `spec/architecture/system_graph.json` and `sdid ledger`) underneath those workflows as the deterministic CI/AST enforcement layer without replacing their existing spec format.

### D. Docker / GHCR Container Image — Explicit Non-Goal
Publishing a `ghcr.io/rwalsh849/rule0` Docker image is **intentionally deferred as a non-goal**:
- `rule0` is 100% pure Python `>= 3.12` standard library with zero C extensions or third-party runtime packages (`0s` startup directly via `python3`, `action.yml`, `uvx`, `pipx`, or `brew`).
- Maintaining a container image introduces base-image OS/CVE rebuild churn, slower container pulls than composite `action.yml` execution, and bind-mount UID / `git config safe.directory` friction with zero dependency-isolation benefit. Revisit only if consumers later request a hermetic polyglot bundle pre-packaging external toolchains (`node`/`tsc`, `golangci-lint`, `rust`/`clippy`).
