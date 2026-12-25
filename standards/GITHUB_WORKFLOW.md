# GitHub Workflow, Issue Hygiene & Merge Discipline

> Harness-agnostic conventions for issues, labels, PR links, effort sizing, human authorization gates, and Dependabot coordination.

---

## 1. Clickable GitHub Links With Topic Context

- **NEVER** refer to a GitHub issue or pull request by bare number alone (e.g., `#114`, `PR #42`).
- **ALWAYS** include concise topic context and a clickable Markdown URL (`https://github.com/<owner>/<repo>/issues/<N>` or `/pull/<N>`).

---

## 2. Canonical Queue & Workflow Labels

Repositories share one workflow vocabulary while defining their own subsystem `area:*` map in `.agents/rule0.json`:

| Label | Meaning |
| :--- | :--- |
| `greenlit:cloud` | Vetted, self-contained slice runnable in a stateless remote sandbox |
| `greenlit:cloud-draft` | Vetted slice where a remote worker implements code + unit tests and hands off via Draft PR for local verification |
| `greenlit:local` | Vetted slice requiring local datasets, hardware, GPUs, or simulators |
| `in-progress:cloud` / `in-progress:local` / `in-progress:remote` | Actively claimed by a remote or local worker |
| `pr-open:cloud` / `pr-open:local` / `pr-open:remote` | Implementation complete with an open PR awaiting integration |
| `integrated:train` | Merged onto rolling integration branch (`integrate/train`); stays `OPEN` until promoted to `main` |
| `needs-local-context` | Paused by a remote worker due to missing local hardware/data/services; awaiting local validation |
| `needs-decision` | Active task blocked on a concrete A/B trade-off requiring a human call |
| `needs-design-and-approval` | Exploratory epic or unapproved roadmap concept |
| `blocked` | Blocked on prerequisite work; fail-closed against claiming |
| `worktrain` | Ordered container Epic grouping sub-issues into a sequential `area:*` track (never claimed directly) |
| `priority:high` | Fast-track stability or urgent fix |

---

## 3. Effort Sizing, Feature Branches & Human Gates

1. **T-Shirt Sizing Only:** Express effort strictly as `XS`, `S`, `M`, `L`, or `XL` — never hours or days.
2. **Feature Branches & Pull Requests:** Land changes via feature branches and PRs (`Closes #<N>`) rather than pushing directly to `main`.
3. **Human Authorization Gate:** Never merge to `main`, cut a release tag, or deploy to production without explicit human authorization. For release-vs-deploy separation, fail-closed recovery defaults (roll back in production; iterate forward in prod-like pre-prod), and incident freezes, see [`RELEASE_AND_DEPLOY.md`](RELEASE_AND_DEPLOY.md).
4. **Consolidated Dependabot Ordering Gate:** Merge consolidated dependency PRs **first** in an integration train; **never** close raw `dependabot/*` PRs before `origin/main` contains the consolidated commit (closing early mutes Dependabot notifications for those versions).
5. **Cross-Platform Shell Hygiene:** On Windows PowerShell 5.1, never chain commands with `&&`/`||` (use `;` and check `$LASTEXITCODE`) and use single-quoted `@' ... '@` here-strings for bodies containing `$`. On macOS/Linux, use POSIX scripts and `python3`.

---

## 4. Cross-Repo Issue/PR Leak Guard & Edit-History Caveat

When filing or commenting on an upstream or external GitHub repository (`gh issue create|edit|comment` or `gh pr create|edit|comment` with `--repo`/`-R` or a cross-repo issue/PR URL) from a private (or visibility-unverifiable) repository:

1. **Fail-Closed `PreToolUse` Guard (`rule0.enforce_cross_repo_leak_guard`):** Enabled by default (`true`). Blocks cross-repo writes to `PUBLIC` (or unverifiable) repositories whenever title/body/`--body-file` references the source repository name, `github_repo` slug, private GitHub URL, local file/module paths under configured `strict_src_dirs` / `scan_dirs`, concrete spec IDs (e.g., `DEC-001`, `CAP-001`, `CONTRACT-001`, `HAZ-001`), or any custom `rule0.private_repo_tokens` entry. Unreadable `--body-file` / `-F -` inputs fail closed.
2. **Generalize Before Posting:** Replace private identifiers with abstract placeholders (`DEC-*`, `CAP-*`, `CONTRACT-*`, `HAZ-*`, `<repo>`, `src/<module>.py`) or obtain explicit human sign-off before posting externally.
3. **Edit-History Caveat:** Editing a public GitHub issue, PR description, or comment afterward does **not** purge leaked text — GitHub retains prior revisions in the edit history until each revision is deleted in the web UI or the issue/PR/comment is deleted and recreated.

---

## 5. End-of-Response Warnings & Audit Footer

End implementation, verification, and audit responses cleanly with:
- `### ✅ Warnings & Audit Summary` when `0` issues or warnings remain, or
- `### ⚠️ Warnings & Audit Summary` when `> 0` issues or warnings remain (including any CI summary report link when GitHub Actions ran).
