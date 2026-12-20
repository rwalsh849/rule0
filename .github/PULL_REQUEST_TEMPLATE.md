## Summary

<!-- What problem does this solve, and why does it belong upstream in `rule0` rather than in a consumer repo? -->

## Checklist

- [ ] Pure Python standard library (`>= 3.12`) in `rule0/` and `scripts/` (zero runtime dependencies)
- [ ] Zero consumer-repo hardcoding (behavioral differences live in `.agents/rule0.json` / `rule0/config.py`)
- [ ] Regression tests added in `tests/` (Profile A single-package and/or Profile B monorepo)
- [ ] `CHANGELOG.md` `### Upgrade Notes` updated if this changes behavior, defaults, schemas, or adapter rules (and version pins synced if cutting a release)
- [ ] `python3 -m unittest discover -s tests -q` passes
- [ ] `python3 rule0/guard.py --repo-root . --check --no-cache` passes
- [ ] `python3 rule0/guard.py --repo-root . --check-diff --base-ref origin/main` passes
