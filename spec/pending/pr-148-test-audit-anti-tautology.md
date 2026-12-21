---
kind: delta
targets: [DEC-013, CAP-002]
evidence_refs:
  - issue:148
  - test:tests/test_test_audit_quality.py
source_issues: [148]
---

## Wave 2 Implementation Delta (`DEC-013` / `CAP-002`, Issue #148)

- Added pure-stdlib AST and Git-diff test quality analysis in `rule0/_guard_test_quality.py` (under `guard_engine`) and wired it into `rule0/test_audit.py` (`audit_test_quality_static`, `audit_test_diff`, `summarize_rule_counts`, `--check-static`, `--check-diff --base-ref <ref>`, `--fail-on-diff`, `--allow-test-deletion`, and `--json` hotspot export):
  1. **`[TestNoAssertion]` (`--check-static`):** Flags `def test_*` / `async def test_*` functions and methods with zero effective assertions, transitively resolving intra-module, intra-class, inherited, and nested helper functions via cycle-safe AST analysis while distinguishing `strict_src_dirs` SUT functions named `check_*`/`verify_*` from test assertion helpers.
  2. **`[TestMockTautology]` (`--check-static`):** Flags tests that construct or patch `unittest.mock` objects (`Mock`, `MagicMock`, `AsyncMock`, `@patch*`, `with patch*`) and assert solely on mock return values or mock call metadata without invoking any real non-mock target under test.
  3. **`[TestAssertionWeakened]` (`--check-diff --base-ref <ref>`):** Compares Python test modules against `git merge-base <base_ref> HEAD` to catch deleted `test_*` functions/methods (accounting for 1-to-1 moves/renames preserving assertion strength), newly added skip/xfail decorators or `skipTest` calls, reduced effective assertion counts, and exact-to-weak assertion downgrades (`assertEqual` / `assertRaises` -> `assertIsNotNone` / `assertTrue(bool(...))`), failing closed on invalid `--base-ref` or `SyntaxError`.
  4. **Structured JSON & `DEC-012` Hotspot Export (`--json`):** Emits `quality_violations`, `diff_violations`, `no_assertion_violations`, `mock_tautology_violations`, `assertion_weakened_violations`, `counts_by_rule`, and `hotspots` (including `attention_hotspots` conforming to `spec/schemas/review_receipt.schema.json`).

### Verification Node IDs for Wave 4 Promotion (`DEC-013`)

- `verification_tests`:
  - `tests/test_test_audit_quality.py::TestTestAuditQualityStatic::test_no_assertion_resolves_helpers_and_honors_valid_rule0_ok`
  - `tests/test_test_audit_quality.py::TestTestAuditQualityStatic::test_rule0_own_test_suite_has_zero_static_quality_false_positives`
  - `tests/test_test_audit_quality.py::TestTestAuditDiffGuard::test_diff_honors_rule0_ok_and_allow_test_deletion_flag_profile_b`
- `negative_verification_tests`:
  - `tests/test_test_audit_quality.py::TestTestAuditQualityStatic::test_no_assertion_catches_hollow_tests_and_rejects_bare_rule0_ok_profile_a`
  - `tests/test_test_audit_quality.py::TestTestAuditQualityStatic::test_mock_tautology_catches_direct_mock_echo_and_passes_real_seams_profile_b`
  - `tests/test_test_audit_quality.py::TestTestAuditDiffGuard::test_diff_catches_deletion_skip_count_drop_and_strength_downgrade`
  - `tests/test_test_audit_quality.py::TestTestAuditDiffGuard::test_diff_fails_closed_on_missing_or_invalid_base_ref_and_syntax_error`
