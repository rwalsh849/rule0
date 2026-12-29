"""Tests for pure-stdlib Java support: Layer Gravity lexing, opt-in guard checks, and JUnit discovery (#360)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from rule0._guard_advise import build_adoption_advice
from rule0._guard_layer_lex import (
    extract_java_imports,
    extract_java_package,
    strip_c_style_comments_preserving_lines,
)
from rule0.config import ConfigError, load_config
from rule0.guard import audit_diff_rule0_invariants, audit_repo_rule0_invariants


def _git(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        capture_output=True,
        text=True,
        timeout=15.0,
    )


def _init_git_repo(root: Path) -> None:
    _git(root, "init", "-b", "main")
    _git(root, "config", "user.email", "t@example.com")
    _git(root, "config", "user.name", "Tester")
    _git(root, "add", ".")
    _git(root, "commit", "-m", "init")


def _write_files(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        fp = root / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(content, encoding="utf-8")


class TestJavaLexerAndImports(unittest.TestCase):
    def test_java_comments_strings_chars_text_blocks_and_division_preserve_line_alignment(self) -> None:
        src = "\n".join(
            [
                "package com.acme.demo;",
                "// import com.acme.db.FakeLineComment;",
                "/* import com.acme.db.FakeBlockComment;",
                " * SELECT * FROM secret",
                " */",
                "/** Javadoc: /Users/alice/secret.txt */",
                "public class Demo {",
                '    String s = "not // a comment /* either */ \\"quoted\\"";',
                "    char slash = '/';",
                "    char quote = '\"';",
                '    String sql = """',
                '        SELECT "col" FROM items',
                '        WHERE path = "/home/bob/data"',
                '        AND note = \\"\\"\\"still inside\\"\\"\\"',
                '        AND end = "ok"""";',
                "    int ratio = 100 / 5 / 2; // rule0-ok: division must stay code",
                "}",
            ]
        )
        both_text, code_text, str_text, comment_lines = strip_c_style_comments_preserving_lines(src, is_java=True)
        src_lines = src.split("\n")
        self.assertEqual(len(both_text.split("\n")), len(src_lines))
        self.assertEqual(len(code_text.split("\n")), len(src_lines))
        self.assertEqual(len(str_text.split("\n")), len(src_lines))
        self.assertEqual(len(comment_lines), len(src_lines))

        # Comments are stripped from code and strings
        self.assertNotIn("FakeLineComment", code_text)
        self.assertNotIn("FakeBlockComment", code_text)
        self.assertNotIn("/Users/alice", str_text)
        self.assertIn("FakeLineComment", comment_lines[1])
        self.assertIn("rule0-ok: division must stay code", comment_lines[15])

        # Text block content appears in str_text, NOT in code_text
        self.assertNotIn("SELECT", code_text)
        self.assertIn("SELECT", str_text)
        self.assertIn("/home/bob/data", str_text)
        self.assertIn("still inside", str_text)

        # Division after text block remains intact in code_text (not swallowed as JS regex!)
        self.assertIn("int ratio = 100 / 5 / 2;", code_text)

    def test_java_package_imports_wildcards_static_and_intra_package_siblings(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_files(
                root,
                {
                    "src/main/java/com/acme/api/OrderController.java": (
                        "package com.acme.api;\n"
                        "import com.acme.db.UserRepo;\n"
                        "import static com.acme.db.SqlUtil.execQuery;\n"
                        "import com.acme.internal.*;\n"
                        "import com.other.ShadowedHelper;\n"
                        "// import com.acme.db.CommentedOut;\n"
                        "public class OrderController {\n"
                        '    String doc = """\n'
                        "        import com.acme.db.InTextBlock;\n"
                        "        LocalDao\n"
                        '        """;\n'
                        "    private final LocalDao dao = new LocalDao();\n"
                        "    private final ShadowedHelper helper = new ShadowedHelper();\n"
                        "    public void run() { this.LocalDao(); }\n"
                        "}\n"
                    ),
                    "src/main/java/com/acme/api/LocalDao.java": (
                        "package com.acme.api;\npublic class LocalDao {}\n"
                    ),
                    "src/main/java/com/acme/api/ShadowedHelper.java": (
                        "package com.acme.api;\npublic class ShadowedHelper {}\n"
                    ),
                },
            )
            fp = root / "src/main/java/com/acme/api/OrderController.java"
            rel = "src/main/java/com/acme/api/OrderController.java"
            _both, code_text, _str, _comments = strip_c_style_comments_preserving_lines(
                fp.read_text(encoding="utf-8"), is_java=True
            )
            self.assertEqual(extract_java_package(code_text), "com.acme.api")
            imports = extract_java_imports(code_text, rel, file_path=fp)
            names = [name for _ln, name, _cands in imports]

            self.assertIn("com.acme.db.UserRepo", names)
            self.assertIn("com.acme.db.SqlUtil.execQuery", names)
            self.assertIn("com.acme.internal.*", names)
            self.assertIn("com.other.ShadowedHelper", names)
            self.assertIn("com.acme.api.LocalDao", names)
            # Shadowed sibling must NOT be reported as com.acme.api.ShadowedHelper
            self.assertNotIn("com.acme.api.ShadowedHelper", names)
            # Commented / text-block imports must NOT be extracted
            self.assertNotIn("com.acme.db.CommentedOut", names)
            self.assertNotIn("com.acme.db.InTextBlock", names)
            # Only the real type reference on line 12 (not `this.LocalDao()` on line 14 or text block on line 10)
            dao_lines = [ln for ln, name, _c in imports if name == "com.acme.api.LocalDao"]
            self.assertEqual(dao_lines, [12])


class TestJavaLayerGravity(unittest.TestCase):
    def test_java_layer_gravity_cascading_imports_siblings_patterns_cross_stack_and_complexity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            lg_cfg = {
                "stacks": {
                    "billing": [
                        {"name": "db", "paths": ["billing/src/main/java/com/acme/billing/db/**", "billing/src/main/java/com/acme/billing/app/*Dao.java"]},
                        {"name": "service", "paths": ["billing/src/main/java/com/acme/billing/service/**"]},
                        {"name": "api", "paths": ["billing/src/main/java/com/acme/billing/api/**", "billing/src/main/java/com/acme/billing/app/*Controller.java"]},
                    ],
                    "analytics": [
                        {"name": "warehouse", "paths": ["analytics/src/main/java/com/acme/analytics/**"]},
                    ],
                },
                "forbidden_imports_above_layer": [
                    {
                        "stack": "billing",
                        "layer": "db",
                        "modules": ["java.sql", "com.acme.billing.db", "billing/src/main/java/com/acme/billing/app/*Dao.java"],
                        "rationale": "Only billing.db may access JDBC or DAOs",
                    }
                ],
                "forbidden_patterns_above_layer": [
                    {
                        "stack": "billing",
                        "layer": "db",
                        "patterns": [r"SELECT\s+\*\s+FROM"],
                        "rationale": "Keep raw SQL inside billing.db",
                    }
                ],
                "cross_stack_rules": [
                    {
                        "from": "billing.*",
                        "forbid": ["analytics.*"],
                        "rationale": "Billing must not import Analytics",
                    }
                ],
                "layer_complexity_ratchet": [
                    {
                        "stack": "billing",
                        "layer": "api",
                        "max_mutable_globals": 0,
                        "max_handler_branches": 2,
                    }
                ],
            }
            _write_files(
                root,
                {
                    ".agents/rule0.json": json.dumps(
                        {
                            "schema_version": "1.0",
                            "rule0": {
                                "scan_dirs": ["billing", "analytics"],
                                "strict_src_dirs": ["billing", "analytics"],
                                "check_runtime_airgap": False,
                                "layer_gravity": lg_cfg,
                            },
                        }
                    ),
                    # Clean DB layer (allowed to import java.sql and use SELECT *)
                    "billing/src/main/java/com/acme/billing/db/InvoiceRepo.java": (
                        "package com.acme.billing.db;\n"
                        "import java.sql.Connection;\n"
                        "public class InvoiceRepo {\n"
                        '    String q = "SELECT * FROM invoices";\n'
                        "}\n"
                    ),
                    # Clean sibling DAO in app package
                    "billing/src/main/java/com/acme/billing/app/InvoiceDao.java": (
                        "package com.acme.billing.app;\npublic class InvoiceDao {}\n"
                    ),
                    # Clean API layer with comment/Javadoc mentioning SQL & exemption on import
                    "billing/src/main/java/com/acme/billing/api/CleanController.java": (
                        "package com.acme.billing.api;\n"
                        "import java.sql.Types; // rule0-ok: JDBC enum constant only\n"
                        "/** Never run SELECT * FROM invoices here */\n"
                        "// SELECT * FROM users\n"
                        "public class CleanController {\n"
                        "    public static final int MAX_ITEMS = 10;\n"
                        "    public int handle(int x) {\n"
                        "        if (x > 0) { return x; }\n"
                        "        return 0;\n"
                        "    }\n"
                        "}\n"
                    ),
                    "analytics/src/main/java/com/acme/analytics/WarehouseClient.java": (
                        "package com.acme.analytics;\npublic class WarehouseClient {}\n"
                    ),
                },
            )
            cfg = load_config(root, require_config=True)
            self.assertEqual(audit_repo_rule0_invariants(root, config=cfg, use_cache=False), [])

            # Now introduce violations across imports, wildcard, sibling, text-block SQL, cross-stack, and complexity
            _write_files(
                root,
                {
                    "billing/src/main/java/com/acme/billing/service/BadService.java": (
                        "package com.acme.billing.service;\n"
                        "import com.acme.billing.db.*;\n"
                        "import com.acme.analytics.WarehouseClient;\n"
                        "public class BadService {\n"
                        '    String q = """\n'
                        "        SELECT * FROM ledger\n"
                        '        """;\n'
                        "}\n"
                    ),
                    "billing/src/main/java/com/acme/billing/app/LeakyController.java": (
                        "package com.acme.billing.app;\n"
                        "public class LeakyController {\n"
                        "    private static int mutableCache = 0;\n"
                        "    private final InvoiceDao dao = new InvoiceDao();\n"
                        "    public int complex(int a, int b, int c) {\n"
                        "        if (a > 0) { return 1; }\n"
                        "        if (b > 0) { return 2; }\n"
                        "        if (c > 0) { return 3; }\n"
                        "        return 0;\n"
                        "    }\n"
                        "}\n"
                    ),
                },
            )
            viols = audit_repo_rule0_invariants(root, config=cfg, use_cache=False)
            self.assertTrue(any("[LayerGravityImport]" in v and "BadService.java" in v and "com.acme.billing.db.*" in v for v in viols), viols)
            self.assertTrue(any("[LayerGravityPattern]" in v and "BadService.java" in v for v in viols), viols)
            self.assertTrue(any("[LayerGravityCrossStack]" in v and "BadService.java" in v and "analytics.warehouse" in v for v in viols), viols)
            self.assertTrue(any("[LayerGravityImport]" in v and "LeakyController.java" in v and "InvoiceDao" in v for v in viols), viols)
            self.assertTrue(any("[LayerGravityComplexity]" in v and "LeakyController.java" in v and "mutableCache" in v for v in viols), viols)
            self.assertTrue(any("[LayerGravityComplexity]" in v and "LeakyController.java" in v and "complex" in v for v in viols), viols)


class TestJavaRule0Guard(unittest.TestCase):
    def test_java_guard_opt_in_default_off_and_activation_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_files(
                root,
                {
                    ".agents/rule0.json": json.dumps(
                        {
                            "schema_version": "1.0",
                            "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src/main/java"], "check_runtime_airgap": False},
                        }
                    ),
                    "src/main/java/com/acme/Bad.java": (
                        "package com.acme;\n"
                        "public class Bad {\n"
                        "    void f() { try { g(); } catch (Exception e) {} }\n"
                        "    void g() {}\n"
                        "}\n"
                    ),
                },
            )
            # Default: check_java_guard=False and spec.source_extensions=[".py"] -> 0 Java violations
            cfg_off = load_config(root, require_config=True)
            self.assertFalse(cfg_off.rule0.check_java_guard)
            self.assertEqual(audit_repo_rule0_invariants(root, config=cfg_off, use_cache=False), [])

            # Invalid non-bool check_java_guard fails closed
            (root / ".agents/rule0.json").write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"check_java_guard": "yes"}}),
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError):
                load_config(root, require_config=True)

            # Activation path 1: rule0.check_java_guard: true
            (root / ".agents/rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["src"],
                            "strict_src_dirs": ["src/main/java"],
                            "check_runtime_airgap": False,
                            "check_java_guard": True,
                        },
                    }
                ),
                encoding="utf-8",
            )
            cfg_flag = load_config(root, require_config=True)
            viols_flag = audit_repo_rule0_invariants(root, config=cfg_flag, use_cache=False)
            self.assertTrue(any("[JavaSilentSwallower]" in v and "Bad.java" in v for v in viols_flag), viols_flag)

            # Activation path 2: ".java" in spec.source_extensions
            (root / ".agents/rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["src"],
                            "strict_src_dirs": ["src/main/java"],
                            "check_runtime_airgap": False,
                        },
                        "spec": {"source_extensions": [".py", ".java"]},
                    }
                ),
                encoding="utf-8",
            )
            cfg_ext = load_config(root, require_config=True)
            viols_ext = audit_repo_rule0_invariants(root, config=cfg_ext, use_cache=False)
            self.assertTrue(any("[JavaSilentSwallower]" in v and "Bad.java" in v for v in viols_ext), viols_ext)

    def test_all_four_java_guard_rules_positive_and_negative_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_files(
                root,
                {
                    ".agents/rule0.json": json.dumps(
                        {
                            "schema_version": "1.0",
                            "rule0": {
                                "scan_dirs": ["src/main/java", "scripts"],
                                "strict_src_dirs": ["src/main/java"],
                                "check_runtime_airgap": False,
                                "check_java_guard": True,
                            },
                            "test_audit": {"test_dirs": ["src/test/java"]},
                        }
                    ),
                    # Clean production file exercising every exemption & legitimate pattern
                    "src/main/java/com/acme/CleanService.java": (
                        "package com.acme;\n"
                        "// /Users/alice/in_comment_ok and C:\\temp\\ok\n"
                        "/* /home/bob/in_block_comment_ok */\n"
                        "public class CleanService {\n"
                        '    String okPath = "/Users/alice/fixture"; // rule0-ok: intentional doc example\n'
                        "    void run() {\n"
                        "        try {\n"
                        "            work();\n"
                        "        } catch (Exception e) {\n"
                        "            log(e);\n"
                        "            throw new RuntimeException(e);\n"
                        "        }\n"
                        "        try {\n"
                        "            work();\n"
                        "        } catch (Throwable t) { // rule0-ok: top-level thread boundary\n"
                        "            log(t);\n"
                        "        }\n"
                        "        try {\n"
                        "            work();\n"
                        "        } catch (java.io.IOException e) {\n"
                        "            e.printStackTrace();\n"
                        "            log(e);\n"
                        "        }\n"
                        "    }\n"
                        "    void work() throws Exception {}\n"
                        "    void log(Throwable t) {}\n"
                        "}\n"
                    ),
                    # Non-strict dir allowed to hold local path literals
                    "scripts/LocalTool.java": (
                        'public class LocalTool { String p = "/Users/dev/local"; }\n'
                    ),
                    # Clean test file: rethrow, fail(), JUnit 4 expected exception, and rule0-ok
                    "src/test/java/com/acme/CleanServiceTest.java": (
                        "package com.acme;\n"
                        "public class CleanServiceTest {\n"
                        "    void testExpectedException() {\n"
                        "        try {\n"
                        '            throwBad(); fail("expected");\n'
                        "        } catch (IllegalArgumentException expected) {\n"
                        '            assertEquals("bad", expected.getMessage());\n'
                        "        }\n"
                        "    }\n"
                        "    void testRethrowAndFail() {\n"
                        "        try { assertEquals(1, 1); } catch (AssertionError e) { log(e); throw e; }\n"
                        '        try { verify(null); } catch (Exception e) { Assertions.fail("unexpected: " + e); }\n'
                        "        try { assertEquals(1, 1); } catch (Throwable t) { // rule0-ok: intentional harness\n"
                        "        }\n"
                        "    }\n"
                        "}\n"
                    ),
                },
            )
            cfg = load_config(root, require_config=True)
            self.assertEqual(audit_repo_rule0_invariants(root, config=cfg, use_cache=False), [])

            # Now add violating production and test files covering all 4 rules
            _write_files(
                root,
                {
                    "src/main/java/com/acme/BadService.java": (
                        "package com.acme;\n"
                        "public class BadService {\n"
                        '    String win = "C:\\\\Users\\\\alice\\\\data.csv";\n'
                        '    String mac = "/Users/alice/work";\n'
                        '    String lin = """\n'
                        "        /home/bob/config.json\n"
                        '        """;\n'
                        '    String fake = "rule0-ok: inside string must not waive";\n'
                        "    void violations(boolean flag) {\n"
                        "        try { work(); } catch (java.io.IOException e) { /* just a comment */ }\n"
                        "        try { work(); } catch (java.io.IOException e) { e.printStackTrace(); }\n"
                        '        try { work(); } catch (Exception e) { String s = "rule0-ok: fake"; log(e); }\n'
                        "        try { work(); } catch (Throwable t) { if (flag) { throw new RuntimeException(t); } }\n"
                        "    }\n"
                        "}\n"
                    ),
                    "src/test/java/com/acme/BadServiceTest.java": (
                        "package com.acme;\n"
                        "public class BadServiceTest {\n"
                        "    void testSwallowedAssert() {\n"
                        "        try {\n"
                        "            assertEquals(1, 2);\n"
                        "        } catch (AssertionError e) {\n"
                        "        }\n"
                        "    }\n"
                        "    void testSwallowedVerify() {\n"
                        "        try {\n"
                        "            verify(svc).save();\n"
                        "        } catch (Throwable t) {\n"
                        "            t.printStackTrace();\n"
                        "        }\n"
                        "    }\n"
                        "}\n"
                    ),
                    "src/test/java/com/acme/BadIntegrationTests.java": (
                        "package com.acme;\n"
                        "public class BadIntegrationTests {\n"
                        "    void testMasksWithException() {\n"
                        "        try {\n"
                        "            int v = compute();\n"
                        "            assertEquals(42, v);\n"
                        "        } catch (Exception e) {\n"
                        "            log(e);\n"
                        "        }\n"
                        "    }\n"
                        "}\n"
                    ),
                },
            )
            viols = audit_repo_rule0_invariants(root, config=cfg, use_cache=False)
            swallow_hits = [v for v in viols if "[JavaSilentSwallower]" in v]
            broad_hits = [v for v in viols if "[JavaBroadCatch]" in v]
            path_hits = [v for v in viols if "[JavaHardcodedPath]" in v]
            assert_hits = [v for v in viols if "[JavaSwallowedAssertion]" in v]
            self.assertEqual(len(swallow_hits), 2, viols)
            self.assertEqual(len(broad_hits), 2, viols)
            self.assertEqual(len(path_hits), 3, viols)
            self.assertEqual(len(assert_hits), 3, viols)

    def test_java_guard_ratchet_caps_locked_clean_paths_and_check_diff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_files(
                root,
                {
                    ".agents/rule0.json": json.dumps(
                        {
                            "schema_version": "1.0",
                            "rule0": {
                                "scan_dirs": ["src"],
                                "strict_src_dirs": ["src/main/java"],
                                "check_runtime_airgap": False,
                                "check_java_guard": True,
                                "ratchet_caps": {"broad_except": 1, "silent_swallower": 1},
                                "locked_clean_paths": ["src/main/java/com/acme/core"],
                            },
                        }
                    ),
                    # Pre-existing legacy debt within ratchet cap (1 broad_except, 1 silent_swallower)
                    "src/main/java/com/acme/legacy/Legacy.java": (
                        "package com.acme.legacy;\n"
                        "public class Legacy {\n"
                        "    void old() {\n"
                        "        try { a(); } catch (java.io.IOException e) {}\n"
                        "        try { a(); } catch (Exception e) { log(e); }\n"
                        "    }\n"
                        "}\n"
                    ),
                    "src/main/java/com/acme/core/Core.java": (
                        "package com.acme.core;\npublic class Core { int ok() { return 1; } }\n"
                    ),
                },
            )
            _init_git_repo(root)
            cfg = load_config(root, require_config=True)
            self.assertEqual(audit_repo_rule0_invariants(root, config=cfg, use_cache=False), [])
            self.assertEqual(audit_diff_rule0_invariants(root, base_ref="main", config=cfg, use_cache=False), [])

            # Adding a new broad catch in locked_clean_paths fails BOTH --check (LockedCleanPath) AND --check-diff
            (root / "src/main/java/com/acme/core/Core.java").write_text(
                "package com.acme.core;\n"
                "public class Core {\n"
                "    int ok() {\n"
                "        try { return 1; } catch (Exception e) { return 0; }\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            check_viols = audit_repo_rule0_invariants(root, config=cfg, use_cache=False)
            self.assertTrue(any("[LockedCleanPath]" in v and "[JavaBroadCatch]" in v for v in check_viols), check_viols)
            diff_viols = audit_diff_rule0_invariants(root, base_ref="main", config=cfg, use_cache=False)
            self.assertTrue(any("[Diff JavaBroadCatch]" in v and "Core.java" in v for v in diff_viols), diff_viols)

            # Staged diff also catches it fail-closed
            _git(root, "add", "src/main/java/com/acme/core/Core.java")
            staged_viols = audit_diff_rule0_invariants(root, staged=True, config=cfg, use_cache=False)
            self.assertTrue(any("[Diff JavaBroadCatch]" in v and "Core.java" in v for v in staged_viols), staged_viols)


class TestJavaJunitAdviseDiscovery(unittest.TestCase):
    def test_advise_discovers_java_junit_tests_and_suggests_junit_xml_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_files(
                root,
                {
                    ".agents/rule0.json": json.dumps(
                        {
                            "schema_version": "1.0",
                            "rule0": {"scan_dirs": ["src/main/java"], "strict_src_dirs": ["src/main/java"], "check_runtime_airgap": False},
                        }
                    ),
                    "build.gradle": "plugins { id 'java' }\n",
                    "src/main/java/com/acme/App.java": "package com.acme;\npublic class App {}\n",
                    "src/test/java/com/acme/AlphaTest.java": "package com.acme;\nclass AlphaTest {}\n",
                    "src/test/java/com/acme/BetaTest.java": "package com.acme;\nclass BetaTest {}\n",
                    "src/test/java/com/acme/GammaTests.java": "package com.acme;\nclass GammaTests {}\n",
                    "src/test/java/com/acme/DeltaTests.java": "package com.acme;\nclass DeltaTests {}\n",
                    "src/test/java/com/acme/SmokeIT.java": "package com.acme;\nclass SmokeIT {}\n",
                },
            )
            advice = build_adoption_advice(root)
            recs_by_id = {r["id"]: r for r in advice["recommendations"]}

            self.assertIn("test_timing_audit", recs_by_id)
            tt = recs_by_id["test_timing_audit"]
            self.assertEqual(tt["java_test_file_count"], 5)
            self.assertIn("rule0 test-audit --junit-xml", tt["suggestion"])
            self.assertIn("build/test-results/test/TEST-*.xml", tt["suggestion"])
            self.assertIn("target/surefire-reports/TEST-*.xml", tt["suggestion"])
            self.assertIn("build/test-results/test/TEST-*.xml", tt["junit_xml_hints"])

            self.assertIn("polyglot_extensibility", recs_by_id)
            self.assertIn("check_java_guard", recs_by_id["polyglot_extensibility"]["suggestion"])
            # P2-4: pure-Java repo must NOT receive Python-only test_audit_mutation_workers advisory
            self.assertNotIn("test_audit_mutation_workers", recs_by_id)

            # Configuring max_total_seconds clears test_timing_audit and still suppresses mutation_workers on pure-Java
            (root / ".agents/rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src/main/java"], "strict_src_dirs": ["src/main/java"], "check_runtime_airgap": False},
                        "test_audit": {"max_total_seconds": 60.0},
                    }
                ),
                encoding="utf-8",
            )
            advice_after = build_adoption_advice(root)
            ids_after = {r["id"] for r in advice_after["recommendations"]}
            self.assertNotIn("test_timing_audit", ids_after)
            self.assertNotIn("test_audit_mutation_workers", ids_after)

    def test_cold_audit_p1_p2_junit_default_scan_dirs_waiver_scoping_case_sensitive_paths_and_block_headers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_files(
                root,
                {
                    ".agents/rule0.json": json.dumps(
                        {
                            "schema_version": "1.0",
                            "rule0": {
                                "scan_dirs": ["src"],
                                "strict_src_dirs": ["src/main/java"],
                                "check_runtime_airgap": False,
                                "check_java_guard": True,
                                "max_module_lines": 50,
                            },
                        }
                    ),
                    # P1-1: Under default scan_dirs=["src"], JUnit fail() escalation & JUnit 4 expected-exception pass cleanly
                    "src/test/java/com/acme/DefaultScanDirJUnitTest.java": (
                        "package com.acme;\n"
                        "public class DefaultScanDirJUnitTest {\n"
                        "    void testExpectedExceptionEmptyCatch() {\n"
                        "        try {\n"
                        '            throwBad();\n'
                        '            fail("expected");\n'
                        "        } catch (IllegalArgumentException expected) {\n"
                        "            /* expected */\n"
                        "        }\n"
                        "    }\n"
                        "    void testFailEscalationWithAndWithoutTryAssert() {\n"
                        "        try {\n"
                        "            assertEquals(1, 1);\n"
                        "        } catch (Exception e) {\n"
                        '            Assertions.fail("unexpected: " + e);\n'
                        "        }\n"
                        "        try {\n"
                        "            setup();\n"
                        "        } catch (Exception e) {\n"
                        '            Assertions.fail("setup failed: " + e);\n'
                        "        }\n"
                        "    }\n"
                        "}\n"
                    ),
                    # P2-1 + P2-2: Spring/JAX-RS lowercase /users/ route passes; Javadoc /* rule0-ok: */ waives ModuleLineBudget
                    "src/main/java/com/acme/UserController.java": (
                        "/**\n"
                        " * rule0-ok: intentionally long controller fixture for block-comment header test\n"
                        " */\n"
                        "package com.acme;\n"
                        "public class UserController {\n"
                        '    @GetMapping("/users/{id}")\n'
                        '    public String getUser() { return "/HOME/status"; }\n'
                        + ("    // filler\n" * 55)
                        + "}\n"
                    ),
                },
            )
            cfg = load_config(root, require_config=True)
            self.assertEqual(audit_repo_rule0_invariants(root, config=cfg, use_cache=False), [])

            # P1-2 + P2-1 negative cases: chained-catch leak, inner-body waiver leak, case-sensitive /Users/ & c:\
            _write_files(
                root,
                {
                    "src/main/java/com/acme/WaiverLeakAndPaths.java": (
                        "package com.acme;\n"
                        "public class WaiverLeakAndPaths {\n"
                        '    String p1 = "/Users/dev/file";\n'
                        '    String p2 = "c:\\\\temp\\\\file.txt";\n'
                        "    void chainedLeak() {\n"
                        "        try {\n"
                        "            work();\n"
                        "        } catch (java.io.IOException e) {\n"
                        "            // rule0-ok: intentional IO ignore\n"
                        "        } catch (Exception e) {\n"
                        "            log(e);\n"
                        "        }\n"
                        "    }\n"
                        "    void innerBodyLeak() {\n"
                        "        try {\n"
                        "            work();\n"
                        "        } catch (Exception e) {\n"
                        '            String path = "/Users/dev/fixture"; // rule0-ok: fixture literal only\n'
                        "            log(e);\n"
                        "        }\n"
                        "        try {\n"
                        "            work();\n"
                        "        } catch (Throwable t) {\n"
                        "            log(t);\n"
                        "            // rule0-ok: trailing comment must not waive catch\n"
                        "        }\n"
                        "    }\n"
                        "}\n"
                    ),
                },
            )
            viols = audit_repo_rule0_invariants(root, config=cfg, use_cache=False)
            broad_hits = [v for v in viols if "[JavaBroadCatch]" in v and "WaiverLeakAndPaths.java" in v]
            path_hits = [v for v in viols if "[JavaHardcodedPath]" in v and "WaiverLeakAndPaths.java" in v]
            # All 3 unwaived broad catches (chainedLeak + innerBodyLeak Exception + innerBodyLeak Throwable) caught!
            self.assertEqual(len(broad_hits), 3, viols)
            # Only p1 (/Users/dev/file) and p2 (c:\\temp\\file.txt) caught; line-waived fixture path NOT flagged
            self.assertEqual(len(path_hits), 2, viols)


if __name__ == "__main__":
    unittest.main()
