"""Unit tests for tightened AST heuristics in `rule0._guard_ast` (Issue #62)."""

from __future__ import annotations

import ast
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from rule0._guard_ast import (
    _call_terminates,
    _stmt_may_escape_without_exit,
    _text_has_error_keyword,
    handler_label,
    handler_raises_or_exits,
    handler_records_or_logs,
    is_broad_exception_handler,
    scan_python_file,
)
from rule0.config import load_config
from rule0.guard import (
    audit_diff_rule0_invariants,
    audit_repo_rule0_invariants,
    find_silent_data_swallowers,
)


def _parse_first_handler(src: str) -> ast.ExceptHandler:
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            return node
    raise AssertionError("No ExceptHandler found in snippet")


def _parse_first_call(src: str) -> ast.Call:
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            return node
    raise AssertionError("No Call found in snippet")


class TestGuardAstTightenedHeuristics(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = load_config(Path("."))

    def test_word_boundary_error_keywords_reject_substring_false_positives(self) -> None:
        false_positives = (
            "token",
            "auth_token",
            "authToken",
            "tokens",
            "lookup",
            "lookup_table",
            "hook",
            "pre_hook",
            "cookie",
            "sessionCookie",
            "book",
            "notebook",
            "broker",
            "msg_broker",
            "override",
            "isOverride",
            "overrides",
            "preferred",
            "deferred",
            "referral",
            "terrain",
            "errand",
            "permission",
            "hasPermission",
            "permissions",
            "dismiss",
            "dismissed",
            "dismiss_count",
            "submission",
            "commission",
            "transmission",
            "admission",
            "mission",
            "badge",
            "backdrop",
            "tissue",
        )
        for ident in false_positives:
            with self.subTest(ident=ident):
                self.assertFalse(_text_has_error_keyword(ident), f"Unexpected keyword match on {ident!r}")

        true_positives = (
            "err",
            "last_err",
            "lastErr",
            "err2",
            "errs",
            "error",
            "errors",
            "parseErrors",
            "HTTPError",
            "errno",
            "warn",
            "warnings",
            "self._warnings",
            "warnCount",
            "fail",
            "failed",
            "failed_count",
            "failures",
            "bad",
            "bad_rows",
            "drop",
            "dropped_items",
            "skip",
            "skipped_files",
            "miss",
            "misses",
            "missed",
            "missing",
            "missing_keys",
            "invalid",
            "invalid_rows",
            "invalidated",
            "corrupt",
            "corrupted",
            "corruption_count",
            "reject",
            "rejected",
            "rejections",
            "issue",
            "issues",
            "violate",
            "violation",
            "violations",
            "status",
            "http_status",
            "res['status']",
            "ok",
            "is_ok",
            "isOk",
            "OK",
            "res['ok']",
        )
        for ident in true_positives:
            with self.subTest(ident=ident):
                self.assertTrue(_text_has_error_keyword(ident), f"Expected keyword match on {ident!r}")

    def test_tightened_logging_and_write_attrs_in_data_swallowers(self) -> None:
        must_flag_bodies = [
            ("token_assign", '        token = ""\n'),
            ("lookup_assign", "        lookup = {}\n"),
            ("hook_assign", "        hook = None\n"),
            ("cookie_assign", '        cookie = ""\n'),
            ("book_assign", "        book = {}\n"),
            ("broker_assign", "        broker = None\n"),
            ("override_assign", "        override = True\n"),
            ("permission_assign", "        permission = False\n"),
            ("dismiss_augassign", "        dismiss += 1\n"),
            ("tokens_append", '        tokens.append("x")\n'),
            ("buf_write_empty", '        buf.write("")\n'),
            ("buf_write_text", '        buf.write("{}")\n'),
            ("resp_info_no_args", "        resp.info()\n"),
            ("cache_info_non_logger", '        cache.info("stats")\n'),
            ("state_debug_non_logger", '        state.debug("x")\n'),
            ("catalog_info_not_log_word", '        catalog.info("x")\n'),
            ("dialog_debug_not_log_word", '        dialog.debug("x")\n'),
            ("stderr_write_empty", '        sys.stderr.write("")\n'),
            ("logger_info_empty", '        logger.info("")\n'),
        ]
        for label, body in must_flag_bodies:
            src = f"import json, sys\ndef f(buf, resp, cache, state, catalog, dialog, logger, tokens, dismiss):\n    try:\n        json.loads('{{')\n    except json.JSONDecodeError:\n{body}"
            with self.subTest(case=label):
                handler = _parse_first_handler(src)
                self.assertFalse(handler_records_or_logs(handler), f"Should not treat {label} as logging")
                res = scan_python_file(Path("m.py"), "m.py", in_strict_src=True, cfg=self.cfg, source_override=src)
                self.assertEqual(len(res["data_swallow"]), 1, f"Expected data_swallow for {label}")

        must_allow_bodies = [
            ("logger_info", '        logger.info("malformed json")\n'),
            ("logging_debug", '        logging.debug("bad payload: %s", exc)\n'),
            ("self_log_info", '        self._log.info("bad payload")\n'),
            ("get_logger_debug", '        logging.getLogger(__name__).debug("bad payload")\n'),
            ("bound_logger_info", '        logger.bind(req=1).info("bad payload")\n'),
            ("logger_log_level", '        logger.log(30, "bad payload")\n'),
            ("logger_warning", '        logger.warning("bad payload")\n'),
            ("logger_error", '        ctx.error("bad payload")\n'),
            ("sys_stderr_write", '        sys.stderr.write("bad json\\n")\n'),
            ("bare_stderr_write", '        stderr.write(f"bad json: {exc}\\n")\n'),
            ("http_send_error", "        resp.send_error(400)\n"),
            ("http_send_json", '        resp.send_json({"detail": "bad"})\n'),
            ("is_ok_flag", "        is_ok = False\n"),
            ("last_err_camel", "        lastErr = exc\n"),
            ("missing_append", '        missing_keys.append("k")\n'),
        ]
        for label, body in must_allow_bodies:
            src = (
                "import json, logging, sys\n"
                "def f(self, logger, ctx, stderr, resp, missing_keys):\n"
                "    try:\n"
                "        json.loads('{')\n"
                "    except json.JSONDecodeError as exc:\n"
                f"{body}"
            )
            with self.subTest(case=label):
                handler = _parse_first_handler(src)
                self.assertTrue(handler_records_or_logs(handler), f"Expected {label} to count as logging/recording")
                res = scan_python_file(Path("m.py"), "m.py", in_strict_src=True, cfg=self.cfg, source_override=src)
                self.assertEqual(res["data_swallow"], [], f"Unexpected data_swallow for {label}")

    def test_call_terminates_restricts_to_known_terminating_calls(self) -> None:
        terminating_calls = (
            "sys.exit(1)",
            "os._exit(1)",
            "os.abort()",
            "flask.abort(400)",
            "werkzeug.exceptions.abort(403)",
            "builtins.exit(1)",
            "builtins.quit()",
            "pytest.exit('stop')",
            "pytest.fail('bad')",
            "exit(1)",
            "quit()",
        )
        for call_src in terminating_calls:
            with self.subTest(call=call_src):
                self.assertTrue(_call_terminates(_parse_first_call(call_src)))
                fn_src = f"import builtins, flask, os, sys\ndef f():\n    try:\n        return 1\n    except Exception:\n        {call_src}\n"
                res = scan_python_file(Path("m.py"), "m.py", in_strict_src=True, cfg=self.cfg, source_override=fn_src)
                self.assertEqual(res["broad"], [], f"Expected terminating call {call_src} to satisfy exit check")

        non_terminating_calls = (
            "tx.abort()",
            "conn.abort()",
            "self.abort()",
            "req.abort()",
            "ctx.exit()",
            "stack.exit()",
            "proc._exit()",
            "get_tx().abort()",
        )
        for call_src in non_terminating_calls:
            with self.subTest(call=call_src):
                tree = ast.parse(call_src)
                expr_stmt = tree.body[0]
                assert isinstance(expr_stmt, ast.Expr)
                self.assertFalse(_call_terminates(expr_stmt.value))
                fn_src = f"def f(self, tx, conn, req, ctx, stack, proc, get_tx):\n    try:\n        return 1\n    except Exception:\n        {call_src}\n"
                res = scan_python_file(Path("m.py"), "m.py", in_strict_src=True, cfg=self.cfg, source_override=fn_src)
                self.assertEqual(len(res["broad"]), 1, f"Expected non-terminating {call_src} to be flagged")

    def test_is_broad_exception_handler_catches_qualified_builtins(self) -> None:
        broad_clauses = (
            "except:",
            "except Exception:",
            "except BaseException:",
            "except builtins.Exception:",
            "except builtins.BaseException:",
            "except __builtins__.Exception:",
            "except __builtins__.BaseException:",
            "except (ValueError, builtins.Exception):",
            "except (OSError, builtins.BaseException):",
        )
        for clause in broad_clauses:
            with self.subTest(clause=clause):
                src = f"import builtins\ndef f():\n    try:\n        return 1\n    {clause}\n        return 0\n"
                handler = _parse_first_handler(src)
                self.assertTrue(is_broad_exception_handler(handler))
                res = scan_python_file(Path("m.py"), "m.py", in_strict_src=True, cfg=self.cfg, source_override=src)
                self.assertEqual(len(res["broad"]), 1)

        narrow_clauses = (
            "except ValueError:",
            "except (OSError, RuntimeError):",
            "except custom_lib.Exception:",
            "except custom_lib.BaseException:",
        )
        for clause in narrow_clauses:
            with self.subTest(clause=clause):
                src = f"def f(custom_lib):\n    try:\n        return 1\n    {clause}\n        return 0\n"
                handler = _parse_first_handler(src)
                self.assertFalse(is_broad_exception_handler(handler))
                res = scan_python_file(Path("m.py"), "m.py", in_strict_src=True, cfg=self.cfg, source_override=src)
                self.assertEqual(res["broad"], [])

        dyn_handler = _parse_first_handler("try:\n    pass\nexcept get_exc():\n    pass\n")
        self.assertEqual(handler_label(dyn_handler), "except get_exc():")

    def test_header_yield_and_yield_from_escape_without_exit(self) -> None:
        escaping_bodies = [
            ("if_header_yield_only", "        if (yield 1):\n            raise\n"),
            ("if_header_yield_then_raise", "        if (yield 1):\n            pass\n        raise\n"),
            ("if_else_both_raise_header_yield", "        if (yield 1):\n            raise\n        else:\n            raise\n"),
            (
                "elif_header_yield_all_raise",
                "        if c:\n            raise\n        elif (yield 1):\n            raise\n        else:\n            raise\n",
            ),
            ("if_header_yield_from_both_raise", "        if (yield from g):\n            raise\n        else:\n            raise\n"),
            ("while_header_yield_then_raise", "        while (yield 1):\n            pass\n        raise\n"),
            ("for_iter_yield_then_raise", "        for _ in (yield 1):\n            pass\n        raise\n"),
            ("for_target_yield_then_raise", "        for arr[(yield 1)] in xs:\n            pass\n        raise\n"),
            ("with_context_yield_raise", "        with (yield 1):\n            raise\n"),
            ("with_optional_vars_yield_raise", "        with ctx() as arr[(yield 1)]:\n            raise\n"),
            ("match_subject_yield_catchall_raise", "        match (yield 1):\n            case _:\n                raise\n"),
            (
                "match_guard_yield_catchall_raise",
                "        match x:\n            case 1 if (yield 1):\n                raise\n            case _:\n                raise\n",
            ),
            ("try_handler_type_yield", "        try:\n            risky()\n        except (yield 1):\n            raise\n        raise\n"),
            ("try_body_yield_finally_raise", "        try:\n            yield 1\n        finally:\n            raise\n"),
            ("try_body_yield_else_raise", "        try:\n            yield 1\n        except ValueError:\n            raise\n        else:\n            raise\n"),
            ("raise_arg_yield", "        raise RuntimeError((yield 1))\n"),
            ("sys_exit_arg_yield", "        sys.exit((yield 1))\n"),
            ("assert_yield_then_raise", "        assert (yield 1)\n        raise\n"),
            ("del_target_yield_then_raise", "        del arr[(yield 1)]\n        raise\n"),
            ("assign_target_yield_then_raise", "        arr[(yield 1)] = 0\n        raise\n"),
            ("listcomp_iter_yield_then_raise", "        _ = [v for v in (yield 1)]\n        raise\n"),
            ("lambda_default_arg_yield_then_raise", "        _ = lambda a=(yield 1): a\n        raise\n"),
        ]
        for label, body in escaping_bodies:
            src = (
                "import sys\n"
                "def gen(c, g, xs, arr, ctx, x, risky):\n"
                "    try:\n"
                "        return 1\n"
                "    except Exception:\n"
                f"{body}"
            )
            with self.subTest(case=label):
                handler = _parse_first_handler(src)
                self.assertTrue(_stmt_may_escape_without_exit(handler.body[0]), f"Expected first stmt to escape for {label}")
                self.assertFalse(handler_raises_or_exits(handler), f"Expected handler not to always exit for {label}")
                res = scan_python_file(Path("m.py"), "m.py", in_strict_src=True, cfg=self.cfg, source_override=src)
                self.assertEqual(len(res["broad"]), 1, f"Expected [BroadExcept] for {label}")

        # Lambda body yield does NOT suspend the outer handler when lambda is merely defined before raise
        safe_lambda_src = (
            "def f():\n"
            "    try:\n"
            "        return 1\n"
            "    except Exception:\n"
            "        _ = lambda: (yield 1)\n"
            "        raise\n"
        )
        safe_handler = _parse_first_handler(safe_lambda_src)
        self.assertTrue(handler_raises_or_exits(safe_handler))
        safe_res = scan_python_file(
            Path("m.py"), "m.py", in_strict_src=True, cfg=self.cfg, source_override=safe_lambda_src
        )
        self.assertEqual(safe_res["broad"], [])

    def test_dual_profile_end_to_end_repo_and_diff_audits(self) -> None:
        # Profile A: single-package (`src/` + `scripts/`)
        with tempfile.TemporaryDirectory() as td:
            root_a = Path(td) / "profile_a"
            (root_a / ".agents").mkdir(parents=True)
            (root_a / "src").mkdir()
            (root_a / "scripts").mkdir()
            (root_a / "AGENTS.md").write_text("# Clean\n", encoding="utf-8")
            (root_a / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "profile-a-ast",
                        "rule0": {"scan_dirs": ["src", "scripts"], "strict_src_dirs": ["src"]},
                    }
                ),
                encoding="utf-8",
            )
            (root_a / "src" / "bad_ast.py").write_text(
                "import builtins, json\n"
                "def qualified_broad():\n"
                "    try:\n"
                "        return 1\n"
                "    except builtins.Exception:\n"
                "        return 0\n"
                "def fake_abort(tx):\n"
                "    try:\n"
                "        return 1\n"
                "    except Exception:\n"
                "        tx.abort()\n"
                "def fake_record_and_write(buf):\n"
                "    try:\n"
                "        json.loads('{')\n"
                "    except json.JSONDecodeError:\n"
                "        token = ''\n"
                "        buf.write('')\n"
                "def header_yield():\n"
                "    try:\n"
                "        return 1\n"
                "    except Exception:\n"
                "        if (yield 1):\n"
                "            raise\n"
                "        else:\n"
                "            raise\n",
                encoding="utf-8",
            )
            (root_a / "scripts" / "good_ast.py").write_text(
                "import flask, json, logging, sys\n"
                "logger = logging.getLogger(__name__)\n"
                "def real_abort():\n"
                "    try:\n"
                "        return 1\n"
                "    except Exception:\n"
                "        flask.abort(500)\n"
                "def real_log_and_stderr():\n"
                "    try:\n"
                "        json.loads('{')\n"
                "    except json.JSONDecodeError as exc:\n"
                "        logger.info('bad json: %s', exc)\n"
                "    try:\n"
                "        json.loads('{')\n"
                "    except json.JSONDecodeError:\n"
                "        sys.stderr.write('corrupt json\\n')\n",
                encoding="utf-8",
            )
            viols_a = audit_repo_rule0_invariants(root_a, use_cache=False)
            self.assertEqual(len([v for v in viols_a if "[BroadExcept]" in v]), 3, viols_a)
            self.assertEqual(len([v for v in viols_a if "[SilentSwallower]" in v]), 1, viols_a)
            self.assertFalse(any("good_ast.py" in v for v in viols_a), viols_a)

            # Profile B: monorepo (`backend/app` + `frontend/src`) with `--check-diff`
            root_b = Path(td) / "profile_b"
            (root_b / ".agents").mkdir(parents=True)
            (root_b / "backend" / "app").mkdir(parents=True)
            (root_b / "frontend" / "src").mkdir(parents=True)
            (root_b / "AGENTS.md").write_text("# Clean Monorepo\n", encoding="utf-8")
            (root_b / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "profile-b-ast",
                        "rule0": {
                            "scan_dirs": ["backend/app", "frontend/src"],
                            "strict_src_dirs": ["backend/app"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            (root_b / "backend" / "app" / "svc.py").write_text("OK = True\n", encoding="utf-8")
            (root_b / "frontend" / "src" / "app.ts").write_text("export const ok = true;\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root_b), "init", "-b", "main"], check=True, capture_output=True)
            subprocess.run(
                ["git", "-C", str(root_b), "config", "user.email", "t@e.com"], check=True, capture_output=True
            )
            subprocess.run(["git", "-C", str(root_b), "config", "user.name", "T"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root_b), "add", "-A"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root_b), "commit", "-m", "init"], check=True, capture_output=True)

            (root_b / "backend" / "app" / "svc.py").write_text(
                "import builtins, json\n"
                "def b1(conn):\n"
                "    try:\n"
                "        return 1\n"
                "    except builtins.BaseException:\n"
                "        conn.abort()\n"
                "def b2(resp):\n"
                "    try:\n"
                "        json.loads('{')\n"
                "    except json.JSONDecodeError:\n"
                "        override = True\n"
                "        resp.info()\n"
                "def b3():\n"
                "    try:\n"
                "        return 1\n"
                "    except Exception:\n"
                "        with (yield 1):\n"
                "            raise\n",
                encoding="utf-8",
            )
            diff_b = audit_diff_rule0_invariants(root_b, base_ref="HEAD")
            self.assertEqual(len([v for v in diff_b if "[Diff BroadExcept]" in v]), 2, diff_b)
            self.assertEqual(len([v for v in diff_b if "[Diff SilentSwallower]" in v]), 1, diff_b)

    def test_inner_try_finally_yield_in_handlers_and_orelse_escapes_without_exit(self) -> None:
        escaping_try_finally_bodies = [
            (
                "handler_yield_before_finally_raise",
                "        try:\n            risky()\n        except ValueError:\n            yield 1\n        finally:\n            raise\n",
            ),
            (
                "handler_yield_from_before_finally_raise",
                "        try:\n            risky()\n        except ValueError:\n            yield from g\n        finally:\n            raise\n",
            ),
            (
                "orelse_yield_before_finally_raise",
                "        try:\n            risky()\n        except ValueError:\n            raise\n        else:\n            yield 1\n        finally:\n            raise\n",
            ),
            (
                "orelse_yield_from_before_finally_exit",
                "        try:\n            risky()\n        except ValueError:\n            raise\n        else:\n            yield from g\n        finally:\n            sys.exit(1)\n",
            ),
            (
                "handler_lambda_default_yield_before_finally_raise",
                "        try:\n            risky()\n        except ValueError:\n            _ = lambda a=(yield 1): a\n        finally:\n            raise\n",
            ),
            (
                "handler_if_header_yield_before_finally_raise",
                "        try:\n            risky()\n        except ValueError:\n            if (yield 1):\n                pass\n        finally:\n            raise\n",
            ),
        ]
        for label, body in escaping_try_finally_bodies:
            src = (
                "import json, sys\n"
                "def gen(g, risky):\n"
                "    try:\n"
                "        return json.loads('{')\n"
                "    except Exception:\n"
                f"{body}"
            )
            with self.subTest(case=label):
                handler = _parse_first_handler(src)
                self.assertFalse(handler_raises_or_exits(handler), f"Expected handler not to always exit for {label}")
                res = scan_python_file(Path("m.py"), "m.py", in_strict_src=True, cfg=self.cfg, source_override=src)
                self.assertEqual(len(res["broad"]), 1, f"Expected [BroadExcept] for {label}")

        non_yielding_try_finally_bodies = [
            (
                "handler_pass_orelse_pass_finally_raise",
                "        try:\n            risky()\n        except ValueError:\n            pass\n        else:\n            pass\n        finally:\n            raise\n",
            ),
            (
                "handler_nested_def_yield_finally_raise",
                "        try:\n            risky()\n        except ValueError:\n            def _inner():\n                yield 1\n        finally:\n            raise\n",
            ),
            (
                "orelse_lambda_body_yield_finally_raise",
                "        try:\n            risky()\n        except ValueError:\n            pass\n        else:\n            _ = lambda: (yield 1)\n        finally:\n            raise\n",
            ),
        ]
        for label, body in non_yielding_try_finally_bodies:
            src = f"def f(risky):\n    try:\n        return 1\n    except Exception:\n{body}"
            with self.subTest(safe_case=label):
                handler = _parse_first_handler(src)
                self.assertTrue(handler_raises_or_exits(handler), f"Expected handler to always exit for {label}")
                res = scan_python_file(Path("m.py"), "m.py", in_strict_src=True, cfg=self.cfg, source_override=src)
                self.assertEqual(res["broad"], [], f"Unexpected [BroadExcept] for {label}")

    def test_value_error_around_json_loads_and_load_detected_without_false_positives(self) -> None:
        must_flag_snippets = [
            (
                "bare_value_error_json_loads",
                "import json\ndef f(s):\n    try:\n        return json.loads(s)\n    except ValueError:\n        return None\n",
            ),
            (
                "tuple_oserror_value_error_json_load",
                "import json\ndef f(fp):\n    try:\n        return json.load(fp)\n    except (OSError, ValueError):\n        return {}\n",
            ),
            (
                "json_module_alias",
                "import json as _json\ndef f(s):\n    try:\n        return _json.loads(s)\n    except ValueError:\n        pass\n",
            ),
            (
                "from_json_import_loads_and_builtins_value_error",
                "import builtins\nfrom json import loads as parse_json\ndef f(s):\n    try:\n        return parse_json(s)\n    except builtins.ValueError:\n        return []\n",
            ),
            (
                "listcomp_json_loads",
                "import json\ndef f(lines):\n    try:\n        return [json.loads(x) for x in lines]\n    except ValueError:\n        return []\n",
            ),
            (
                "inner_try_finally_without_handler",
                "import json\ndef f(s, cleanup):\n    try:\n        try:\n            return json.loads(s)\n        finally:\n            cleanup()\n    except ValueError:\n        return None\n",
            ),
            (
                "inner_try_reraises_json_decode_error",
                "import json\ndef f(s):\n    try:\n        try:\n            return json.loads(s)\n        except json.JSONDecodeError:\n            raise\n    except ValueError:\n        return None\n",
            ),
            (
                "combined_json_decode_and_value_error_not_duplicated",
                "import json\ndef f(s):\n    try:\n        return json.loads(s)\n    except (json.JSONDecodeError, ValueError):\n        return None\n",
            ),
        ]
        for label, src in must_flag_snippets:
            with self.subTest(must_flag=label):
                res = scan_python_file(Path("m.py"), "m.py", in_strict_src=True, cfg=self.cfg, source_override=src)
                self.assertEqual(len(res["data_swallow"]), 1, f"Expected exactly 1 data_swallow for {label}: {res}")

        must_allow_snippets = [
            (
                "int_parse_without_json_in_try",
                "import json\ndef f(s):\n    _ = json.loads('{}')\n    try:\n        return int(s)\n    except ValueError:\n        return 0\n",
            ),
            (
                "json_loads_only_in_else_clause",
                "import json\ndef f(s):\n    try:\n        n = int(s)\n    except ValueError:\n        return 0\n    else:\n        return json.loads(str(n))\n",
            ),
            (
                "json_loads_only_in_finally_clause",
                "import json\ndef f(s):\n    try:\n        return int(s)\n    except ValueError:\n        return 0\n    finally:\n        json.loads('{}')\n",
            ),
            (
                "non_json_loads_import_and_receiver",
                "import json\nfrom pickle import loads\ndef f(buf, serializer):\n    try:\n        return loads(buf)\n    except ValueError:\n        pass\n    try:\n        return serializer.loads(buf)\n    except ValueError:\n        return None\n",
            ),
            (
                "shadowed_json_name_from_other_pkg",
                "from custom_pkg import json\ndef f(s):\n    try:\n        return json.loads(s)\n    except ValueError:\n        return None\n",
            ),
            (
                "earlier_json_decode_error_handler_already_catches",
                "import json\ndef f(s):\n    try:\n        doc = json.loads(s)\n        return int(doc['count'])\n    except json.JSONDecodeError as exc:\n        raise RuntimeError('corrupt') from exc\n    except ValueError:\n        return 0\n",
            ),
            (
                "inner_try_handles_json_decode_error_without_reraise",
                "import json, logging\nlogger = logging.getLogger(__name__)\ndef f(raw_count, raw_meta):\n    try:\n        n = int(raw_count)\n        try:\n            meta = json.loads(raw_meta)\n        except json.JSONDecodeError as exc:\n            logger.warning('bad meta: %s', exc)\n            meta = {}\n        return n, meta\n    except ValueError:\n        return 0, {}\n",
            ),
            (
                "value_error_logs_warning",
                "import json, logging\nlogger = logging.getLogger(__name__)\ndef f(s):\n    try:\n        return json.loads(s)\n    except ValueError as exc:\n        logger.warning('corrupt payload: %s', exc)\n        return {}\n",
            ),
            (
                "value_error_reraises",
                "import json\ndef f(s):\n    try:\n        return json.loads(s)\n    except ValueError as exc:\n        raise RuntimeError('bad json') from exc\n",
            ),
            (
                "value_error_rule0_ok_opt_out",
                "import json\ndef f(s):\n    try:\n        return json.loads(s)\n    except ValueError:  # rule0-ok: external wire probe\n        return None\n",
            ),
        ]
        for label, src in must_allow_snippets:
            with self.subTest(must_allow=label):
                res = scan_python_file(Path("m.py"), "m.py", in_strict_src=True, cfg=self.cfg, source_override=src)
                self.assertEqual(res["data_swallow"], [], f"Unexpected data_swallow for {label}: {res['data_swallow']}")

        # Dual-profile end-to-end check (`--check`, `--list-data-swallowers`, and monorepo `--check-diff`)
        with tempfile.TemporaryDirectory() as td:
            root_a = Path(td) / "prof_a_json_ve"
            (root_a / ".agents").mkdir(parents=True)
            (root_a / "src").mkdir()
            (root_a / "scripts").mkdir()
            (root_a / "AGENTS.md").write_text("# Clean\n", encoding="utf-8")
            (root_a / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"scan_dirs": ["src", "scripts"], "strict_src_dirs": ["src"]},
                    }
                ),
                encoding="utf-8",
            )
            (root_a / "src" / "loader.py").write_text(
                "import json\n"
                "def swallow_json(raw):\n"
                "    try:\n"
                "        return json.loads(raw)\n"
                "    except (OSError, ValueError):\n"
                "        return {}\n"
                "def parse_port(raw):\n"
                "    try:\n"
                "        return int(raw)\n"
                "    except ValueError:\n"
                "        return 8080\n",
                encoding="utf-8",
            )
            viols_a = audit_repo_rule0_invariants(root_a, use_cache=False)
            self.assertEqual(len(viols_a), 1, viols_a)
            self.assertIn("[SilentSwallower] src/loader.py:5 `except (OSError, ValueError):`", viols_a[0])
            items_a, errs_a = find_silent_data_swallowers(root_a, ["src"])
            self.assertEqual(errs_a, [])
            self.assertEqual(len(items_a), 1)
            self.assertEqual(items_a[0]["line"], 5)

            root_b = Path(td) / "prof_b_json_ve"
            (root_b / ".agents").mkdir(parents=True)
            (root_b / "backend" / "app").mkdir(parents=True)
            (root_b / "frontend" / "src").mkdir(parents=True)
            (root_b / "AGENTS.md").write_text("# Clean Monorepo\n", encoding="utf-8")
            (root_b / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "scan_dirs": ["backend/app", "frontend/src"],
                            "strict_src_dirs": ["backend/app"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            (root_b / "backend" / "app" / "api.py").write_text("OK = True\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root_b), "init", "-b", "main"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root_b), "config", "user.email", "t@e.com"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root_b), "config", "user.name", "T"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root_b), "add", "-A"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(root_b), "commit", "-m", "init"], check=True, capture_output=True)

            (root_b / "backend" / "app" / "api.py").write_text(
                "from json import load\n"
                "def read_doc(fp):\n"
                "    try:\n"
                "        return load(fp)\n"
                "    except ValueError:\n"
                "        return None\n",
                encoding="utf-8",
            )
            diff_b = audit_diff_rule0_invariants(root_b, base_ref="HEAD")
            self.assertEqual(len(diff_b), 1, diff_b)
            self.assertIn("[Diff SilentSwallower] backend/app/api.py:5 `except ValueError:`", diff_b[0])


if __name__ == "__main__":
    unittest.main()
