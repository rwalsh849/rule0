"""Dual-profile tests for Failure-Inversion `--cold-audit-brief` and opt-in `check_signal_handler_base_exception` guard."""

from __future__ import annotations

import ast
import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from rule0._guard_advise import build_adoption_advice
from rule0._guard_ast import scan_signal_handler_base_exceptions
from rule0.config import ConfigError, load_config
from rule0.guard import audit_diff_rule0_invariants as check_diff
from rule0.guard import audit_repo_rule0_invariants as check_repo
from rule0.review_pack import build_cold_audit_brief, main as review_pack_main


def _init_git_repo(root: Path) -> None:
    subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True, timeout=15.0)
    subprocess.run(
        ["git", "-C", str(root), "config", "user.email", "test@example.com"],
        check=True,
        capture_output=True,
        timeout=15.0,
    )
    subprocess.run(
        ["git", "-C", str(root), "config", "user.name", "Test User"],
        check=True,
        capture_output=True,
        timeout=15.0,
    )


def _git_commit_all(root: Path, message: str) -> None:
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True, timeout=15.0)
    subprocess.run(["git", "-C", str(root), "commit", "-m", message], check=True, capture_output=True, timeout=15.0)


def _write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


class TestSignalHandlerBaseExceptionGuardDualProfile(unittest.TestCase):
    def test_ast_scanner_inheritance_aliases_scopes_and_exemptions(self) -> None:
        src = (
            "import functools\n"
            "import signal as sig\n"
            "from signal import signal as reg_sig\n"
            "from external_pkg import UnknownExternalBase\n"
            "\n"
            "class SafeBaseTerm(BaseException):\n"
            "    pass\n"
            "\n"
            "class UnsafeDirect(Exception):\n"
            "    pass\n"
            "\n"
            "class UnsafeTransitive(UnsafeDirect):\n"
            "    pass\n"
            "\n"
            "class UnsafeMulti(BaseException, Exception):\n"
            "    pass\n"
            "\n"
            "class UnknownChild(UnknownExternalBase):\n"
            "    pass\n"
            "\n"
            "def _ok_handler(signum, frame):\n"
            "    raise SafeBaseTerm('ok')\n"
            "\n"
            "def _ok_system_exit(signum, frame):\n"
            "    raise SystemExit(1)\n"
            "\n"
            "def _ok_unknown_base(signum, frame):\n"
            "    raise UnknownChild('unknown external base')\n"
            "\n"
            "def _bad_transitive(signum, frame):\n"
            "    raise UnsafeTransitive('swallowable')\n"
            "\n"
            "def _bad_builtin(signum, frame):\n"
            "    raise TimeoutError('swallowable builtin')\n"
            "\n"
            "def _bad_partial(tag, signum, frame):\n"
            "    raise UnsafeMulti(tag)\n"
            "\n"
            "def _exempt_handler(signum, frame):\n"
            "    raise RuntimeError('intentional')  # rule0-ok: test exemption\n"
            "\n"
            "class Runner:\n"
            "    def _on_term(self, signum, frame):\n"
            "        raise UnsafeDirect('method handler')\n"
            "\n"
            "    def install(self):\n"
            "        sig.signal(sig.SIGTERM, self._on_term)\n"
            "\n"
            "def install_all(is_main: bool) -> None:\n"
            "    sig.signal(sig.SIGTERM, _ok_handler)\n"
            "    sig.signal(sig.SIGINT, _ok_system_exit)\n"
            "    sig.signal(sig.SIGUSR1, _ok_unknown_base)\n"
            "    sig.signal(sig.SIGTERM, _bad_transitive)\n"
            "    sig.signal(sig.SIGINT, _bad_transitive)\n"  # duplicate registration of same handler
            "    reg_sig(sig.SIGALRM, handler=_bad_builtin)\n"
            "    sig.signal(sig.SIGTERM, functools.partial(_bad_partial, 'x'))\n"
            "    sig.signal(sig.SIGTERM, _exempt_handler)\n"
            "    if is_main:\n"
            "        def _nested_sigterm(signum, frame):\n"
            "            raise UnsafeDirect('nested in if block')\n"
            "        sig.signal(sig.SIGTERM, _nested_sigterm)\n"
        )
        tree = ast.parse(src, filename="scripts/worker.py")
        hits = scan_signal_handler_base_exceptions(tree, lines=src.splitlines(), rel_posix="scripts/worker.py")
        found = {(h["handler"], h["exception"]) for h in hits}
        self.assertEqual(
            found,
            {
                ("_bad_transitive", "UnsafeTransitive"),
                ("_bad_builtin", "TimeoutError"),
                ("_bad_partial", "UnsafeMulti"),
                ("_on_term", "UnsafeDirect"),
                ("_nested_sigterm", "UnsafeDirect"),
            },
        )
        # Deduplication: _bad_transitive registered twice emits exactly one finding
        self.assertEqual(len(hits), 5)

    def test_profile_a_opt_in_default_off_and_cache_invalidation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            cfg_path = root / ".agents/rule0.json"
            base_cfg = {
                "schema_version": "1.0",
                "repo_name": "profile_a_sig",
                "rule0": {
                    "scan_dirs": ["src", "scripts"],
                    "strict_src_dirs": ["src"],
                    "check_signal_handler_base_exception": False,
                    "use_ast_cache": True,
                },
            }
            _write_json(cfg_path, base_cfg)
            (root / "scripts").mkdir(parents=True, exist_ok=True)
            (root / "src").mkdir(parents=True, exist_ok=True)
            (root / "scripts/worker.py").write_text(
                "import signal\n"
                "class _TermErr(Exception):\n"
                "    pass\n"
                "def _on_term(s, f):\n"
                "    raise _TermErr('term')\n"
                "signal.signal(signal.SIGTERM, _on_term)\n",
                encoding="utf-8",
            )
            _git_commit_all(root, "initial")

            # Disabled by default -> 0 findings (populates AST cache)
            viols_off = check_repo(root, use_cache=True)
            self.assertEqual(viols_off, [])

            # Opt-in enabled -> invalidates cache and flags [SignalHandlerException]
            base_cfg["rule0"]["check_signal_handler_base_exception"] = True
            _write_json(cfg_path, base_cfg)
            viols_on = check_repo(root, use_cache=True)
            self.assertTrue(
                any("[SignalHandlerException]" in v and "_TermErr" in v for v in viols_on),
                f"Expected [SignalHandlerException], got: {viols_on}",
            )

    def test_profile_b_monorepo_ratchet_diff_and_advise(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            cfg_path = root / ".agents/rule0.json"
            _write_json(
                cfg_path,
                {
                    "schema_version": "1.0",
                    "repo_name": "profile_b_monorepo",
                    "rule0": {
                        "scan_dirs": ["backend", "frontend"],
                        "strict_src_dirs": ["backend"],
                        "check_signal_handler_base_exception": True,
                        "ratchet_caps": {"signal_handler_base_exception": 1},
                        "locked_clean_paths": ["backend/core"],
                    },
                },
            )
            (root / "backend/legacy").mkdir(parents=True, exist_ok=True)
            (root / "backend/core").mkdir(parents=True, exist_ok=True)
            (root / "frontend").mkdir(parents=True, exist_ok=True)
            (root / "backend/legacy/worker.py").write_text(
                "import signal\n"
                "class _LegacyTerm(Exception):\n"
                "    pass\n"
                "def _on_term(s, f):\n"
                "    raise _LegacyTerm('legacy')\n"
                "signal.signal(signal.SIGTERM, _on_term)\n",
                encoding="utf-8",
            )
            (root / "backend/core/runtime.py").write_text(
                "import signal\n"
                "class _CoreTerm(BaseException):\n"
                "    pass\n"
                "def _on_term(s, f):\n"
                "    raise _CoreTerm('core')\n"
                "signal.signal(signal.SIGTERM, _on_term)\n",
                encoding="utf-8",
            )
            _git_commit_all(root, "base")

            # Legacy 1 violation within ratchet_cap=1, locked_clean_paths clean -> passes
            self.assertEqual(check_repo(root, use_cache=False), [])

            # Mutating ONLY the exception class definition line in backend/core/runtime.py
            # from BaseException -> Exception must trigger BOTH locked_clean_paths AND --check-diff!
            (root / "backend/core/runtime.py").write_text(
                "import signal\n"
                "class _CoreTerm(Exception):\n"
                "    pass\n"
                "def _on_term(s, f):\n"
                "    raise _CoreTerm('core')\n"
                "signal.signal(signal.SIGTERM, _on_term)\n",
                encoding="utf-8",
            )
            struct_viols = check_repo(root, use_cache=False)
            self.assertTrue(
                any("backend/core/runtime.py" in v and "SignalHandlerException" in v for v in struct_viols),
                f"Expected locked clean violation, got: {struct_viols}",
            )
            diff_viols = check_diff(root, base_ref="HEAD", use_cache=False)
            self.assertTrue(
                any("[Diff SignalHandlerException]" in v and "_CoreTerm" in v for v in diff_viols),
                f"Expected [Diff SignalHandlerException] on class-def edit, got: {diff_viols}",
            )

            # With check_signal_handler_base_exception=False, --advise surfaces high-priority recommendation
            _write_json(
                cfg_path,
                {
                    "schema_version": "1.0",
                    "repo_name": "profile_b_monorepo",
                    "rule0": {
                        "scan_dirs": ["backend", "frontend"],
                        "strict_src_dirs": ["backend"],
                        "check_signal_handler_base_exception": False,
                    },
                },
            )
            advice = build_adoption_advice(root)
            recs = advice["recommendations"]
            sig_rec = next((r for r in recs if r["id"] == "signal_handler_base_exception_guard"), None)
            self.assertIsNotNone(sig_rec)
            assert sig_rec is not None
            self.assertEqual(sig_rec["priority"], "high")
            self.assertEqual(sig_rec["hit_count"], 2)

    def test_config_validation_rejects_invalid_signal_guard_settings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_json(
                root / ".agents/rule0.json",
                {"schema_version": "1.0", "rule0": {"check_signal_handler_base_exception": "yes"}},
            )
            with self.assertRaises(ConfigError):
                load_config(root, require_config=True)

            _write_json(
                root / ".agents/rule0.json",
                {"schema_version": "1.0", "rule0": {"ratchet_caps": {"signal_handler_base_exception": -1}}},
            )
            with self.assertRaises(ConfigError):
                load_config(root, require_config=True)


class TestColdAuditBriefDualProfile(unittest.TestCase):
    def test_profile_a_committed_diff_emits_signal_and_except_hypotheses_and_contract(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            _write_json(
                root / ".agents/rule0.json",
                {
                    "schema_version": "1.0",
                    "repo_name": "profile_a_brief",
                    "rule0": {
                        "scan_dirs": ["src", "scripts"],
                        "strict_src_dirs": ["src"],
                    },
                },
            )
            (root / "docs/agents").mkdir(parents=True, exist_ok=True)
            (root / "docs/agents/DOMAIN_PROBES.md").write_text("# Probes\n", encoding="utf-8")
            (root / "src").mkdir(parents=True, exist_ok=True)
            (root / "src/app.py").write_text("def hello() -> str:\n    return 'ok'\n", encoding="utf-8")
            _git_commit_all(root, "initial")

            subprocess.run(["git", "-C", str(root), "checkout", "-b", "feat/spot-worker"], check=True, capture_output=True, timeout=15.0)
            (root / "scripts").mkdir(parents=True, exist_ok=True)
            (root / "scripts/worker.py").write_text(
                "import multiprocessing\n"
                "import signal\n"
                "def run_pool():\n"
                "    signal.signal(signal.SIGTERM, lambda s, f: None)\n"
                "    try:\n"
                "        with multiprocessing.Pool(2) as pool:\n"
                "            return pool.map(abs, [-1, -2])\n"
                "    except Exception:\n"
                "        return []\n",
                encoding="utf-8",
            )
            _git_commit_all(root, "add worker")

            brief = build_cold_audit_brief(root, base_ref="main")
            self.assertEqual(brief["mode"], "failure_inversion_zero_context")
            self.assertIn("scripts/worker.py", brief["changed_files"])
            self.assertIn("signals_and_subprocesses", brief["risk_surfaces"])
            self.assertIn("exception_handling_and_fallbacks", brief["risk_surfaces"])
            self.assertEqual(brief["domain_probes_path"], "docs/agents/DOMAIN_PROBES.md")
            md = brief["prompt_markdown"]
            self.assertIn("Presume a Latent P0/P1 Exists", md)
            self.assertIn("2-Hop Pull:", md)
            self.assertIn("Disproved Attack Hypotheses", md)
            self.assertIn("BaseException", md)

            # CLI JSON mode returns exit 0 and valid JSON payload
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = review_pack_main(["--repo-root", str(root), "--base-ref", "main", "--cold-audit-brief", "--json"])
            self.assertEqual(rc, 0)
            parsed = json.loads(buf.getvalue())
            self.assertTrue(parsed["ok"])
            self.assertIn("signals_and_subprocesses", parsed["risk_surfaces"])

    def test_profile_b_dirty_fail_closed_allow_dirty_workflows_and_harness_surface(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            _write_json(
                root / ".agents/rule0.json",
                {
                    "schema_version": "1.0",
                    "repo_name": "profile_b_brief",
                    "rule0": {
                        "scan_dirs": ["backend", "frontend"],
                        "strict_src_dirs": ["backend"],
                    },
                    "test_audit": {"test_dirs": ["tests"]},
                },
            )
            (root / "backend").mkdir(parents=True, exist_ok=True)
            (root / "backend/service.py").write_text("VALUE = 1\n", encoding="utf-8")
            _git_commit_all(root, "initial")

            # Dirty working tree: modified tracked workflow + untracked mock-heavy test
            (root / ".github/workflows").mkdir(parents=True, exist_ok=True)
            (root / ".github/workflows/deploy.yml").write_text(
                "name: deploy\non: [push]\njobs:\n  run:\n    steps:\n      - run: echo ${{ inputs.tag }}\n",
                encoding="utf-8",
            )
            (root / "tests").mkdir(parents=True, exist_ok=True)
            (root / "tests/test_sim.py").write_text(
                "from unittest.mock import MagicMock, patch\n"
                "def test_sim():\n"
                "    sim = MagicMock()\n"
                "    assert sim is not None\n",
                encoding="utf-8",
            )

            # Fail closed programmatically and via CLI without --allow-dirty
            with self.assertRaises(ValueError) as ctx:
                build_cold_audit_brief(root, base_ref="main")
            self.assertIn("ColdAuditBriefDirtyTree", str(ctx.exception))
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc_dirty = review_pack_main(["--repo-root", str(root), "--base-ref", "main", "--cold-audit-brief"])
            self.assertEqual(rc_dirty, 1)
            self.assertIn("ColdAuditBriefDirtyTree", err_buf.getvalue())

            # Succeeds with --allow-dirty and --output
            out_md = root / ".git/cold_brief.md"
            out_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf):
                rc_ok = review_pack_main(
                    [
                        "--repo-root",
                        str(root),
                        "--base-ref",
                        "main",
                        "--allow-dirty",
                        "--cold-audit-brief",
                        "--output",
                        str(out_md),
                    ]
                )
            self.assertEqual(rc_ok, 0)
            self.assertTrue(out_md.is_file())
            written = out_md.read_text(encoding="utf-8")
            self.assertIn("CI Workflows, Lifecycle Hooks & Security Boundaries", written)
            self.assertIn("Test Harness Honesty & Negative Calibration", written)
            self.assertIn("includes working-tree changes", written)

    def test_baseline_invariant_fallback_when_no_specialized_surface_matches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            (root / "src").mkdir(parents=True, exist_ok=True)
            (root / "src/math_utils.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
            _git_commit_all(root, "initial")
            subprocess.run(["git", "-C", str(root), "checkout", "-b", "feat/sub"], check=True, capture_output=True, timeout=15.0)
            (root / "src/math_utils.py").write_text(
                "def add(a: int, b: int) -> int:\n    return a + b\n\n"
                "def sub(a: int, b: int) -> int:\n    return a - b\n",
                encoding="utf-8",
            )
            # Markdown docs mentioning signal/SIGTERM/timeout must NOT trigger code risk surfaces
            (root / "README.md").write_text("Notes about signal.signal SIGTERM timeout except.\n", encoding="utf-8")
            _git_commit_all(root, "add sub and docs")

            brief = build_cold_audit_brief(root, base_ref="main")
            self.assertEqual(brief["risk_surfaces"], ["core_invariant_inversion"])
            self.assertEqual(len(brief["attack_hypotheses"]), 1)

    def test_cold_audit_round1_p1_and_p2_regressions(self) -> None:
        # P1-3 (LEGB scoping) + P2-4 (aliased functools.partial)
        legb_src = (
            "import functools as ft\n"
            "from functools import partial as p\n"
            "import signal\n"
            "\n"
            "class SafeTerm(BaseException):\n"
            "    pass\n"
            "\n"
            "class Runner:\n"
            "    class TimeoutError(BaseException):\n"
            "        pass\n"
            "    class SafeTerm(Exception):\n"
            "        pass\n"
            "\n"
            "    def _on_builtin_timeout(self, s, f):\n"
            "        raise TimeoutError('still builtins.TimeoutError under LEGB')\n"
            "\n"
            "    def _on_safe_module_term(self, s, f):\n"
            "        raise SafeTerm('resolves to module SafeTerm(BaseException)')\n"
            "\n"
            "    def _on_local_class(self, s, f):\n"
            "        class LocalErr(Exception):\n"
            "            pass\n"
            "        raise LocalErr('defined inside handler')\n"
            "\n"
            "    def install(self):\n"
            "        signal.signal(signal.SIGTERM, self._on_builtin_timeout)\n"
            "        signal.signal(signal.SIGINT, self._on_safe_module_term)\n"
            "        signal.signal(signal.SIGALRM, self._on_local_class)\n"
            "\n"
            "def _bad_p1(tag, s, f):\n"
            "    raise RuntimeError(tag)\n"
            "\n"
            "def _bad_p2(tag, s, f):\n"
            "    raise ValueError(tag)\n"
            "\n"
            "signal.signal(signal.SIGTERM, ft.partial(_bad_p1, 'a'))\n"
            "signal.signal(signal.SIGINT, p(_bad_p2, 'b'))\n"
        )
        hits = scan_signal_handler_base_exceptions(
            ast.parse(legb_src, filename="src/legb.py"),
            lines=legb_src.splitlines(),
            rel_posix="src/legb.py",
        )
        self.assertEqual(
            {(h["handler"], h["exception"]) for h in hits},
            {
                ("_on_builtin_timeout", "TimeoutError"),
                ("_on_local_class", "LocalErr"),
                ("_bad_p1", "RuntimeError"),
                ("_bad_p2", "ValueError"),
            },
        )

        # P1-1 (added 2nd registration line) + P1-2 (2-hop transitive base class mutation)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            _write_json(
                root / ".agents/rule0.json",
                {
                    "schema_version": "1.0",
                    "repo_name": "p1_regressions",
                    "rule0": {
                        "scan_dirs": ["src/worker.py"],  # also exercises P2-3 single-file scan_dirs
                        "strict_src_dirs": ["src"],
                        "check_signal_handler_base_exception": True,
                        "ratchet_caps": {"signal_handler_base_exception": 1},
                    },
                },
            )
            (root / "src").mkdir(parents=True, exist_ok=True)
            worker = root / "src/worker.py"
            worker.write_text(
                "import signal\n"
                "class BaseTerm(BaseException):\n"
                "    pass\n"
                "class ChildTerm(BaseTerm):\n"
                "    pass\n"
                "def _on_term(s, f):\n"
                "    raise ChildTerm('term')\n"
                "signal.signal(signal.SIGTERM, _on_term)\n",
                encoding="utf-8",
            )
            _git_commit_all(root, "base")

            # Mutate ONLY line 2 (BaseTerm(BaseException) -> BaseTerm(Exception))
            worker.write_text(
                "import signal\n"
                "class BaseTerm(Exception):\n"
                "    pass\n"
                "class ChildTerm(BaseTerm):\n"
                "    pass\n"
                "def _on_term(s, f):\n"
                "    raise ChildTerm('term')\n"
                "signal.signal(signal.SIGTERM, _on_term)\n",
                encoding="utf-8",
            )
            diff_v_trans = check_diff(root, base_ref="HEAD", use_cache=False)
            self.assertTrue(any("[Diff SignalHandlerException]" in v for v in diff_v_trans), diff_v_trans)
            _git_commit_all(root, "legacy exception")

            # Now add ONLY a second signal.signal(SIGINT, _on_term) on a new line
            worker.write_text(worker.read_text(encoding="utf-8") + "signal.signal(signal.SIGINT, _on_term)\n", encoding="utf-8")
            diff_v_reg2 = check_diff(root, base_ref="HEAD", use_cache=False)
            self.assertTrue(any("[Diff SignalHandlerException]" in v for v in diff_v_reg2), diff_v_reg2)

        # P1-4 (hunk lines starting with "++ "), P1-5 (deleted tracked workflow under --allow-dirty),
        # P2-1 (--output unwritable directory returns JSON error cleanly), P2-2 (multi-segment skip_dirs)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            _write_json(
                root / ".agents/rule0.json",
                {
                    "schema_version": "1.0",
                    "repo_name": "brief_regressions",
                    "rule0": {
                        "scan_dirs": ["src"],
                        "strict_src_dirs": ["src"],
                        "skip_dirs": [".git", "backend/generated"],
                    },
                },
            )
            (root / "src").mkdir(parents=True, exist_ok=True)
            (root / ".github/workflows").mkdir(parents=True, exist_ok=True)
            (root / "src/app.py").write_text("X = 1\n", encoding="utf-8")
            (root / ".github/workflows/ci.yml").write_text("name: ci\n", encoding="utf-8")
            _git_commit_all(root, "base")

            # Add lines starting with "++ " followed by signal.signal, delete workflow, add skipped multi-segment file
            (root / "src/app.py").write_text(
                "X = 1\n"
                "DOC = '''\n"
                "++ /dev/null\n"
                "++ phantom_file.py\n"
                "'''\n"
                "import signal\n"
                "signal.signal(signal.SIGTERM, lambda s, f: None)\n",
                encoding="utf-8",
            )
            (root / ".github/workflows/ci.yml").unlink()
            (root / "backend/generated").mkdir(parents=True, exist_ok=True)
            (root / "backend/generated/ignored.py").write_text("import sqlite3\n", encoding="utf-8")

            brief = build_cold_audit_brief(root, base_ref="main", allow_dirty=True)
            self.assertIn("src/app.py", brief["changed_files"])
            self.assertIn(".github/workflows/ci.yml", brief["changed_files"])
            self.assertNotIn("phantom_file.py", brief["changed_files"])
            self.assertNotIn("backend/generated/ignored.py", brief["changed_files"])
            self.assertIn("signals_and_subprocesses", brief["risk_surfaces"])
            self.assertIn("ci_security_and_hooks", brief["risk_surfaces"])

            # P2-1: passing a directory as --output emits clean JSON error + exit 1 (no traceback)
            bad_out_dir = root / ".git/out_dir"
            bad_out_dir.mkdir(parents=True, exist_ok=True)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc_err = review_pack_main(
                    [
                        "--repo-root",
                        str(root),
                        "--base-ref",
                        "main",
                        "--allow-dirty",
                        "--cold-audit-brief",
                        "--json",
                        "--output",
                        str(bad_out_dir),
                    ]
                )
            self.assertEqual(rc_err, 1)
            err_doc = json.loads(buf.getvalue())
            self.assertFalse(err_doc["ok"])

    def test_cold_audit_round2_multiline_diff_and_control_char_regressions(self) -> None:
        # Round-2 P1-1: multiline signal.signal(...) handler edit AND multiline class base edit
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            _write_json(
                root / ".agents/rule0.json",
                {
                    "schema_version": "1.0",
                    "repo_name": "r2_multiline",
                    "rule0": {
                        "scan_dirs": ["src"],
                        "strict_src_dirs": ["src"],
                        "check_signal_handler_base_exception": True,
                        "skip_dirs": [".git", "./build"],
                    },
                },
            )
            (root / "src").mkdir(parents=True, exist_ok=True)
            worker = root / "src/worker.py"
            worker.write_text(
                "import signal\n"
                "class Mixin:\n"
                "    pass\n"
                "class BaseTerm(\n"
                "    Mixin,\n"
                "    BaseException,\n"
                "):\n"
                "    pass\n"
                "class UnsafeTerm(Exception):\n"
                "    pass\n"
                "def _safe(s, f):\n"
                "    raise BaseTerm('ok')\n"
                "def _unsafe(s, f):\n"
                "    raise UnsafeTerm('bad')\n"
                "signal.signal(\n"
                "    signal.SIGTERM,\n"
                "    _safe,\n"
                ")\n",
                encoding="utf-8",
            )
            _git_commit_all(root, "base")

            # Edit ONLY the handler line inside multiline signal.signal(...)
            worker.write_text(worker.read_text(encoding="utf-8").replace("    _safe,\n", "    _unsafe,\n"), encoding="utf-8")
            diff_multi_reg = check_diff(root, base_ref="HEAD", use_cache=False)
            self.assertTrue(any("[Diff SignalHandlerException]" in v and "_unsafe" in v for v in diff_multi_reg), diff_multi_reg)

            # Revert handler, edit ONLY the BaseException line inside multiline class BaseTerm(...)
            worker.write_text(
                worker.read_text(encoding="utf-8")
                .replace("    _unsafe,\n", "    _safe,\n")
                .replace("    BaseException,\n", "    Exception,\n"),
                encoding="utf-8",
            )
            diff_multi_cls = check_diff(root, base_ref="HEAD", use_cache=False)
            self.assertTrue(any("[Diff SignalHandlerException]" in v and "BaseTerm" in v for v in diff_multi_cls), diff_multi_cls)

            # Round-2 P2-1 (\x0c in diff line must not desync hunk) + P2-3 (./build skip_dirs normalization)
            (root / "src/ctrl.py").write_text('X = "a\x0cb"\nimport signal\nsignal.signal(signal.SIGTERM, lambda s, f: None)\n', encoding="utf-8")
            (root / "build").mkdir(parents=True, exist_ok=True)
            (root / "build/ignored.py").write_text("import sqlite3\n", encoding="utf-8")
            brief = build_cold_audit_brief(root, base_ref="main", allow_dirty=True)
            self.assertIn("signals_and_subprocesses", brief["risk_surfaces"])
            self.assertNotIn("build/ignored.py", brief["changed_files"])


if __name__ == "__main__":
    unittest.main()
