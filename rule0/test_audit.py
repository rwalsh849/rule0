"""Pure-stdlib unit-test timing bloat, anti-tautology, diff-weakening & micro-mutation checker (`rule0-test-audit`).

Supports:
  - Timed Python `unittest` execution (`--run-unittest`)
  - Polyglot JUnit XML timing ingestion (`--junit-xml`, e.g. pytest, Vitest, Jest, Go, Cargo)
  - Timing budget caps & atomic baseline regression ratchets (`--baseline`, `--write-baseline`)
  - Static AST anti-pattern & quality checks (`--check-static`): sleeps, wait-polling loops,
    sequential Python subprocess loops, excessive subprocess spawns per test, zero-assertion
    tests (`[TestNoAssertion]`), and mock-echo tautologies (`[TestMockTautology]`)
  - Git diff assertion-weakening & test-skip/deletion guard (`--check-diff --base-ref <ref>`,
    `[TestAssertionWeakened]`) and `DEC-012`-compatible JSON hotspot export (`--json`)
  - Pure-stdlib AST diff conditional-guard micro-mutation (`--mutate-diff --base-ref <ref>`,
    `DEC-014`) executed inside an isolated temporary overlay
"""

from __future__ import annotations

import argparse
import ast
from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
import unittest
import xml.etree.ElementTree as ET

sys.dont_write_bytecode = True

if __package__ in (None, ""):
    _THIS_DIR = str(Path(__file__).resolve().parent)
    _THIS_ROOT = str(Path(__file__).resolve().parent.parent)
    # Remove script directory so modules like `rule0/queue.py` cannot shadow stdlib `queue`.
    sys.path[:] = [p for p in sys.path if p and str(Path(p).resolve()) != _THIS_DIR]
    if _THIS_ROOT not in sys.path:
        sys.path.insert(0, _THIS_ROOT)

from rule0._guard_test_mutation import (
    DEFAULT_MAX_MUTANTS,
    audit_diff_mutations,
)
from rule0._guard_test_quality import (
    audit_test_diff,
    audit_test_quality_static,
    summarize_rule_counts,
)
from rule0._guard_test_selection import (
    discover_source_roots_for_imports,
    select_affected_test_files,
)
from rule0.config import DEFAULT_SKIP_DIRS, ProjectConfig, infer_friction_source, load_config, record_friction_event, safe_finite_float

_RULE0_OK_RE = re.compile(r"#\s*rule0-ok\s*:\s*\S+", re.IGNORECASE)
_SUBPROCESS_FUNCS = frozenset({"run", "Popen", "check_call", "check_output", "call"})
_SLEEP_MODULES = frozenset({"time", "asyncio"})


@dataclass(frozen=True)
class TestTiming:
    """Single test execution timing record."""

    test_id: str
    duration_seconds: float
    status: str = "passed"
    source: str = "unittest"


TestTiming.__test__ = False


class _TimedTestResult(unittest.TestResult):
    """`unittest.TestResult` subclass capturing high-resolution per-test durations."""

    def __init__(self) -> None:
        super().__init__()
        self.timings: List[TestTiming] = []
        self._current_start: Optional[float] = None
        self._current_status: str = "passed"

    def startTest(self, test: unittest.TestCase) -> None:
        super().startTest(test)
        self._current_start = time.perf_counter()
        self._current_status = "passed"

    def addFailure(self, test: unittest.TestCase, err: Any) -> None:
        self._current_status = "failed"
        super().addFailure(test, err)

    def addError(self, test: unittest.TestCase, err: Any) -> None:
        self._current_status = "error"
        super().addError(test, err)

    def addSkip(self, test: unittest.TestCase, reason: str) -> None:
        self._current_status = "skipped"
        super().addSkip(test, reason)

    def stopTest(self, test: unittest.TestCase) -> None:
        elapsed = max(0.0, time.perf_counter() - self._current_start) if self._current_start is not None else 0.0
        self.timings.append(
            TestTiming(
                test_id=test.id(),
                duration_seconds=elapsed,
                status=self._current_status,
                source="unittest",
            )
        )
        self._current_start = None
        super().stopTest(test)


def _reject_bad_json_constant(const_str: str) -> Any:
    raise ValueError(f"Non-finite JSON constant forbidden in timing baseline: {const_str!r}")


def _first_nonempty_line(text: str) -> str:
    for raw in text.splitlines():
        line = raw.strip()
        if line:
            return line[:200]
    return ""


def _build_summary(
    timings: Sequence[TestTiming],
    *,
    suite_elapsed_seconds: float,
    failure_messages: Sequence[str],
    skipped_count: Optional[int] = None,
    failures_count: Optional[int] = None,
    errors_count: Optional[int] = None,
) -> Dict[str, Any]:
    n_fail = sum(1 for t in timings if t.status == "failed") if failures_count is None else failures_count
    n_err = sum(1 for t in timings if t.status == "error") if errors_count is None else errors_count
    n_skip = sum(1 for t in timings if t.status == "skipped") if skipped_count is None else skipped_count
    sum_secs = sum(t.duration_seconds for t in timings)
    return {
        "tests_run": len(timings),
        "failures": n_fail,
        "errors": n_err,
        "skipped": n_skip,
        "ok": (n_fail == 0 and n_err == 0),
        "suite_elapsed_seconds": round(float(suite_elapsed_seconds), 4),
        "sum_test_seconds": round(float(sum_secs), 4),
        "failure_messages": list(failure_messages),
    }


def _collect_isolated_target_top_names(
    sr_res: Path,
    test_dirs: Sequence[Path],
    selected_files: Optional[Sequence[Path]],
    extra_sys_paths: Sequence[Path],
) -> set[str]:
    names: set[str] = set()
    scan_roots: List[Path] = [sr_res, *[Path(p).resolve() for p in extra_sys_paths], *[Path(d).resolve() for d in test_dirs]]
    if selected_files is not None:
        scan_roots.extend(Path(sf).resolve().parent for sf in selected_files)
    for base in scan_roots:
        if not base.is_dir():
            continue
        try:
            entries = list(base.iterdir())
        except OSError:
            continue
        for ent in entries:
            if ent.is_file() and ent.suffix == ".py" and ent.stem != "__init__":
                names.add(ent.stem)
            elif ent.is_dir() and (ent / "__init__.py").is_file():
                names.add(ent.name)
    return names


def run_unittest_timed(
    test_dirs: Sequence[Path],
    *,
    pattern: str = "test_*.py",
    start_root: Optional[Path] = None,
    selected_files: Optional[Sequence[Path]] = None,
    extra_sys_paths: Sequence[Path] = (),
) -> Tuple[List[TestTiming], Dict[str, Any]]:
    """Discover and execute `unittest` suites while recording per-test durations."""
    saved_sys_path = list(sys.path)
    sr_res_opt = start_root.resolve() if start_root is not None else None
    isolate_modules = sr_res_opt is not None and sr_res_opt != Path(__file__).resolve().parent.parent
    evicted_modules: Dict[str, Any] = {}
    if isolate_modules and sr_res_opt is not None:
        target_tops = _collect_isolated_target_top_names(sr_res_opt, test_dirs, selected_files, extra_sys_paths)
        for mod_key in list(sys.modules.keys()):
            top_k = mod_key.split(".", 1)[0]
            if top_k not in target_tops or top_k in sys.stdlib_module_names:
                continue
            mod_obj = sys.modules.get(mod_key)
            mod_file = getattr(mod_obj, "__file__", None) if mod_obj is not None else None
            if isinstance(mod_file, str) and mod_file:
                try:
                    if Path(mod_file).resolve().is_relative_to(sr_res_opt):
                        continue
                except OSError:
                    pass
            evicted_modules[mod_key] = sys.modules.pop(mod_key)

    for extra_p in reversed(list(extra_sys_paths)):
        ep_str = str(Path(extra_p).resolve())
        if ep_str not in sys.path:
            sys.path.insert(0, ep_str)
    root_str = str(sr_res_opt) if sr_res_opt is not None else None
    if root_str is not None and root_str not in sys.path:
        sys.path.insert(0, root_str)

    loader = unittest.TestLoader()
    master_suite = unittest.TestSuite()
    result = _TimedTestResult()
    t0 = time.perf_counter()
    try:
        if selected_files is not None:
            for sf in selected_files:
                sf_res = Path(sf).resolve()
                if not sf_res.is_file():
                    raise FileNotFoundError(f"Selected test file does not exist: {sf_res}")
                top_level_sf: Optional[str] = None
                if sr_res_opt is not None and sf_res.is_relative_to(sr_res_opt):
                    pkg_top = sf_res.parent
                    while pkg_top != sr_res_opt and (pkg_top / "__init__.py").is_file():
                        pkg_top = pkg_top.parent
                    if pkg_top != sf_res.parent:
                        top_level_sf = str(pkg_top)
                discovered_sf = loader.discover(
                    start_dir=str(sf_res.parent),
                    pattern=sf_res.name,
                    top_level_dir=top_level_sf,
                )
                master_suite.addTest(discovered_sf)
        else:
            for td in test_dirs:
                td_res = Path(td).resolve()
                if not td_res.is_dir():
                    raise FileNotFoundError(f"Test directory does not exist: {td_res}")
                top_level: Optional[str] = None
                if sr_res_opt is not None and (td_res / "__init__.py").is_file():
                    try:
                        td_res.relative_to(sr_res_opt)
                        top_level = str(sr_res_opt)
                    except ValueError:
                        top_level = None
                discovered = loader.discover(start_dir=str(td_res), pattern=pattern, top_level_dir=top_level)
                master_suite.addTest(discovered)
        master_suite.run(result)
    finally:
        sys.path[:] = saved_sys_path
        if isolate_modules and sr_res_opt is not None:
            for mod_key, mod_obj in list(sys.modules.items()):
                mod_file = getattr(mod_obj, "__file__", None) if mod_obj is not None else None
                if isinstance(mod_file, str) and mod_file:
                    try:
                        if Path(mod_file).resolve().is_relative_to(sr_res_opt):
                            sys.modules.pop(mod_key, None)
                    except OSError:
                        pass
            sys.modules.update(evicted_modules)

    elapsed = max(0.0, time.perf_counter() - t0)
    failure_messages: List[str] = []
    for test, tb in result.failures:
        failure_messages.append(f"FAIL {test.id()}: {_first_nonempty_line(tb.splitlines()[-1] if tb else '')}")
    for test, tb in result.errors:
        failure_messages.append(f"ERROR {test.id()}: {_first_nonempty_line(tb.splitlines()[-1] if tb else '')}")

    summary = _build_summary(
        result.timings,
        suite_elapsed_seconds=elapsed,
        failure_messages=failure_messages,
        skipped_count=len(result.skipped),
        failures_count=len(result.failures),
        errors_count=len(result.errors),
    )
    return result.timings, summary


def _parse_nonneg_time(raw: Optional[str], *, context: str) -> float:
    if raw is None or not str(raw).strip():
        return 0.0
    try:
        val = float(str(raw).strip())
    except ValueError as exc:
        raise ValueError(f"Invalid numeric time attribute {raw!r} on {context}") from exc
    if not math.isfinite(val) or val < 0.0:
        raise ValueError(f"Time attribute on {context} must be finite and >= 0, got {val!r}")
    return val


def parse_junit_xml(xml_paths: Sequence[Path]) -> Tuple[List[TestTiming], Dict[str, Any]]:
    """Parse one or more JUnit XML reports fail-closed into `TestTiming` records."""
    timings: List[TestTiming] = []
    failure_messages: List[str] = []
    total_wall = 0.0

    for raw_path in xml_paths:
        xml_path = Path(raw_path).resolve()
        if not xml_path.is_file():
            raise FileNotFoundError(f"JUnit XML file not found: {xml_path}")
        try:
            tree = ET.parse(xml_path)
        except ET.ParseError as exc:
            raise ValueError(f"Malformed JUnit XML {xml_path}: {exc}") from exc
        root = tree.getroot()
        if root.tag == "testsuites":
            if root.attrib.get("time") is not None:
                total_wall += _parse_nonneg_time(root.attrib.get("time"), context=f"{xml_path.name}:<testsuites>")
            suites = root.findall(".//testsuite")
        elif root.tag == "testsuite":
            suites = [root]
            if root.attrib.get("time") is not None:
                total_wall += _parse_nonneg_time(root.attrib.get("time"), context=f"{xml_path.name}:<testsuite>")
        else:
            raise ValueError(f"Unexpected JUnit XML root tag <{root.tag}> in {xml_path}")

        suite_time_fallback = 0.0
        if root.tag == "testsuites" and root.attrib.get("time") is None:
            for top_suite in root.findall("./testsuite"):
                if top_suite.attrib.get("time") is not None:
                    suite_time_fallback += _parse_nonneg_time(
                        top_suite.attrib.get("time"), context=f"{xml_path.name}:<testsuite>"
                    )
        for suite in suites:
            for tc in suite.findall("testcase"):
                classname = (tc.attrib.get("classname") or "").strip()
                name = (tc.attrib.get("name") or "").strip()
                if not name:
                    raise ValueError(f"Missing testcase name attribute in {xml_path}")
                tid = f"{classname}.{name}" if classname else name
                dur = _parse_nonneg_time(tc.attrib.get("time"), context=f"{xml_path.name}:{tid}")
                if tc.find("error") is not None:
                    status = "error"
                    err_el = tc.find("error")
                    msg = (err_el.attrib.get("message") if err_el is not None else "") or ""
                    failure_messages.append(f"ERROR {tid}: {_first_nonempty_line(msg)}")
                elif tc.find("failure") is not None:
                    status = "failed"
                    fail_el = tc.find("failure")
                    msg = (fail_el.attrib.get("message") if fail_el is not None else "") or ""
                    failure_messages.append(f"FAIL {tid}: {_first_nonempty_line(msg)}")
                elif tc.find("skipped") is not None:
                    status = "skipped"
                else:
                    status = "passed"
                timings.append(TestTiming(test_id=tid, duration_seconds=dur, status=status, source=xml_path.name))
        total_wall += suite_time_fallback

    sum_secs = sum(t.duration_seconds for t in timings)
    eff_elapsed = total_wall if total_wall > 0.0 else sum_secs
    summary = _build_summary(
        timings,
        suite_elapsed_seconds=eff_elapsed,
        failure_messages=failure_messages,
    )
    return timings, summary


def load_timing_baseline(path: Path) -> Dict[str, Any]:
    """Load and strictly validate a JSON timing baseline file."""
    bp = Path(path).resolve()
    if not bp.is_file():
        raise FileNotFoundError(f"Timing baseline file not found: {bp}")
    try:
        doc = json.loads(bp.read_text(encoding="utf-8"), parse_constant=_reject_bad_json_constant)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Failed parsing timing baseline {bp}: {exc}") from exc
    if not isinstance(doc, dict):
        raise ValueError(f"Timing baseline {bp} must be a JSON object")
    raw_total = doc.get("suite_elapsed_seconds")
    total_val = safe_finite_float(raw_total)
    if total_val is None or total_val < 0.0:
        raise ValueError(f"Timing baseline {bp} has invalid 'suite_elapsed_seconds': {raw_total!r}")
    raw_tests = doc.get("tests")
    if not isinstance(raw_tests, dict):
        raise ValueError(f"Timing baseline {bp} must contain a 'tests' object")
    tests_clean: Dict[str, float] = {}
    for tid, val in raw_tests.items():
        parsed_val = safe_finite_float(val)
        if not isinstance(tid, str) or parsed_val is None or parsed_val < 0.0:
            raise ValueError(f"Timing baseline {bp} has invalid entry {tid!r}: {val!r}")
        tests_clean[tid] = parsed_val
    return {"suite_elapsed_seconds": total_val, "tests": tests_clean}


def write_timing_baseline(
    path: Path,
    *,
    suite_elapsed_seconds: float,
    timings: Sequence[TestTiming],
) -> None:
    """Atomically write a finite JSON timing baseline (`tmp` + `os.replace`)."""
    bp = Path(path).resolve()
    bp.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": "1.0",
        "suite_elapsed_seconds": round(float(suite_elapsed_seconds), 4),
        "tests": {t.test_id: round(float(t.duration_seconds), 4) for t in sorted(timings, key=lambda x: x.test_id)},
    }
    encoded = json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(dir=str(bp.parent), prefix=f".{bp.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(encoded)
        os.replace(tmp_path, bp)
    except Exception:  # rule0-ok: clean up temp baseline file before re-raising
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass  # rule0-ok: best-effort cleanup of temp file while propagating original error
        raise


def evaluate_timing_budgets(
    timings: Sequence[TestTiming],
    *,
    suite_elapsed_seconds: float,
    max_total_seconds: Optional[float] = None,
    max_test_seconds: Optional[float] = None,
    baseline: Optional[Mapping[str, Any]] = None,
    max_regression_pct: float = 25.0,
    min_regression_delta_seconds: float = 0.25,
    exempt_tests: Sequence[str] = (),
    top_n: int = 10,
) -> Dict[str, Any]:
    """Evaluate total/per-test timing budgets and baseline regressions."""
    exempt = set(exempt_tests)
    sorted_timings = sorted(timings, key=lambda t: t.duration_seconds, reverse=True)
    sum_secs = sum(t.duration_seconds for t in timings)
    denom = sum_secs if sum_secs > 0.0 else max(suite_elapsed_seconds, 1e-9)

    top_slice = sorted_timings[: max(1, top_n)]
    top_slowest = [
        {
            "test_id": t.test_id,
            "duration_seconds": round(t.duration_seconds, 4),
            "share_pct": round((t.duration_seconds / denom) * 100.0, 1),
            "status": t.status,
        }
        for t in top_slice
    ]
    top_n_share_pct = round((sum(t.duration_seconds for t in top_slice) / denom) * 100.0, 1) if timings else 0.0

    violations: List[str] = []
    if max_total_seconds is not None and suite_elapsed_seconds > max_total_seconds:
        violations.append(
            f"[TestTotalBudgetExceeded] Suite took {suite_elapsed_seconds:.3f}s "
            f"(budget max_total_seconds={max_total_seconds:.3f}s)"
        )

    if max_test_seconds is not None:
        for t in sorted_timings:
            if t.test_id in exempt:
                continue
            if t.duration_seconds > max_test_seconds:
                violations.append(
                    f"[TestCaseBudgetExceeded] {t.test_id} took {t.duration_seconds:.3f}s "
                    f"(budget max_test_seconds={max_test_seconds:.3f}s)"
                )

    if baseline is not None:
        base_total = float(baseline["suite_elapsed_seconds"])
        total_delta = suite_elapsed_seconds - base_total
        if base_total > 0.0 and total_delta >= min_regression_delta_seconds:
            pct = (total_delta / base_total) * 100.0
            if pct > max_regression_pct:
                violations.append(
                    f"[TestTotalRegression] Suite grew from {base_total:.3f}s to {suite_elapsed_seconds:.3f}s "
                    f"(+{total_delta:.3f}s / +{pct:.1f}%, limit +{max_regression_pct:.1f}%)"
                )
        base_tests: Mapping[str, float] = baseline.get("tests") or {}
        for t in sorted_timings:
            if t.test_id in exempt or t.test_id not in base_tests:
                continue
            bt = float(base_tests[t.test_id])
            delta = t.duration_seconds - bt
            if bt > 0.0 and delta >= min_regression_delta_seconds:
                pct = (delta / bt) * 100.0
                if pct > max_regression_pct:
                    violations.append(
                        f"[TestCaseRegression] {t.test_id} grew from {bt:.3f}s to {t.duration_seconds:.3f}s "
                        f"(+{delta:.3f}s / +{pct:.1f}%, limit +{max_regression_pct:.1f}%)"
                    )

    return {
        "ok": len(violations) == 0,
        "violations": violations,
        "top_slowest": top_slowest,
        "top_n_share_pct": top_n_share_pct,
    }


def _has_rule0_ok(lines: Sequence[str], lineno: int) -> bool:
    for idx in (lineno - 1, lineno - 2):
        if 0 <= idx < len(lines) and _RULE0_OK_RE.search(lines[idx]):
            return True
    return False


def _call_dotted_name(call: ast.Call) -> str:
    fn = call.func
    if isinstance(fn, ast.Name):
        return fn.id
    if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
        return f"{fn.value.id}.{fn.attr}"
    return ""


def _is_sys_executable_arg(call: ast.Call) -> bool:
    for node in ast.walk(call):
        if (
            isinstance(node, ast.Attribute)
            and node.attr == "executable"
            and isinstance(node.value, ast.Name)
            and node.value.id == "sys"
        ):
            return True
    return False


def _numeric_literal_value(node: ast.AST) -> Optional[float]:
    if isinstance(node, ast.Constant):
        return safe_finite_float(node.value)
    return None


_FIXTURE_FUNC_NAMES: frozenset[str] = frozenset(
    {"setUp", "setUpClass", "tearDown", "tearDownClass", "setUpModule", "tearDownModule"}
)


def _collect_subprocess_aliases(tree: ast.AST) -> Tuple[set[str], set[str]]:
    mod_aliases: set[str] = set()
    fn_aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "subprocess":
                    mod_aliases.add(alias.asname or "subprocess")
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == "subprocess":
            for alias in node.names:
                if alias.name in _SUBPROCESS_FUNCS:
                    fn_aliases.add(alias.asname or alias.name)
    return mod_aliases, fn_aliases


def _is_pytest_fixture(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in node.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(target, ast.Name) and target.id == "fixture":
            return True
        if isinstance(target, ast.Attribute) and target.attr == "fixture":
            return True
    return False


def _is_subprocess_call(
    call: ast.Call,
    mod_aliases: Optional[set[str]] = None,
    fn_aliases: Optional[set[str]] = None,
) -> bool:
    dotted = _call_dotted_name(call)
    if "." in dotted:
        mod_name, attr_name = dotted.split(".", 1)
        allowed_mods = mod_aliases if mod_aliases is not None else {"subprocess"}
        if mod_name in allowed_mods and attr_name in _SUBPROCESS_FUNCS:
            return True
    elif fn_aliases and dotted in fn_aliases:
        return True
    return False


def _collect_sleep_aliases(tree: ast.AST) -> Tuple[set[str], set[str]]:
    mod_aliases: set[str] = set()
    fn_aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in _SLEEP_MODULES:
                    mod_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module in _SLEEP_MODULES:
            for alias in node.names:
                if alias.name == "sleep":
                    fn_aliases.add(alias.asname or alias.name)
                elif alias.name == "*":
                    fn_aliases.add("sleep")
    return mod_aliases, fn_aliases


def _sleep_call_duration(call: ast.Call) -> Optional[float]:
    if call.args:
        return _numeric_literal_value(call.args[0])
    for kw in call.keywords:
        if kw.arg == "delay":
            return _numeric_literal_value(kw.value)
    return None


def _is_sleep_call(
    call: ast.Call,
    mod_aliases: Optional[set[str]] = None,
    fn_aliases: Optional[set[str]] = None,
) -> bool:
    dotted = _call_dotted_name(call)
    if "." in dotted:
        mod_name, attr_name = dotted.split(".", 1)
        allowed_mods = mod_aliases if mod_aliases is not None else set(_SLEEP_MODULES)
        if mod_name in allowed_mods and attr_name == "sleep":
            return True
    else:
        allowed_fns = fn_aliases if fn_aliases is not None else {"sleep"}
        if dotted in allowed_fns:
            return True
    return False


def audit_test_files_static(
    repo_root: Path,
    *,
    test_dirs: Sequence[str] = ("tests",),
    skip_dirs: Sequence[str] = DEFAULT_SKIP_DIRS,
    check_sleep_calls: bool = True,
    max_sleep_seconds: float = 0.2,
    max_subprocesses_per_test: int = 12,
) -> List[str]:
    """Statically scan test files for common timing bloat & inefficiency anti-patterns."""
    root = Path(repo_root).resolve()
    eff_skip = set(skip_dirs)
    violations: List[str] = []

    for rel_dir in test_dirs:
        base = (root / rel_dir).resolve()
        if not base.is_dir():
            raise FileNotFoundError(f"Test directory does not exist: {base}")
        for cur_root, dirs, files in os.walk(base):
            cur_dir = Path(cur_root)
            dirs[:] = sorted(d for d in dirs if d not in eff_skip and not (cur_dir / d).is_symlink())
            for fname in sorted(files):
                if not fname.endswith(".py"):
                    continue
                fp = cur_dir / fname
                rel = fp.relative_to(root).as_posix()
                try:
                    source = fp.read_text(encoding="utf-8-sig", errors="replace")
                    tree = ast.parse(source, filename=rel)
                except (OSError, SyntaxError) as exc:
                    violations.append(f"[TestAuditParseError] {rel}: {exc}")
                    continue
                lines = source.splitlines()
                sp_mod_aliases, sp_fn_aliases = _collect_subprocess_aliases(tree)
                sleep_mod_aliases, sleep_fn_aliases = _collect_sleep_aliases(tree)

                for node in ast.walk(tree):
                    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        continue
                    if not (
                        node.name.startswith("test_")
                        or node.name in _FIXTURE_FUNC_NAMES
                        or _is_pytest_fixture(node)
                    ):
                        continue

                    subprocess_count = 0
                    flagged_poll_lines: set[int] = set()
                    flagged_loop_lines: set[int] = set()

                    for sub in ast.walk(node):
                        if isinstance(sub, ast.While):
                            for inner in ast.walk(sub):
                                if isinstance(inner, ast.Call) and _is_sleep_call(
                                    inner, sleep_mod_aliases, sleep_fn_aliases
                                ):
                                    if inner.lineno not in flagged_poll_lines and not _has_rule0_ok(lines, inner.lineno):
                                        flagged_poll_lines.add(inner.lineno)
                                        violations.append(
                                            f"[TestWaitPollingLoop] {rel}:{inner.lineno} `{node.name}` polls with "
                                            "`sleep()` inside a `while` loop"
                                        )
                        if isinstance(sub, (ast.For, ast.AsyncFor, ast.While)):
                            for inner in ast.walk(sub):
                                if (
                                    isinstance(inner, ast.Call)
                                    and _is_subprocess_call(inner, sp_mod_aliases, sp_fn_aliases)
                                    and _is_sys_executable_arg(inner)
                                ):
                                    if inner.lineno not in flagged_loop_lines and not _has_rule0_ok(lines, inner.lineno):
                                        flagged_loop_lines.add(inner.lineno)
                                        violations.append(
                                            f"[TestSubprocessLoop] {rel}:{inner.lineno} `{node.name}` spawns "
                                            "`sys.executable` subprocesses sequentially inside a loop"
                                        )
                        if isinstance(sub, ast.Call):
                            if _is_subprocess_call(sub, sp_mod_aliases, sp_fn_aliases):
                                subprocess_count += 1
                            if check_sleep_calls and _is_sleep_call(sub, sleep_mod_aliases, sleep_fn_aliases):
                                dur = _sleep_call_duration(sub)
                                if (
                                    dur is not None
                                    and dur >= max_sleep_seconds
                                    and sub.lineno not in flagged_poll_lines
                                    and not _has_rule0_ok(lines, sub.lineno)
                                ):
                                    violations.append(
                                        f"[TestSleepCall] {rel}:{sub.lineno} `{node.name}` calls "
                                        f"`{_call_dotted_name(sub)}({dur})` (>= {max_sleep_seconds}s)"
                                    )

                    if subprocess_count > max_subprocesses_per_test and not _has_rule0_ok(lines, node.lineno):
                        violations.append(
                            f"[TestExcessiveSubprocesses] {rel}:{node.lineno} `{node.name}` contains "
                            f"{subprocess_count} direct subprocess calls (> {max_subprocesses_per_test})"
                        )

    return violations


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Pure-stdlib unit-test timing bloat, anti-tautology & diff assertion-weakening checker."
    )
    parser.add_argument("--repo-root", type=str, default=None, help="Target repository root")
    parser.add_argument("--config", type=str, default=None, help="Explicit path to rule0.json")
    parser.add_argument("--run-unittest", action="store_true", help="Run Python unittest suites with per-test timing")
    parser.add_argument("--test-dir", action="append", default=[], help="Test directory relative to repo root (repeatable)")
    parser.add_argument("--pattern", type=str, default=None, help="unittest discovery filename pattern")
    parser.add_argument("--junit-xml", action="append", default=[], help="JUnit XML report path to analyze (repeatable)")
    parser.add_argument(
        "--check-static",
        action="store_true",
        help="Statically scan tests for timing anti-patterns, zero assertions, and mock-echo tautologies",
    )
    parser.add_argument(
        "--check-diff",
        action="store_true",
        help="Check test diffs against --base-ref for deleted tests, added skips, and weakened assertions",
    )
    parser.add_argument(
        "--base-ref",
        type=str,
        default=None,
        help="Base Git ref for --affected-by-diff, --check-diff, and --mutate-diff (compared via git merge-base <base-ref> HEAD)",
    )
    parser.add_argument(
        "--affected-by-diff",
        action="store_true",
        help="Select test_*.py files transitively impacted by Python AST reverse-imports against --base-ref (DEC-017)",
    )
    parser.add_argument(
        "--mutate-diff",
        action="store_true",
        help="Run pure-stdlib AST micro-mutation on changed conditional guards against --base-ref (DEC-014)",
    )
    parser.add_argument(
        "--max-mutants",
        type=int,
        default=DEFAULT_MAX_MUTANTS,
        help=f"Maximum candidate diff mutants to evaluate under --mutate-diff (default: {DEFAULT_MAX_MUTANTS})",
    )
    parser.add_argument(
        "--mutant-timeout-s",
        type=float,
        default=None,
        help="Explicit per-mutant subprocess timeout in seconds under --mutate-diff",
    )
    parser.add_argument(
        "--min-mutation-score",
        type=float,
        default=None,
        help="Fail-closed minimum mutation score ratio (0.0..1.0) required under --mutate-diff",
    )
    parser.add_argument(
        "--mutation-workers",
        type=int,
        default=None,
        help="Parallel worker threads for isolated mutant execution under --mutate-diff (default: test_audit.mutation_workers or 1)",
    )
    parser.add_argument(
        "--mutation-test-cmd",
        type=str,
        default=None,
        help="Explicit test command (shell=False argv tokens) to execute for --mutate-diff",
    )
    parser.add_argument(
        "--allow-test-deletion",
        action="store_true",
        help="Allow intentional test_* deletions under --check-diff while still recording deletion hotspots",
    )
    parser.add_argument("--max-total-s", type=float, default=None, help="Override test_audit.max_total_seconds")
    parser.add_argument("--max-test-s", type=float, default=None, help="Override test_audit.max_test_seconds")
    parser.add_argument("--top-n", type=int, default=None, help="Number of slowest tests to report")
    parser.add_argument("--baseline", type=str, default=None, help="Path to JSON timing baseline for regression checks")
    parser.add_argument("--write-baseline", type=str, default=None, help="Atomically write current timings as JSON baseline")
    parser.add_argument("--max-regression-pct", type=float, default=None, help="Override max regression percentage")
    parser.add_argument("--min-regression-delta-s", type=float, default=None, help="Override minimum regression delta (s)")
    parser.add_argument("--fail-on-budget", action="store_true", help="Exit 1 when timing budget or regression checks fail")
    parser.add_argument("--fail-on-static", action="store_true", help="Exit 1 when static test anti-patterns are found")
    parser.add_argument(
        "--fail-on-diff",
        dest="fail_on_diff",
        action="store_true",
        default=True,
        help="Exit 1 when diff test-weakening violations are found (enabled by default under --check-diff)",
    )
    parser.add_argument(
        "--no-fail-on-diff",
        "--report-only",
        dest="fail_on_diff",
        action="store_false",
        help="Report --check-diff test-weakening findings without exiting non-zero",
    )
    parser.add_argument("--json", action="store_true", help="Emit structured JSON output")
    return parser


def _resolve_maybe_rel(root: Path, raw_path: str) -> Path:
    p = Path(raw_path)
    return p.resolve() if p.is_absolute() else (root / p).resolve()


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    root = Path(args.repo_root).resolve() if args.repo_root else Path.cwd().resolve()
    try:
        return _execute_cli_audit(root, args, parser)
    except (FileNotFoundError, ValueError) as exc:
        if args.json:
            print(json.dumps({"ok": False, "repo_root": str(root), "error": str(exc)}, indent=2))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1


def _merge_hotspots(
    quality_report: Optional[Mapping[str, Any]],
    diff_report: Optional[Mapping[str, Any]],
) -> Dict[str, Any]:
    q_hot = quality_report["hotspots"] if quality_report is not None else {}
    d_hot = diff_report["hotspots"] if diff_report is not None else {}

    attention: List[Dict[str, Any]] = []
    seen_att: set[Tuple[Any, ...]] = set()
    for src_list in (d_hot.get("attention_hotspots") or (), q_hot.get("attention_hotspots") or ()):
        if diff_report is not None and src_list is q_hot.get("attention_hotspots"):
            # When `--check-diff` is active, keep top-level attention_hotspots diff-scoped for DEC-012 receipts
            continue
        for item in src_list:
            sig = (item.get("kind"), item.get("path"), item.get("line"), item.get("symbol"), item.get("detail"))
            if sig not in seen_att:
                seen_att.add(sig)
                attention.append(dict(item))

    return {
        "rule0_ok_exemptions": list(q_hot.get("rule0_ok_exemptions") or ()),
        "added_rule0_ok_exemptions": list(d_hot.get("added_rule0_ok_exemptions") or ()),
        "skipped_tests": list(
            d_hot.get("skipped_tests")
            if diff_report is not None
            else (q_hot.get("skipped_tests") or ())
        ),
        "deleted_tests": list(d_hot.get("deleted_tests") or ()),
        "mock_targets": list(
            d_hot.get("mock_targets")
            if diff_report is not None
            else (q_hot.get("mock_targets") or ())
        ),
        "assertion_deltas": list(d_hot.get("assertion_deltas") or ()),
        "attention_hotspots": attention,
    }


def _execute_cli_audit(
    root: Path,
    args: argparse.Namespace,
    parser: argparse.ArgumentParser,
) -> int:
    cfg: ProjectConfig = load_config(root, config_path=Path(args.config) if args.config else None)
    tcfg = cfg.test_audit

    junit_inputs = list(args.junit_xml) if args.junit_xml else list(tcfg.junit_xml_paths)
    has_action = bool(
        args.run_unittest
        or junit_inputs
        or args.check_static
        or args.check_diff
        or args.mutate_diff
        or args.affected_by_diff
    )
    if not has_action:
        parser.print_help()
        return 0

    if args.affected_by_diff and not (args.base_ref and str(args.base_ref).strip()):
        raise ValueError("--affected-by-diff requires --base-ref <ref>")
    if args.check_diff and not (args.base_ref and str(args.base_ref).strip()):
        raise ValueError("--check-diff requires --base-ref <ref>")
    if args.mutate_diff and not (args.base_ref and str(args.base_ref).strip()):
        raise ValueError("--mutate-diff requires --base-ref <ref>")

    eff_test_dirs = tuple(args.test_dir) if args.test_dir else tcfg.test_dirs
    zero_config_no_test_dirs = False
    if cfg.config_path is None and not args.test_dir and not any(_resolve_maybe_rel(root, d).is_dir() for d in eff_test_dirs):
        discovered_test_dirs = _discover_zero_config_test_dirs(root, cfg.rule0.skip_dirs)
        if discovered_test_dirs:
            eff_test_dirs = discovered_test_dirs
        elif args.check_diff and not (args.run_unittest or args.check_static or args.mutate_diff or args.affected_by_diff):
            has_base_tests = _any_test_dir_in_base_ref(root, str(args.base_ref).strip(), eff_test_dirs)
            if not has_base_tests:
                zero_config_no_test_dirs = True
    eff_pattern = args.pattern if args.pattern is not None else tcfg.unittest_pattern
    eff_max_total = args.max_total_s if args.max_total_s is not None else tcfg.max_total_seconds
    eff_max_test = args.max_test_s if args.max_test_s is not None else tcfg.max_test_seconds
    eff_top_n = args.top_n if args.top_n is not None else tcfg.top_n
    eff_max_reg_pct = args.max_regression_pct if args.max_regression_pct is not None else tcfg.max_regression_pct
    eff_min_reg_delta = (
        args.min_regression_delta_s if args.min_regression_delta_s is not None else tcfg.min_regression_delta_seconds
    )

    affected_report: Optional[Dict[str, Any]] = None
    if args.affected_by_diff:
        affected_report = select_affected_test_files(
            root,
            base_ref=str(args.base_ref).strip(),
            test_dirs=eff_test_dirs,
            pattern=eff_pattern,
            config=cfg,
        )

    timings: List[TestTiming] = []
    summaries: List[Dict[str, Any]] = []
    total_elapsed = 0.0
    exit_code = 0

    if args.run_unittest:
        ut_dirs = [_resolve_maybe_rel(root, d) for d in eff_test_dirs]
        extra_paths = [root / sr for sr in discover_source_roots_for_imports(root, cfg)]
        sel_paths: Optional[List[Path]] = (
            [root / rel for rel in affected_report["selected_test_files"]]
            if affected_report is not None
            else None
        )
        ut_timings, ut_summary = run_unittest_timed(
            ut_dirs,
            pattern=eff_pattern,
            start_root=root,
            selected_files=sel_paths,
            extra_sys_paths=extra_paths,
        )
        timings.extend(ut_timings)
        summaries.append(ut_summary)
        total_elapsed += float(ut_summary["suite_elapsed_seconds"])
        if not ut_summary["ok"]:
            exit_code = 1

    if junit_inputs:
        xml_paths = [_resolve_maybe_rel(root, p) for p in junit_inputs]
        jx_timings, jx_summary = parse_junit_xml(xml_paths)
        timings.extend(jx_timings)
        summaries.append(jx_summary)
        total_elapsed += float(jx_summary["suite_elapsed_seconds"])
        if not jx_summary["ok"]:
            exit_code = 1

    combined_ok = all(s["ok"] for s in summaries) if summaries else True
    write_baseline_path = _resolve_maybe_rel(root, args.write_baseline) if args.write_baseline else None

    baseline_doc: Optional[Dict[str, Any]] = None
    eff_baseline_raw = args.baseline if args.baseline is not None else tcfg.baseline_path
    if eff_baseline_raw and timings:
        bp = _resolve_maybe_rel(root, eff_baseline_raw)
        is_initial_write_target = write_baseline_path is not None and bp == write_baseline_path and not bp.is_file()
        if not is_initial_write_target:
            baseline_doc = load_timing_baseline(bp)

    budget_report: Optional[Dict[str, Any]] = None
    if timings:
        budget_report = evaluate_timing_budgets(
            timings,
            suite_elapsed_seconds=total_elapsed,
            max_total_seconds=eff_max_total,
            max_test_seconds=eff_max_test,
            baseline=baseline_doc,
            max_regression_pct=eff_max_reg_pct,
            min_regression_delta_seconds=eff_min_reg_delta,
            exempt_tests=tcfg.exempt_tests,
            top_n=eff_top_n,
        )
        if write_baseline_path is not None:
            if combined_ok:
                write_timing_baseline(
                    write_baseline_path,
                    suite_elapsed_seconds=total_elapsed,
                    timings=timings,
                )
            else:
                print(
                    f"WARNING: Skipping --write-baseline ({write_baseline_path}) because test run failed.",
                    file=sys.stderr,
                )
        if args.fail_on_budget and not budget_report["ok"]:
            exit_code = 1
    elif write_baseline_path is not None:
        print(
            f"ERROR: Refusing to write empty timing baseline ({write_baseline_path}) with 0 tests recorded.",
            file=sys.stderr,
        )
        exit_code = 1

    static_violations: List[str] = []
    quality_violations: List[str] = []
    quality_report: Optional[Dict[str, Any]] = None
    if args.check_static:
        timing_static = audit_test_files_static(
            root,
            test_dirs=eff_test_dirs,
            skip_dirs=cfg.rule0.skip_dirs,
            check_sleep_calls=tcfg.check_sleep_calls,
            max_sleep_seconds=tcfg.max_sleep_seconds,
            max_subprocesses_per_test=tcfg.max_subprocesses_per_test,
        )
        quality_report = audit_test_quality_static(
            root,
            test_dirs=eff_test_dirs,
            skip_dirs=cfg.rule0.skip_dirs,
            strict_src_dirs=cfg.rule0.strict_src_dirs,
            scan_dirs=cfg.rule0.scan_dirs,
        )
        quality_violations = list(quality_report["violations"])
        seen_parse_errs = {v.split(":", 1)[0] for v in timing_static if v.startswith("[TestAuditParseError]")}
        static_violations = list(timing_static) + [
            v
            for v in quality_violations
            if not (v.startswith("[TestAuditParseError]") and v.split(":", 1)[0] in seen_parse_errs)
        ]
        if args.fail_on_static and static_violations:
            exit_code = 1

    diff_violations: List[str] = []
    diff_report: Optional[Dict[str, Any]] = None
    if args.check_diff:
        if zero_config_no_test_dirs:
            diff_report = {
                "ok": True,
                "base_ref": str(args.base_ref).strip(),
                "merge_base": "",
                "files_audited": 0,
                "violations": [],
                "assertion_weakened_violations": [],
                "hotspots": {
                    "added_rule0_ok_exemptions": [],
                    "skipped_tests": [],
                    "deleted_tests": [],
                    "mock_targets": [],
                    "assertion_deltas": [],
                    "attention_hotspots": [],
                },
            }
            diff_violations = []
        else:
            diff_report = audit_test_diff(
                root,
                base_ref=str(args.base_ref).strip(),
                test_dirs=eff_test_dirs,
                skip_dirs=cfg.rule0.skip_dirs,
                strict_src_dirs=cfg.rule0.strict_src_dirs,
                scan_dirs=cfg.rule0.scan_dirs,
                allow_test_deletion=bool(args.allow_test_deletion),
            )
            diff_violations = list(diff_report["violations"])
            if args.fail_on_diff and diff_violations:
                exit_code = 1

    mutation_violations: List[str] = []
    mutation_report: Optional[Dict[str, Any]] = None
    if args.mutate_diff:
        mutation_report = audit_diff_mutations(
            root,
            base_ref=str(args.base_ref).strip(),
            config=cfg,
            test_dirs=eff_test_dirs,
            explicit_pattern=args.pattern,
            mutation_test_cmd=args.mutation_test_cmd,
            max_mutants=args.max_mutants,
            mutant_timeout_s=args.mutant_timeout_s,
            min_mutation_score=args.min_mutation_score,
            mutation_workers=args.mutation_workers,
        )
        mutation_violations = list(mutation_report["violations"])
        if not mutation_report["ok"]:
            exit_code = 1

    all_rule_messages: List[str] = [
        *static_violations,
        *diff_violations,
        *mutation_violations,
        *(budget_report["violations"] if budget_report is not None else ()),
    ]
    counts_by_rule = summarize_rule_counts(all_rule_messages)
    hotspots = _merge_hotspots(quality_report, diff_report)

    resolved_base_ref = (
        diff_report["base_ref"]
        if diff_report is not None
        else (mutation_report["base_ref"] if mutation_report is not None else args.base_ref)
    )
    resolved_merge_base = (
        diff_report["merge_base"]
        if diff_report is not None
        else (mutation_report["merge_base"] if mutation_report is not None else None)
    )

    combined_failures = [msg for s in summaries for msg in s["failure_messages"]]
    payload: Dict[str, Any] = {
        "ok": exit_code == 0,
        "repo_root": str(root),
        "tests_ok": combined_ok,
        "tests_run": sum(int(s["tests_run"]) for s in summaries),
        "failures": sum(int(s["failures"]) for s in summaries),
        "errors": sum(int(s["errors"]) for s in summaries),
        "skipped": sum(int(s["skipped"]) for s in summaries),
        "suite_elapsed_seconds": round(total_elapsed, 4),
        "failure_messages": combined_failures,
        "budget": budget_report,
        "static_violations": static_violations,
        "quality_violations": quality_violations,
        "diff_violations": diff_violations,
        "mutation_violations": mutation_violations,
        "mutation_summary": mutation_report,
        "no_assertion_violations": list(quality_report["no_assertion_violations"]) if quality_report else [],
        "mock_tautology_violations": list(quality_report["mock_tautology_violations"]) if quality_report else [],
        "assertion_weakened_violations": (
            list(diff_report["assertion_weakened_violations"]) if diff_report else []
        ),
        "counts_by_rule": counts_by_rule,
        "hotspots": hotspots,
        "affected_by_diff": affected_report,
        "base_ref": resolved_base_ref or (affected_report["base_ref"] if affected_report is not None else None),
        "merge_base": resolved_merge_base or (affected_report["merge_base"] if affected_report is not None else None),
    }

    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        if affected_report is not None:
            fb_note = f" [FALLBACK FULL SUITE: {affected_report['fallback_reason']}]" if affected_report["fallback_full_suite"] else ""
            print(
                f"AFFECTED TESTS: {len(affected_report['selected_test_files'])}/{affected_report['total_test_files']} "
                f"test file(s) selected against {affected_report['base_ref']}{fb_note}"
            )
            reasons_map = affected_report.get("selection_reasons") or {}
            for tf_rel in affected_report["selected_test_files"]:
                tf_reasons = reasons_map.get(tf_rel) or ()
                suffix = f" ({', '.join(tf_reasons)})" if tf_reasons else ""
                print(f"  - {tf_rel}{suffix}")
        if summaries:
            status_word = "OK" if combined_ok else "FAILED"
            print(
                f"TEST AUDIT [{status_word}]: {payload['tests_run']} tests in {total_elapsed:.3f}s "
                f"(failures={payload['failures']}, errors={payload['errors']}, skipped={payload['skipped']})"
            )
            for msg in combined_failures:
                print(f"  {msg}")
        if budget_report is not None:
            print(f"Top {len(budget_report['top_slowest'])} slowest ({budget_report['top_n_share_pct']:.1f}% of test time):")
            for row in budget_report["top_slowest"]:
                print(f"  {row['duration_seconds']:6.3f}s ({row['share_pct']:4.1f}%)  {row['test_id']}")
            for v in budget_report["violations"]:
                print(f"BUDGET VIOLATION: {v}")
        if args.check_static:
            if static_violations:
                for v in static_violations:
                    print(f"STATIC VIOLATION: {v}")
            else:
                print(f"OK: 0 static test inefficiency or quality violations in {root}")
        if args.check_diff:
            if diff_violations:
                for v in diff_violations:
                    print(f"DIFF VIOLATION: {v}")
            else:
                print(f"OK: 0 diff test-weakening violations in {root} (base={args.base_ref})")
        if mutation_report is not None:
            print(mutation_report["summary_line"])
            if mutation_report["capped_skipped"] > 0:
                print(
                    f"  (capped at --max-mutants={mutation_report['max_mutants']}; "
                    f"{mutation_report['capped_skipped']} additional candidate mutant(s) skipped)"
                )
            for surv in mutation_report["survivors"]:
                print(
                    f"  SURVIVED {surv['path']}:{surv['line']}:{surv['col']} [{surv['kind']}] "
                    f"{surv['operator_from']} -> {surv['operator_to']} | {surv['original']} => {surv['mutated']}"
                )
            for v in mutation_violations:
                print(f"MUTATION VIOLATION: {v}")

    if summaries or args.check_static or args.check_diff or args.mutate_diff:
        ta_msgs: List[str] = [*static_violations, *diff_violations, *mutation_violations]
        if budget_report is not None and not budget_report["ok"]:
            ta_msgs.extend(budget_report["violations"])
        if not combined_ok:
            ta_msgs.append("[TestFailure]")
        ta_outcome = "fail" if exit_code else ("advisory" if ta_msgs else "pass")
        record_friction_event(
            root,
            source=infer_friction_source(),
            tool="test_audit",
            outcome=ta_outcome,
            messages=ta_msgs,
            default_code="TestAuditFailure",
            config=cfg,
        )

    return exit_code


def _discover_zero_config_test_dirs(root: Path, skip_dirs: Sequence[str]) -> Tuple[str, ...]:
    """Auto-discover nested Python test directories (e.g. `backend/tests`, `test`) when no config exists (#397)."""
    skip = set(skip_dirs) | {".git", "__pycache__", ".venv", "venv", "node_modules", "build", "dist"}
    found: List[str] = []
    root_resolved = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        cur = Path(dirpath)
        rel_parts = cur.relative_to(root_resolved).parts
        if len(rel_parts) >= 3:
            dirnames[:] = []
        else:
            dirnames[:] = sorted(d for d in dirnames if d not in skip and not (cur / d).is_symlink())
        if rel_parts and rel_parts[-1] in ("tests", "test", "__tests__"):
            has_py = any(fn.endswith(".py") for fn in filenames) or any(
                fp.suffix == ".py" for fp in cur.rglob("*.py")
            )
            if has_py:
                found.append(cur.relative_to(root_resolved).as_posix())
                dirnames[:] = []
    return tuple(sorted(found))


def _any_test_dir_in_base_ref(root: Path, base_ref: str, test_dirs: Sequence[str]) -> bool:
    for td in test_dirs:
        proc = subprocess.run(
            ["git", "-C", str(root), "ls-tree", "-r", "--name-only", base_ref, "--", td],
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return True
    return False


if __name__ == "__main__":
    raise SystemExit(main())
