"""Targeted test discovery and runner selection for diff micro-mutation (`guard_engine`, `#288`).

Pure Python standard library (`0s` startup). Maps changed source paths to linked SDID
`verification_tests` and AST-importing unit tests and constructs targeted `pytest` /
`unittest` invocation commands.
"""

from __future__ import annotations

import ast
import fnmatch
import importlib.util
import os
from pathlib import Path
import sys
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from rule0._guard_test_quality import run_git
from rule0.config import ProjectConfig
from rule0.plugins import PluginLoadError, run_plugin_mutation_tests


def _strip_rel_prefix(raw: str) -> str:
    norm = raw.replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def resolve_import_root_rel(repo_root: Path, raw_sd: str) -> Optional[str]:
    """Resolve the enclosing non-package import root (e.g. `'src'` for `'src/mypkg'`) relative to `repo_root`."""
    sd = str(raw_sd).replace("\\", "/").strip("/")
    if not sd or sd == ".":
        return None
    root_res = repo_root.resolve()
    cur = (root_res / sd).resolve()
    try:
        cur.relative_to(root_res)
    except ValueError:
        return None
    while cur != root_res and (cur / "__init__.py").is_file():
        cur = cur.parent
    if cur == root_res:
        return None
    return cur.relative_to(root_res).as_posix()


def module_names_for_relpath(
    rel_posix: str,
    strict_src_dirs: Sequence[str],
    *,
    repo_root: Optional[Path] = None,
) -> Set[str]:
    if not rel_posix.endswith(".py"):
        return set()
    no_ext = rel_posix[:-3]
    if no_ext.endswith("/__init__"):
        no_ext = no_ext[: -len("/__init__")]
    names: Set[str] = set()
    if no_ext:
        names.add(no_ext.replace("/", "."))
    for raw_sd in strict_src_dirs:
        sd = str(raw_sd).replace("\\", "/").strip("/")
        if not sd or sd == ".":
            continue
        if repo_root is not None:
            imp_root = resolve_import_root_rel(repo_root, sd)
            if imp_root and no_ext.startswith(f"{imp_root}/"):
                stripped = no_ext[len(imp_root) + 1 :]
                if stripped:
                    names.add(stripped.replace("/", "."))
        elif no_ext.startswith(f"{sd}/"):
            stripped = no_ext[len(sd) + 1 :]
            if stripped:
                names.add(stripped.replace("/", "."))
    return names


def extract_imported_modules_from_source(source: str, rel_posix: str) -> Set[str]:
    try:
        tree = ast.parse(source, filename=rel_posix)
    except SyntaxError:
        return set()
    imported: Set[str] = set()
    pkg_parts = [p for p in rel_posix.split("/")[:-1] if p]
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            lvl = int(node.level or 0)
            mod = node.module or ""
            if lvl == 0:
                if mod:
                    imported.add(mod)
                    for alias in node.names:
                        if alias.name != "*":
                            imported.add(f"{mod}.{alias.name}")
            elif lvl <= len(pkg_parts):
                base_parts = pkg_parts[: len(pkg_parts) - lvl + 1]
                base_mod = ".".join([*base_parts, *([mod] if mod else [])])
                if base_mod:
                    imported.add(base_mod)
                    for alias in node.names:
                        if alias.name != "*":
                            imported.add(f"{base_mod}.{alias.name}")
    return imported


def file_imports_any_target(file_imports: Set[str], target_mod_names: Set[str]) -> bool:
    for imp in file_imports:
        for tgt in target_mod_names:
            if imp == tgt or imp.startswith(f"{tgt}."):
                return True
    return False


def parse_test_node_ref(raw_ref: str) -> Tuple[Optional[str], Tuple[str, ...]]:
    ref = raw_ref.strip()
    if ref.startswith("test:"):
        ref = ref[5:].strip()
    if not ref or "\x00" in ref:
        return None, ()
    parts = ref.split("::")
    file_part = parts[0].strip()
    if not file_part or not file_part.endswith(".py"):
        return None, ()
    node_parts = tuple(p.strip() for p in parts[1:])
    if any(not p or not p.isidentifier() for p in node_parts):
        return None, ()
    return file_part, node_parts


def is_pytest_available() -> bool:
    """Return True when `pytest` is importable in the active Python interpreter."""
    return importlib.util.find_spec("pytest") is not None


def _base_name_is_testcase(base: ast.expr) -> bool:
    if isinstance(base, ast.Name):
        return base.id in ("TestCase", "IsolatedAsyncioTestCase") or base.id.endswith("TestCase")
    if isinstance(base, ast.Attribute):
        return base.attr in ("TestCase", "IsolatedAsyncioTestCase") or base.attr.endswith("TestCase")
    return False


def _decorator_is_pytest_mark(dec: ast.expr) -> bool:
    target = dec.func if isinstance(dec, ast.Call) else dec
    parts: List[str] = []
    cur: Optional[ast.expr] = target
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    parts.reverse()
    if not parts:
        return False
    return parts[0] == "pytest" or "mark" in parts


def _method_requires_pytest(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    # unittest.TestCase subclasses cannot receive pytest fixture arguments; extra positional params
    # on TestCase methods are standard `@unittest.mock.patch(...)` injected mocks, not pytest fixtures.
    return any(_decorator_is_pytest_mark(d) for d in fn.decorator_list)


def inspect_test_file_ast(
    root: Path,
    rel_posix: str,
    ast_cache: Dict[str, Dict[str, Any]],
) -> Dict[str, Any]:
    """Inspect a Python test file's AST to distinguish `unittest.TestCase` from pytest-style tests."""
    if rel_posix in ast_cache:
        return ast_cache[rel_posix]
    empty: Dict[str, Any] = {
        "unittest_classes": set(),
        "pytest_classes": set(),
        "top_level_funcs": set(),
        "top_level_test_funcs": set(),
        "pytest_methods": set(),
        "has_unittest_cases": False,
        "has_pytest_style": False,
    }
    fp = (root / rel_posix).resolve()
    try:
        src = fp.read_text(encoding="utf-8-sig", errors="replace")
        tree = ast.parse(src, filename=rel_posix)
    except (OSError, SyntaxError):
        ast_cache[rel_posix] = empty
        return empty

    class_defs: Dict[str, ast.ClassDef] = {}
    top_level_funcs: Set[str] = set()
    top_level_test_funcs: Set[str] = set()

    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            class_defs[node.name] = node
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            top_level_funcs.add(node.name)
            if node.name.startswith("test_"):
                top_level_test_funcs.add(node.name)

    unittest_classes: Set[str] = {
        cname
        for cname, cnode in class_defs.items()
        if any(_base_name_is_testcase(b) for b in cnode.bases)
    }
    # Fixed-point propagation for intra-file subclasses of TestCase base classes
    changed = True
    while changed:
        changed = False
        for cname, cnode in class_defs.items():
            if cname in unittest_classes:
                continue
            for b in cnode.bases:
                if isinstance(b, ast.Name) and b.id in unittest_classes:
                    unittest_classes.add(cname)
                    changed = True
                    break

    pytest_classes: Set[str] = set()
    pytest_methods: Set[Tuple[str, str]] = set()
    for cname, cnode in class_defs.items():
        has_test_methods = any(
            isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name.startswith("test_")
            for item in cnode.body
        )
        if cname not in unittest_classes and (cname.startswith("Test") or has_test_methods):
            pytest_classes.add(cname)
        for item in cnode.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name.startswith("test_"):
                if cname not in unittest_classes or _method_requires_pytest(item):
                    pytest_methods.add((cname, item.name))

    info: Dict[str, Any] = {
        "unittest_classes": unittest_classes,
        "pytest_classes": pytest_classes,
        "top_level_funcs": top_level_funcs,
        "top_level_test_funcs": top_level_test_funcs,
        "pytest_methods": pytest_methods,
        "has_unittest_cases": bool(unittest_classes),
        "has_pytest_style": bool(top_level_test_funcs or pytest_classes or pytest_methods),
    }
    ast_cache[rel_posix] = info
    return info


def target_requires_pytest(
    root: Path,
    file_rel: str,
    node_parts: Tuple[str, ...],
    ast_cache: Dict[str, Dict[str, Any]],
) -> bool:
    """Return True if executing `(file_rel, node_parts)` requires pytest instead of `python -m unittest`."""
    info = inspect_test_file_ast(root, file_rel, ast_cache)
    if not node_parts:
        return bool(info["has_pytest_style"])
    if len(node_parts) == 1:
        sym = node_parts[0]
        if sym in info["top_level_funcs"]:
            return True
        if sym in info["unittest_classes"]:
            return any(cls_n == sym for cls_n, _m in info["pytest_methods"])
        return True
    cls_name, meth_name = node_parts[0], node_parts[1]
    if cls_name not in info["unittest_classes"]:
        return True
    return (cls_name, meth_name) in info["pytest_methods"]


def test_ref_to_target_spec(root: Path, raw_ref: str) -> Optional[Tuple[str, Tuple[str, ...], str, str]]:
    """Convert a plugin test reference into `(file_rel_posix, node_parts, unittest_cli_arg, pytest_cli_arg)`."""
    file_part, node_parts = parse_test_node_ref(raw_ref)
    if not file_part:
        return None
    rel_posix = _strip_rel_prefix(file_part)
    fp = (root / rel_posix).resolve()
    try:
        fp.relative_to(root.resolve())
    except ValueError:
        return None
    if not fp.is_file():
        return None
    if not node_parts:
        return rel_posix, (), rel_posix, rel_posix
    pytest_arg = f"{rel_posix}::{'::'.join(node_parts)}"
    mod_segments = [seg for seg in rel_posix[:-3].split("/") if seg]
    if all(seg.isidentifier() for seg in mod_segments):
        unittest_arg = ".".join([*mod_segments, *node_parts])
    else:
        unittest_arg = rel_posix
    return rel_posix, node_parts, unittest_arg, pytest_arg


def test_ref_to_unittest_target(root: Path, raw_ref: str) -> Optional[Tuple[str, str]]:
    """Convert a plugin test reference into `(file_rel_posix, unittest_cli_arg)`."""
    spec_tuple = test_ref_to_target_spec(root, raw_ref)
    if spec_tuple is None:
        return None
    return spec_tuple[0], spec_tuple[2]


def collect_spec_linked_target_specs(
    root: Path,
    cfg: ProjectConfig,
    *,
    rel_posix: str,
    merge_base: str,
    reachable_mod_names: Set[str],
    test_imports_cache: Dict[str, Set[str]],
) -> List[Tuple[str, Tuple[str, ...], str, str]]:
    """Collect `(file_rel, node_parts, unittest_target, pytest_target)` from `Rule0Plugin.on_discover_mutation_tests`."""
    try:
        plugin_refs = run_plugin_mutation_tests(root, cfg, [rel_posix])
    except PluginLoadError:
        return []
    if not plugin_refs:
        return []

    resolved_targets: List[Tuple[str, Tuple[str, ...], str, str]] = []
    seen_targets: Set[str] = set()
    mod_stem = Path(rel_posix).stem

    for ref in plugin_refs:
        conv = test_ref_to_target_spec(root, ref)
        if conv is None or conv[3] in seen_targets:
            continue
        t_rel, _nparts, _u_arg, p_arg = conv
        if t_rel not in test_imports_cache:
            try:
                t_src = (root / t_rel).read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                continue
            test_imports_cache[t_rel] = extract_imported_modules_from_source(t_src, t_rel)
            if mod_stem in t_src:
                test_imports_cache[t_rel].add(f"__mention__:{mod_stem}")
        t_imps = test_imports_cache[t_rel]
        if file_imports_any_target(t_imps, reachable_mod_names) or f"__mention__:{mod_stem}" in t_imps:
            seen_targets.add(p_arg)
            resolved_targets.append(conv)

    if not resolved_targets:
        for ref in plugin_refs:
            conv = test_ref_to_target_spec(root, ref)
            if conv is not None and conv[3] not in seen_targets:
                seen_targets.add(conv[3])
                resolved_targets.append(conv)

    return resolved_targets


def collect_spec_linked_targets(
    root: Path,
    cfg: ProjectConfig,
    *,
    rel_posix: str,
    merge_base: str,
    reachable_mod_names: Set[str],
    test_imports_cache: Dict[str, Set[str]],
) -> List[Tuple[str, str]]:
    """Collect `(file_rel, unittest_target)` from registered `Rule0Plugin.on_discover_mutation_tests` hooks."""
    specs = collect_spec_linked_target_specs(
        root,
        cfg,
        rel_posix=rel_posix,
        merge_base=merge_base,
        reachable_mod_names=reachable_mod_names,
        test_imports_cache=test_imports_cache,
    )
    return [(t_rel, u_arg) for t_rel, _nparts, u_arg, _p_arg in specs]


def _build_runner_command(
    root: Path,
    *,
    runner_pref: str,
    target_specs: Sequence[Tuple[str, Tuple[str, ...], str, str]],
    ast_cache: Dict[str, Dict[str, Any]],
    pytest_available_fn: Optional[Callable[[], bool]] = None,
) -> List[str]:
    """Build fail-fast `python -B -m pytest -q -x ...` or `python -B -m unittest -f ...` (`#270`, `#277`)."""
    check_pytest = pytest_available_fn or is_pytest_available
    pref = str(runner_pref or "auto").strip().lower()
    pytest_only = [
        p_arg
        for t_rel, nparts, _u_arg, p_arg in target_specs
        if target_requires_pytest(root, t_rel, nparts, ast_cache)
    ]
    unittest_args = [u_arg for _t_rel, _nparts, u_arg, _p_arg in target_specs]
    pytest_args = [p_arg for _t_rel, _nparts, _u_arg, p_arg in target_specs]

    if pref == "pytest":
        if not check_pytest():
            raise RuntimeError(
                f"test_audit.runner='pytest' is configured, but 'pytest' is not installed in {sys.executable}. "
                "Install pytest or pass --mutation-test-cmd."
            )
        return [sys.executable, "-B", "-m", "pytest", "-q", "-x", *pytest_args]

    if pref == "unittest":
        if pytest_only:
            sample = ", ".join(pytest_only[:3])
            raise ValueError(
                f"Pytest-style mutation target(s) ({sample}) cannot run under test_audit.runner='unittest' "
                "(bare pytest functions crash unittest with TypeError or execute 0 tests). "
                "Set test_audit.runner='auto' or 'pytest', install pytest, or pass --mutation-test-cmd."
            )
        return [sys.executable, "-B", "-m", "unittest", "-f", *unittest_args]

    # Default `auto`: choose pytest whenever any selected target uses pytest functions/classes/fixtures
    if pytest_only:
        if not check_pytest():
            sample = ", ".join(pytest_only[:3])
            raise RuntimeError(
                f"Pytest-style mutation test target(s) detected ({sample}), but 'pytest' is not installed in "
                f"{sys.executable}. Install pytest, configure test_audit.runner, or pass --mutation-test-cmd."
            )
        return [sys.executable, "-B", "-m", "pytest", "-q", "-x", *pytest_args]

    return [sys.executable, "-B", "-m", "unittest", "-f", *unittest_args]


def select_mutation_test_command(
    repo_root: Path,
    *,
    rel_posix: str,
    merge_base: str,
    cfg: ProjectConfig,
    test_dirs: Sequence[str],
    explicit_cmd: Optional[Sequence[str]] = None,
    explicit_pattern: Optional[str] = None,
    pytest_available_fn: Optional[Callable[[], bool]] = None,
) -> Tuple[List[str], str]:
    """Select the fastest falsifying `shell=False` test command for `rel_posix` (`DEC-014`)."""
    root = Path(repo_root).resolve()
    if explicit_cmd is not None:
        cmd_list = [str(tok) for tok in explicit_cmd if str(tok)]
        if not cmd_list:
            raise ValueError("--mutation-test-cmd must not be empty")
        return cmd_list, "explicit_cmd"

    eff_skip = set(cfg.rule0.skip_dirs)
    norm_test_dirs = [str(d).replace("\\", "/").strip("/") or "." for d in test_dirs if str(d).strip()]
    existing_test_dirs = [d for d in norm_test_dirs if (root / d).is_dir()]
    if not existing_test_dirs:
        raise FileNotFoundError(f"No configured test directory exists under {root}: {list(test_dirs)}")

    runner_pref = cfg.test_audit.runner
    ast_cache: Dict[str, Dict[str, Any]] = {}

    if explicit_pattern is not None:
        matched_pattern_files: List[str] = []
        for td in existing_test_dirs:
            td_path = root / td
            for cur_root, dirs, files in os.walk(td_path):
                cur_dir = Path(cur_root)
                dirs[:] = sorted(d for d in dirs if d not in eff_skip and not (cur_dir / d).is_symlink())
                for fname in sorted(files):
                    if fname.endswith(".py") and fnmatch.fnmatch(fname, explicit_pattern):
                        fp = cur_dir / fname
                        if not fp.is_symlink():
                            matched_pattern_files.append(fp.relative_to(root).as_posix())
        if matched_pattern_files:
            pattern_specs = [(fp, (), fp, fp) for fp in sorted(set(matched_pattern_files))]
            return _build_runner_command(root, runner_pref=runner_pref, target_specs=pattern_specs, ast_cache=ast_cache, pytest_available_fn=pytest_available_fn), "explicit_pattern"
        return [
            sys.executable,
            "-B",
            "-m",
            "unittest",
            "discover",
            "-f",
            "-s",
            existing_test_dirs[0],
            "-p",
            explicit_pattern,
            "-t",
            ".",
        ], "explicit_pattern"

    strict_dirs = cfg.rule0.strict_src_dirs
    direct_mod_names = module_names_for_relpath(rel_posix, strict_dirs, repo_root=root)

    # 1-hop internal importers within `strict_src_dirs` (e.g. `rule0/test_audit.py` importing `rule0/_guard_test_mutation.py`)
    transitive_mod_names: Set[str] = set(direct_mod_names)
    for raw_sd in strict_dirs:
        sd = str(raw_sd).replace("\\", "/").strip("/") or "."
        sd_path = root / sd
        if not sd_path.is_dir():
            continue
        for cur_root, dirs, files in os.walk(sd_path):
            cur_dir = Path(cur_root)
            dirs[:] = sorted(d for d in dirs if d not in eff_skip and not (cur_dir / d).is_symlink())
            for fname in sorted(files):
                if not fname.endswith(".py"):
                    continue
                fp = cur_dir / fname
                if fp.is_symlink():
                    continue
                s_rel = fp.relative_to(root).as_posix()
                if s_rel == rel_posix:
                    continue
                try:
                    s_src = fp.read_text(encoding="utf-8-sig", errors="replace")
                except OSError:
                    continue
                s_imps = extract_imported_modules_from_source(s_src, s_rel)
                if file_imports_any_target(s_imps, direct_mod_names):
                    transitive_mod_names.update(module_names_for_relpath(s_rel, strict_dirs, repo_root=root))

    # Discover candidate test files under `existing_test_dirs`
    all_test_files: List[str] = []
    for td in existing_test_dirs:
        td_path = root / td
        for cur_root, dirs, files in os.walk(td_path):
            cur_dir = Path(cur_root)
            dirs[:] = sorted(d for d in dirs if d not in eff_skip and not (cur_dir / d).is_symlink())
            for fname in sorted(files):
                if not fname.endswith(".py") or fname == "__init__.py":
                    continue
                if not (fname.startswith("test_") or fname.endswith("_test.py")):
                    continue
                fp = cur_dir / fname
                if not fp.is_symlink():
                    all_test_files.append(fp.relative_to(root).as_posix())
    all_test_files = sorted(set(all_test_files))

    diff_test_proc = run_git(root, ["diff", "--name-only", "--no-renames", merge_base, "--", *existing_test_dirs])
    diff_changed_tests: Set[str] = (
        {ln.strip().replace("\\", "/") for ln in diff_test_proc.stdout.splitlines() if ln.strip()}
        if diff_test_proc.returncode == 0
        else set()
    )
    untracked_test_proc = run_git(
        root,
        ["ls-files", "--others", "--exclude-standard", "--", *existing_test_dirs],
    )
    if untracked_test_proc.returncode == 0:
        diff_changed_tests.update(
            ln.strip().replace("\\", "/") for ln in untracked_test_proc.stdout.splitlines() if ln.strip()
        )

    stem = Path(rel_posix).stem
    clean_stem = stem.lstrip("_")
    candidate_stems = {s for s in (stem, clean_stem) if s}

    convention_files: Set[str] = set()
    direct_import_files: Set[str] = set()
    diff_direct_import_files: Set[str] = set()
    diff_transitive_import_files: Set[str] = set()
    transitive_import_files: Set[str] = set()
    test_imports_cache: Dict[str, Set[str]] = {}

    for t_rel in all_test_files:
        t_name = Path(t_rel).name
        for cs in candidate_stems:
            if (
                t_name == f"test_{cs}.py"
                or t_name == f"{cs}_test.py"
                or (t_name.startswith(f"test_{cs}_") and t_name.endswith(".py"))
            ):
                convention_files.add(t_rel)
        try:
            t_src = (root / t_rel).read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            continue
        t_imps = extract_imported_modules_from_source(t_src, t_rel)
        test_imports_cache[t_rel] = t_imps
        if file_imports_any_target(t_imps, direct_mod_names):
            direct_import_files.add(t_rel)
            if t_rel in diff_changed_tests:
                diff_direct_import_files.add(t_rel)
        elif file_imports_any_target(t_imps, transitive_mod_names):
            transitive_import_files.add(t_rel)
            if t_rel in diff_changed_tests:
                diff_transitive_import_files.add(t_rel)

    spec_specs = collect_spec_linked_target_specs(
        root,
        cfg,
        rel_posix=rel_posix,
        merge_base=merge_base,
        reachable_mod_names=transitive_mod_names,
        test_imports_cache=test_imports_cache,
    )

    # Order closest/fastest killing tests first (`#277`):
    # 1. diff_import_files (PR-modified tests directly then transitively importing the module)
    # 2. convention_files (test_<stem>.py)
    # 3. direct_import_files (when included)
    # 4. spec_specs / transitive_import_files
    diff_import_files = diff_direct_import_files | diff_transitive_import_files
    include_direct = (not (convention_files or diff_import_files) and bool(direct_import_files)) or (
        stem.startswith("_") and bool(direct_import_files)
    )
    include_transitive = not (convention_files or diff_import_files or include_direct or spec_specs) and bool(
        transitive_import_files
    )

    ordered_whole_files: List[str] = []
    whole_files: Set[str] = set()

    def _add_whole_tier(tier_files: Set[str]) -> None:
        for fp in sorted(tier_files):
            if fp not in whole_files:
                whole_files.add(fp)
                ordered_whole_files.append(fp)

    _add_whole_tier(diff_direct_import_files)
    _add_whole_tier(diff_transitive_import_files)
    _add_whole_tier(convention_files)
    if include_direct:
        _add_whole_tier(direct_import_files)
    if include_transitive:
        _add_whole_tier(transitive_import_files)

    final_specs: List[Tuple[str, Tuple[str, ...], str, str]] = [(fp, (), fp, fp) for fp in ordered_whole_files]
    seen_pytest_args: Set[str] = set(ordered_whole_files)
    for s_file_rel, s_nparts, s_unit_arg, s_pytest_arg in spec_specs:
        if s_file_rel in whole_files:
            continue
        if not s_nparts:
            whole_files.add(s_file_rel)
        if s_pytest_arg not in seen_pytest_args:
            seen_pytest_args.add(s_pytest_arg)
            final_specs.append((s_file_rel, s_nparts, s_unit_arg, s_pytest_arg))

    if final_specs:
        sel_source = "spec_and_convention" if spec_specs else "convention"
        cmd = _build_runner_command(root, runner_pref=runner_pref, target_specs=final_specs, ast_cache=ast_cache, pytest_available_fn=pytest_available_fn)
        return cmd, sel_source

    if all_test_files:
        all_specs = [(fp, (), fp, fp) for fp in all_test_files]
        any_pytest = any(target_requires_pytest(root, fp, (), ast_cache) for fp in all_test_files)
        if str(runner_pref or "auto").strip().lower() == "pytest" or any_pytest:
            cmd = _build_runner_command(root, runner_pref=runner_pref, target_specs=all_specs, ast_cache=ast_cache, pytest_available_fn=pytest_available_fn)
            return cmd, "pytest_discover" if "-m" in cmd and "pytest" in cmd else "unittest_discover"

    if len(existing_test_dirs) == 1:
        return [
            sys.executable,
            "-B",
            "-m",
            "unittest",
            "discover",
            "-f",
            "-s",
            existing_test_dirs[0],
            "-p",
            cfg.test_audit.unittest_pattern,
            "-t",
            ".",
        ], "unittest_discover"

    if all_test_files:
        return [sys.executable, "-B", "-m", "unittest", "-f", *all_test_files], "unittest_discover"

    return [
        sys.executable,
        "-B",
        "-m",
        "unittest",
        "discover",
        "-f",
        "-s",
        existing_test_dirs[0],
        "-p",
        cfg.test_audit.unittest_pattern,
        "-t",
        ".",
    ], "unittest_discover"
