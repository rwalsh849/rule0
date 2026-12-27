"""Pure-stdlib Python AST reverse-import test selection (`rule0 test-audit --affected-by-diff`, `DEC-017`).

Maps changed Python source/test files against `tests/test_*.py` transitive AST imports
(supporting both repo-root packages and PEP 517 `src/<pkg>` layouts) and fails closed
to the full discovered test suite whenever shared configuration or shared test-fixture
helpers change.
"""

from __future__ import annotations

import ast
from collections import deque
import fnmatch
import os
from pathlib import Path
import subprocess
import sys
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from rule0.config import ProjectConfig, build_canonical_git_diff_cmd, load_config

_FULL_SUITE_FALLBACK_BASENAMES: frozenset[str] = frozenset(
    {
        "rule0.json",
        ".rule0.json",
        "pyproject.toml",
        "setup.cfg",
        "setup.py",
        "conftest.py",
        "tox.ini",
    }
)


def _normalize_rel(raw: str) -> str:
    s = str(raw or "").strip().replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s.rstrip("/")


def _resolve_merge_base(root: Path, base_ref: str) -> Tuple[str, str]:
    clean = str(base_ref or "").strip()
    if not clean or clean.startswith("-"):
        raise ValueError(f"Invalid --base-ref: {base_ref!r}")
    mb = subprocess.run(
        ["git", "-C", str(root), "merge-base", clean, "HEAD"],
        capture_output=True,
        text=True,
        check=False,
        timeout=15.0,
    )
    if mb.returncode == 0 and mb.stdout.strip():
        return clean, mb.stdout.strip()
    rev = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--verify", f"{clean}^{{commit}}"],
        capture_output=True,
        text=True,
        check=False,
        timeout=15.0,
    )
    if rev.returncode == 0 and rev.stdout.strip():
        return clean, rev.stdout.strip()
    detail = (mb.stderr or rev.stderr or "").strip() or f"unable to resolve {clean!r}"
    raise ValueError(f"Unable to resolve --base-ref {clean!r}: {detail}")


def _collect_changed_relpaths(root: Path, merge_base: str, skip_dirs: Set[str]) -> List[str]:
    diff_proc = subprocess.run(
        build_canonical_git_diff_cmd(root, ["--name-status", "-z", "-M", merge_base], allow_renames=True),
        capture_output=True,
        check=False,
        timeout=20.0,
    )
    if diff_proc.returncode != 0:
        detail = diff_proc.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(f"git diff --name-status failed against {merge_base[:12]}: {detail}")
    tokens = [tok.decode("utf-8", errors="replace") for tok in diff_proc.stdout.split(b"\x00") if tok]
    raw_paths: List[str] = []
    idx = 0
    while idx < len(tokens):
        status = tokens[idx]
        idx += 1
        if status.startswith(("R", "C")):
            if idx + 1 >= len(tokens):
                raise ValueError(f"Malformed git diff --name-status -z rename record for {status!r}")
            raw_paths.append(tokens[idx])
            raw_paths.append(tokens[idx + 1])
            idx += 2
        else:
            if idx >= len(tokens):
                raise ValueError(f"Malformed git diff --name-status -z record for {status!r}")
            raw_paths.append(tokens[idx])
            idx += 1

    untracked_proc = subprocess.run(
        ["git", "-C", str(root), "-c", "core.quotepath=false", "ls-files", "--others", "--exclude-standard"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=15.0,
    )
    if untracked_proc.returncode == 0:
        raw_paths.extend(untracked_proc.stdout.splitlines())

    changed: Set[str] = set()
    for ln in raw_paths:
        rel = _normalize_rel(ln)
        if not rel:
            continue
        if any(part in skip_dirs for part in Path(rel).parts):
            continue
        changed.add(rel)
    return sorted(changed)


def discover_source_roots_for_imports(root: Path, cfg: ProjectConfig) -> List[str]:
    """Return non-package container directories (such as `src`) to add to module resolution & `sys.path`."""
    roots: List[str] = []
    for raw_dir in (*cfg.rule0.strict_src_dirs, *cfg.rule0.scan_dirs):
        norm = _normalize_rel(raw_dir)
        if not norm or norm == ".":
            continue
        cand = root / norm
        if not cand.is_dir():
            continue
        # Case 1: `strict_src_dirs=["src"]` where `src/` has no `__init__.py`
        if not (cand / "__init__.py").is_file():
            if norm not in roots:
                roots.append(norm)
            continue
        # Case 2: `strict_src_dirs=["src/mypkg"]` where `src/` is the non-package container parent
        parent = cand.parent
        if parent != root and parent.is_relative_to(root) and not (parent / "__init__.py").is_file():
            parent_rel = parent.relative_to(root).as_posix()
            if parent_rel not in roots:
                roots.append(parent_rel)
    return roots


def _walk_python_files(root: Path, dirs: Sequence[str], skip_dirs: Set[str]) -> List[str]:
    found: Set[str] = set()
    for raw_d in dirs:
        p = Path(raw_d)
        base = p.resolve() if p.is_absolute() else (root / p).resolve()
        if not base.exists() or not base.is_relative_to(root):
            continue
        if base.is_file() and base.suffix == ".py" and not base.is_symlink():
            found.add(base.relative_to(root).as_posix())
            continue
        if not base.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            cur = Path(dirpath)
            dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs and not (cur / d).is_symlink())
            for fn in sorted(filenames):
                if fn.endswith(".py"):
                    fp = cur / fn
                    if not fp.is_symlink():
                        found.add(fp.relative_to(root).as_posix())
    return sorted(found)


def _resolve_relative_import(file_rel: str, level: int, module: Optional[str]) -> str:
    parts = file_rel.split("/")
    pkg_parts = parts[:-1]
    if level > 1:
        trim = level - 1
        pkg_parts = pkg_parts[:-trim] if trim <= len(pkg_parts) else []
    if module:
        return ".".join([*pkg_parts, module]) if pkg_parts else module
    return ".".join(pkg_parts)


def _extract_local_imports(
    root: Path,
    file_rel: str,
    known_py_files: Set[str],
    source_roots: Sequence[str],
) -> Tuple[Set[str], bool, bool]:
    """Return `(imported_repo_relpaths, has_dynamic_import, had_parse_error)`."""
    fp = root / file_rel
    try:
        source = fp.read_text(encoding="utf-8-sig")
        tree = ast.parse(source, filename=file_rel)
    except (OSError, UnicodeDecodeError, SyntaxError):
        return set(), False, True

    raw_modules: List[Tuple[str, bool]] = []
    has_dynamic_import = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                raw_modules.append((alias.name, False))
        elif isinstance(node, ast.ImportFrom):
            lvl = int(getattr(node, "level", 0) or 0)
            if lvl > 0:
                base_mod = _resolve_relative_import(file_rel, lvl, node.module)
                if base_mod:
                    raw_modules.append((base_mod, True))
                    for alias in node.names:
                        if alias.name != "*":
                            raw_modules.append((f"{base_mod}.{alias.name}", True))
            elif node.module:
                raw_modules.append((node.module, False))
                for alias in node.names:
                    if alias.name != "*":
                        raw_modules.append((f"{node.module}.{alias.name}", False))
        elif isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Name) and fn.id == "__import__":
                has_dynamic_import = True
            elif isinstance(fn, ast.Attribute) and fn.attr in ("import_module", "spec_from_file_location"):
                # Dynamic string path references (e.g. scripts/rule0_self_checks.py) — check string literals inside the file!
                for lit in ast.walk(tree):
                    if isinstance(lit, ast.Constant) and isinstance(lit.value, str) and lit.value.endswith(".py"):
                        norm_lit = _normalize_rel(lit.value)
                        if norm_lit in known_py_files:
                            raw_modules.append((norm_lit[:-3].replace("/", "."), True))
                        else:
                            for cand_py in known_py_files:
                                if cand_py.endswith("/" + norm_lit) or Path(cand_py).name == norm_lit:
                                    raw_modules.append((cand_py[:-3].replace("/", "."), True))

    deps: Set[str] = set()
    for mod_name, is_rel in raw_modules:
        parts = [p for p in mod_name.split(".") if p]
        if not parts:
            continue
        if not is_rel and parts[0] in sys.stdlib_module_names and f"{parts[0]}.py" not in known_py_files:
            continue
        # Walk all module prefixes (`a.b.c` -> `a.b.c`, `a.b`, `a`) so both target modules
        # AND every ancestor package `__init__.py` executed during import are recorded!
        matched_target = False
        for end_idx in range(len(parts), 0, -1):
            joined = "/".join(parts[:end_idx])
            if not matched_target:
                cands = [f"{joined}.py", f"{joined}/__init__.py"]
                if not is_rel:
                    for sr in source_roots:
                        cands.append(f"{sr}/{joined}.py")
                        cands.append(f"{sr}/{joined}/__init__.py")
                for cand in cands:
                    if cand in known_py_files and cand != file_rel:
                        deps.add(cand)
                        matched_target = True
            else:
                init_cands = [f"{joined}/__init__.py"]
                if not is_rel:
                    for sr in source_roots:
                        init_cands.append(f"{sr}/{joined}/__init__.py")
                for icand in init_cands:
                    if icand in known_py_files and icand != file_rel:
                        deps.add(icand)

    return deps, has_dynamic_import, False


def select_affected_test_files(
    repo_root: Path,
    *,
    base_ref: str,
    test_dirs: Optional[Sequence[str]] = None,
    pattern: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Select `test_*.py` files transitively impacted by `<merge_base>..working_tree` changes."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_test_dirs = tuple(test_dirs) if test_dirs is not None else cfg.test_audit.test_dirs
    eff_pattern = pattern if pattern is not None else cfg.test_audit.unittest_pattern
    skip_dirs = set(cfg.rule0.skip_dirs)

    resolved_ref, merge_base = _resolve_merge_base(root, base_ref)
    changed_files = _collect_changed_relpaths(root, merge_base, skip_dirs)

    all_test_py = _walk_python_files(root, eff_test_dirs, skip_dirs)
    discovered_tests = sorted(rel for rel in all_test_py if fnmatch.fnmatch(Path(rel).name, eff_pattern))
    discovered_test_set = set(discovered_tests)
    non_test_helpers_in_test_dirs = set(all_test_py) - discovered_test_set

    # Fail-closed full-suite fallback when shared config or shared test helpers/fixtures changed
    for ch in changed_files:
        base_name = Path(ch).name
        if base_name in _FULL_SUITE_FALLBACK_BASENAMES or ch in (".agents/rule0.json", ".rule0.json"):
            return {
                "ok": True,
                "base_ref": resolved_ref,
                "merge_base": merge_base,
                "changed_files": changed_files,
                "selected_test_files": discovered_tests,
                "total_test_files": len(discovered_tests),
                "fallback_full_suite": True,
                "fallback_reason": f"shared configuration or fixture changed ({ch})",
            }
        if ch in non_test_helpers_in_test_dirs:
            return {
                "ok": True,
                "base_ref": resolved_ref,
                "merge_base": merge_base,
                "changed_files": changed_files,
                "selected_test_files": discovered_tests,
                "total_test_files": len(discovered_tests),
                "fallback_full_suite": True,
                "fallback_reason": f"shared test helper module changed ({ch})",
            }

    disk_code_py = set(
        _walk_python_files(root, (*cfg.rule0.strict_src_dirs, *cfg.rule0.scan_dirs, *eff_test_dirs), skip_dirs)
    )
    # Include deleted/renamed `.py` paths from `changed_files` so imports pointing to removed/renamed modules match!
    known_py_universe = disk_code_py | {ch for ch in changed_files if ch.endswith(".py")}
    source_roots = discover_source_roots_for_imports(root, cfg)

    reverse_deps: Dict[str, Set[str]] = {}
    hazard_tests: Set[str] = set()
    dynamic_non_test_modules: Set[str] = set()
    for py_rel in sorted(disk_code_py):
        deps, has_dyn, had_parse_err = _extract_local_imports(root, py_rel, known_py_universe, source_roots)
        if py_rel in discovered_test_set and (had_parse_err or has_dyn):
            hazard_tests.add(py_rel)
        elif has_dyn:
            dynamic_non_test_modules.add(py_rel)
        for dep in deps:
            reverse_deps.setdefault(dep, set()).add(py_rel)

    any_py_changed = any(ch.endswith(".py") for ch in changed_files)
    seeds: Set[str] = set(hazard_tests)
    if any_py_changed:
        seeds.update(dynamic_non_test_modules)
    for ch in changed_files:
        if ch in discovered_test_set and (root / ch).is_file():
            seeds.add(ch)
        elif ch.endswith(".py"):
            seeds.add(ch)

    visited: Set[str] = set(seeds)
    queue: deque[str] = deque(seeds)
    while queue:
        cur = queue.popleft()
        for importer in reverse_deps.get(cur, ()):
            if importer not in visited:
                visited.add(importer)
                queue.append(importer)

    selected = sorted(rel for rel in discovered_tests if rel in visited)
    return {
        "ok": True,
        "base_ref": resolved_ref,
        "merge_base": merge_base,
        "changed_files": changed_files,
        "selected_test_files": selected,
        "total_test_files": len(discovered_tests),
        "fallback_full_suite": False,
        "fallback_reason": None,
    }


def determine_active_git_branch(repo_root: Path) -> str:
    """Return current short branch name (or empty string on detached HEAD / non-Git)."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "symbolic-ref", "--quiet", "--short", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5.0,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return proc.stdout.strip() if proc.returncode == 0 else ""


def is_default_or_integration_branch(branch: str, cfg: ProjectConfig) -> bool:
    """Return True when `branch` is detached (`''`) or a protected default/integration branch."""
    if not branch:
        # Fail-closed on detached HEAD (CI `actions/checkout`, tag checkouts, bisect): treat as authoritative.
        return True
    protected: Set[str] = {"main", "master"}
    for raw_b in (
        cfg.worktree.default_branch or "",
        cfg.train.base_branch,
        cfg.queue.integration_branch,
        *cfg.worktree.protected_branches,
    ):
        clean = str(raw_b or "").strip().removeprefix("refs/remotes/").removeprefix("origin/").removeprefix("refs/heads/").strip()
        if clean:
            protected.add(clean)
    return branch in protected


def is_worker_feature_branch(repo_root: Path, cfg: ProjectConfig) -> bool:
    """Return True strictly when checked out on an explicit named non-default, non-integration branch."""
    active = determine_active_git_branch(repo_root)
    if not active:
        return False
    return not is_default_or_integration_branch(active, cfg)
