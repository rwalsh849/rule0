"""Pure-stdlib Python AST reverse-import & non-Python asset reverse-reference test selection (`DEC-017`, `#345`).

Maps changed Python source/test files against `tests/test_*.py` transitive AST imports
(supporting both repo-root packages and PEP 517 `src/<pkg>` layouts), maps changed
non-Python config/infra/spec assets (`.conf`, `.json`, `.yaml`, `.toml`, `.service`,
etc.) against path/literal references inside `tests/**/*.py` (requiring parent-directory
context for generic basenames), and fails closed to the full discovered test suite
whenever shared configuration or shared test-fixture helpers change.
"""

from __future__ import annotations

import ast
from collections import deque
import fnmatch
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from rule0._guard_advise import is_link_or_junction, resolve_git_dir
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

_ASSET_INDEX_CACHE_VERSION = 1
_ASSET_INDEX_CACHE_FILENAME = "rule0_test_asset_index.json"

NON_PYTHON_ASSET_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".conf",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".service",
        ".timer",
        ".sh",
        ".mjs",
        ".js",
        ".ts",
        ".html",
        ".css",
        ".cfg",
        ".ini",
        ".env",
        ".sql",
        ".xml",
        ".md",
        ".txt",
        ".nginx",
        ".hcl",
        ".tf",
    }
)

_NON_PYTHON_EXTENSIONLESS_NAMES: frozenset[str] = frozenset({"makefile", "dockerfile", ".env"})

GENERIC_ASSET_BASENAMES: frozenset[str] = frozenset(
    {
        "readme.md",
        "changelog.md",
        "license",
        "license.md",
        "package.json",
        "package-lock.json",
        "tsconfig.json",
        "config.json",
        "config.yaml",
        "config.yml",
        "config.toml",
        "settings.json",
        "settings.yaml",
        "settings.yml",
        "settings.toml",
        "index.json",
        "index.js",
        "index.mjs",
        "index.ts",
        "index.html",
        "styles.css",
        "style.css",
        "main.css",
        "app.css",
        "main.js",
        "main.ts",
        "manifest.json",
        "schema.json",
        "docker-compose.yml",
        "docker-compose.yaml",
        "makefile",
        "dockerfile",
        "default.conf",
        "nginx.conf",
        ".env",
        ".env.example",
        "values.yaml",
        "values.yml",
        "chart.yaml",
        "metadata.json",
        "data.json",
        "fixture.json",
        "sample.json",
        "test.json",
    }
)

_ROOT_ANCHOR_IDENTIFIERS: frozenset[str] = frozenset(
    {"REPO_ROOT", "PROJECT_ROOT", "ROOT_DIR", "BASE_DIR", "WORKSPACE_ROOT", "REPO_DIR"}
)
_PATH_CALL_NAMES: frozenset[str] = frozenset(
    {"Path", "PurePath", "PurePosixPath", "PureWindowsPath", "join", "joinpath"}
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


def _is_non_python_asset_relpath(relpath: str) -> bool:
    """Return True when `relpath` is a trackable non-Python config/infra/spec asset."""
    clean = _normalize_rel(relpath)
    if not clean or clean.endswith(".py"):
        return False
    p = Path(clean)
    return p.suffix.lower() in NON_PYTHON_ASSET_EXTENSIONS or p.name.lower() in _NON_PYTHON_EXTENSIONLESS_NAMES


def _split_literal_path_segments(raw: str) -> Tuple[str, ...]:
    s = str(raw or "").strip().replace("\\", "/")
    if not s or "\n" in s or "\r" in s or len(s) > 240:
        return ()
    while s.startswith("./"):
        s = s[2:]
    s = s.strip("/")
    if not s:
        return ()
    parts: List[str] = []
    for seg in s.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            parts.clear()
            continue
        parts.append(seg)
    return tuple(parts)


def _looks_like_asset_filename(token: str) -> bool:
    if not token or "/" in token or "\\" in token or any(ch.isspace() for ch in token) or len(token) > 128:
        return False
    low = token.lower()
    if low in _NON_PYTHON_EXTENSIONLESS_NAMES:
        return True
    suffix = Path(low).suffix
    return bool(suffix and suffix in NON_PYTHON_ASSET_EXTENSIONS)


def _expr_has_file_anchor(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id == "__file__":
            return True
    return False


def _collect_docstring_node_ids(tree: ast.AST) -> Set[int]:
    doc_ids: Set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
            first = node.body[0]
            if (
                isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)
            ):
                doc_ids.add(id(first.value))
    return doc_ids


def _resolve_path_expr(
    node: ast.AST,
    var_paths: Dict[str, Tuple[Tuple[str, ...], bool]],
) -> Tuple[Tuple[str, ...], bool]:
    """Return `(path_segments, is_root_anchored)` extracted from a Path `/` or `join()` AST expression."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return _split_literal_path_segments(node.value), False
    if isinstance(node, ast.Name):
        if node.id in var_paths:
            return var_paths[node.id]
        if node.id in _ROOT_ANCHOR_IDENTIFIERS:
            return (), True
        return (), False
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        left_segs, left_root = _resolve_path_expr(node.left, var_paths)
        if not left_segs and not left_root and _expr_has_file_anchor(node.left):
            left_root = True
        right_segs, _ = _resolve_path_expr(node.right, var_paths)
        if not right_segs:
            return (), False
        return (*left_segs, *right_segs), left_root
    if isinstance(node, ast.Call):
        fn = node.func
        fn_name = fn.id if isinstance(fn, ast.Name) else (fn.attr if isinstance(fn, ast.Attribute) else "")
        if fn_name not in _PATH_CALL_NAMES:
            return (), False
        prefix_segs: Tuple[str, ...] = ()
        is_root = False
        if isinstance(fn, ast.Attribute) and fn.attr == "joinpath":
            prefix_segs, is_root = _resolve_path_expr(fn.value, var_paths)
            if not prefix_segs and not is_root and _expr_has_file_anchor(fn.value):
                is_root = True
        collected: List[str] = list(prefix_segs)
        for idx, arg in enumerate(node.args):
            a_segs, a_root = _resolve_path_expr(arg, var_paths)
            if idx == 0 and not collected and (a_root or _expr_has_file_anchor(arg)):
                is_root = True
            if a_segs:
                collected.extend(a_segs)
            elif idx > 0:
                # Non-literal dynamic segment breaks contiguous suffix chain.
                collected.clear()
                is_root = False
        return tuple(collected), is_root
    return (), False


def _extract_test_asset_refs(root: Path, file_rel: str) -> Dict[str, List[Any]]:
    """Extract normalized path chains, distinctive bare filenames, and root-anchored singles from a test file."""
    fp = root / file_rel
    try:
        source = fp.read_text(encoding="utf-8-sig")
        tree = ast.parse(source, filename=file_rel)
    except (OSError, UnicodeDecodeError, SyntaxError):
        return {"chains": [], "bare": [], "root_singles": []}

    doc_ids = _collect_docstring_node_ids(tree)
    var_paths: Dict[str, Tuple[Tuple[str, ...], bool]] = {}

    # Single-pass binding capture for module/local Path constants (e.g. `NGINX_DIR = REPO_ROOT / "deploy" / "nginx"`).
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            segs, is_root = _resolve_path_expr(node.value, var_paths)
            if segs or is_root:
                var_paths[node.targets[0].id] = (segs, is_root)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            segs, is_root = _resolve_path_expr(node.value, var_paths)
            if segs or is_root:
                var_paths[node.target.id] = (segs, is_root)

    chains: Set[Tuple[str, ...]] = set()
    bare: Set[str] = set()
    root_singles: Set[str] = set()

    def _record_segs(segs: Tuple[str, ...], is_root: bool) -> None:
        if not segs:
            return
        last = segs[-1]
        if len(segs) >= 2 and _looks_like_asset_filename(last):
            chains.add(segs)
        elif len(segs) == 1 and _looks_like_asset_filename(last):
            bare.add(last)
            if is_root:
                root_singles.add(last)

    for node in ast.walk(tree):
        if isinstance(node, (ast.BinOp, ast.Call)):
            segs, is_root = _resolve_path_expr(node, var_paths)
            _record_segs(segs, is_root)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in doc_ids:
            val = node.value
            if "\n" in val or "\r" in val or len(val) > 240:
                continue
            if "/" in val or "\\" in val:
                segs = _split_literal_path_segments(val)
                if len(segs) >= 2 and _looks_like_asset_filename(segs[-1]):
                    chains.add(segs)
            else:
                tok = val.strip()
                if _looks_like_asset_filename(tok):
                    bare.add(tok)

    return {
        "chains": sorted(list(c) for c in chains),
        "bare": sorted(bare),
        "root_singles": sorted(root_singles),
    }


def _load_asset_index_cache(root: Path) -> Tuple[Optional[Path], Dict[str, Any]]:
    git_dir = resolve_git_dir(root)
    if git_dir is None:
        return None, {}
    cache_path = git_dir / _ASSET_INDEX_CACHE_FILENAME
    if is_link_or_junction(cache_path) or not cache_path.is_file():
        return cache_path, {}
    try:
        doc = json.loads(cache_path.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and doc.get("version") == _ASSET_INDEX_CACHE_VERSION and isinstance(doc.get("files"), dict):
            return cache_path, dict(doc["files"])
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"WARNING: ignoring unreadable/corrupt test asset cache {cache_path}: {exc}\n")
        return cache_path, {}
    return cache_path, {}


def _save_asset_index_cache(cache_path: Optional[Path], files_map: Dict[str, Any]) -> None:
    if cache_path is None or is_link_or_junction(cache_path):
        return
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = cache_path.with_name(f"{cache_path.name}.tmp.{os.getpid()}")
        payload = {"version": _ASSET_INDEX_CACHE_VERSION, "files": files_map}
        tmp_path.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
        os.replace(tmp_path, cache_path)
    except OSError:
        pass


def _test_refs_match_asset(refs: Dict[str, List[Any]], asset_rel: str) -> bool:
    asset_parts = tuple(p for p in _normalize_rel(asset_rel).split("/") if p)
    if not asset_parts:
        return False
    basename = asset_parts[-1]
    is_generic = basename.lower() in GENERIC_ASSET_BASENAMES

    for raw_chain in refs.get("chains") or ():
        chain = tuple(str(p) for p in raw_chain)
        if len(chain) < 2:
            continue
        if len(chain) <= len(asset_parts) and asset_parts[-len(chain):] == chain:
            return True
        if len(asset_parts) >= 2 and len(chain) > len(asset_parts) and chain[-len(asset_parts):] == asset_parts:
            return True

    if not is_generic:
        if basename in (refs.get("bare") or ()):
            return True
    elif len(asset_parts) == 1:
        if basename in (refs.get("root_singles") or ()):
            return True
    return False


def _select_tests_referencing_assets(
    root: Path,
    discovered_tests: Sequence[str],
    changed_assets: Sequence[str],
) -> Dict[str, List[str]]:
    """Return `{test_relpath: ['asset_path_ref:<asset_rel>', ...]}` for tests referencing changed assets."""
    if not discovered_tests or not changed_assets:
        return {}
    cache_path, cached_files = _load_asset_index_cache(root)
    new_cache_files: Dict[str, Any] = {}
    cache_dirty = False
    matches: Dict[str, List[str]] = {}

    for tf_rel in discovered_tests:
        fp = root / tf_rel
        try:
            st = fp.stat()
            sig = [int(st.st_mtime_ns), int(st.st_size)]
        except OSError:
            continue
        cached_entry = cached_files.get(tf_rel)
        if isinstance(cached_entry, dict) and cached_entry.get("sig") == sig and isinstance(cached_entry.get("refs"), dict):
            refs = cached_entry["refs"]
        else:
            refs = _extract_test_asset_refs(root, tf_rel)
            cache_dirty = True
        new_cache_files[tf_rel] = {"sig": sig, "refs": refs}
        for asset_rel in changed_assets:
            if _test_refs_match_asset(refs, asset_rel):
                matches.setdefault(tf_rel, []).append(f"asset_path_ref:{asset_rel}")

    if cache_dirty or set(new_cache_files.keys()) != set(cached_files.keys()):
        _save_asset_index_cache(cache_path, new_cache_files)
    return {tf: sorted(set(reasons)) for tf, reasons in matches.items()}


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
            fb_reason = f"shared configuration or fixture changed ({ch})"
            return {
                "ok": True,
                "base_ref": resolved_ref,
                "merge_base": merge_base,
                "changed_files": changed_files,
                "selected_test_files": discovered_tests,
                "selection_reasons": {tf: [f"fallback_full_suite:{ch}"] for tf in discovered_tests},
                "total_test_files": len(discovered_tests),
                "fallback_full_suite": True,
                "fallback_reason": fb_reason,
            }
        if ch in non_test_helpers_in_test_dirs:
            fb_reason = f"shared test helper module changed ({ch})"
            return {
                "ok": True,
                "base_ref": resolved_ref,
                "merge_base": merge_base,
                "changed_files": changed_files,
                "selected_test_files": discovered_tests,
                "selection_reasons": {tf: [f"fallback_full_suite:{ch}"] for tf in discovered_tests},
                "total_test_files": len(discovered_tests),
                "fallback_full_suite": True,
                "fallback_reason": fb_reason,
            }

    disk_code_py = set(
        _walk_python_files(root, (*cfg.rule0.strict_src_dirs, *cfg.rule0.scan_dirs, *eff_test_dirs), skip_dirs)
    )
    # Include deleted/renamed `.py` paths from `changed_files` so imports pointing to removed/renamed modules match!
    known_py_universe = disk_code_py | {ch for ch in changed_files if ch.endswith(".py")}
    source_roots = discover_source_roots_for_imports(root, cfg)

    reverse_deps: Dict[str, Set[str]] = {}
    hazard_test_reasons: Dict[str, Set[str]] = {}
    dynamic_non_test_modules: Set[str] = set()
    for py_rel in sorted(disk_code_py):
        deps, has_dyn, had_parse_err = _extract_local_imports(root, py_rel, known_py_universe, source_roots)
        if py_rel in discovered_test_set and (had_parse_err or has_dyn):
            if had_parse_err:
                hazard_test_reasons.setdefault(py_rel, set()).add("parse_error_guard")
            if has_dyn:
                hazard_test_reasons.setdefault(py_rel, set()).add("dynamic_import_guard")
        elif has_dyn:
            dynamic_non_test_modules.add(py_rel)
        for dep in deps:
            reverse_deps.setdefault(dep, set()).add(py_rel)

    any_py_changed = any(ch.endswith(".py") for ch in changed_files)
    seed_reasons: Dict[str, Set[str]] = {}
    for h_tf, h_rs in hazard_test_reasons.items():
        seed_reasons.setdefault(h_tf, set()).update(h_rs)
    if any_py_changed:
        for dyn_mod in dynamic_non_test_modules:
            seed_reasons.setdefault(dyn_mod, set()).add(f"dynamic_import:{dyn_mod}")
    for ch in changed_files:
        if ch in discovered_test_set and (root / ch).is_file():
            seed_reasons.setdefault(ch, set()).add(f"direct_test_change:{ch}")
        elif ch.endswith(".py"):
            seed_reasons.setdefault(ch, set()).add(f"python_import:{ch}")

    node_reasons: Dict[str, Set[str]] = {k: set(v) for k, v in seed_reasons.items()}
    queue: deque[str] = deque(sorted(seed_reasons.keys()))
    while queue:
        cur = queue.popleft()
        cur_rs = node_reasons.get(cur, set())
        for importer in reverse_deps.get(cur, ()):
            existing = node_reasons.setdefault(importer, set())
            before = len(existing)
            existing.update(cur_rs)
            if len(existing) > before:
                queue.append(importer)

    changed_assets = [ch for ch in changed_files if _is_non_python_asset_relpath(ch)]
    asset_matches = _select_tests_referencing_assets(root, discovered_tests, changed_assets)
    for tf_rel, a_reasons in asset_matches.items():
        node_reasons.setdefault(tf_rel, set()).update(a_reasons)

    selected = sorted(rel for rel in discovered_tests if rel in node_reasons)
    selection_reasons = {rel: sorted(node_reasons[rel]) for rel in selected}
    return {
        "ok": True,
        "base_ref": resolved_ref,
        "merge_base": merge_base,
        "changed_files": changed_files,
        "selected_test_files": selected,
        "selection_reasons": selection_reasons,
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
