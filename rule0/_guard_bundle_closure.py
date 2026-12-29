"""Pure-stdlib opt-in tarball bundle & Python wheel package import-closure guards (`#364`).

Catches two classes of packaging-time `ModuleNotFoundError` bugs locally before deploy/publish:
  1. `rule0.bundle_manifests`: declarative curated deploy/worker/Lambda tarball manifests
     (supporting static AST extraction of `rel/path.py:SYMBOL` string tuples/lists with zero
     arbitrary code execution, `include_globs`/`exclude_globs`, and `empty_inits`). Verifies
     zero `files`/`empty_inits` overlap, file existence, and 100% transitive top-level in-repo
     import closure (including relative imports, `from pkg import submod`, and parent `__init__.py`).
  2. `rule0.check_package_import_closure`: parses root `pyproject.toml` via stdlib `tomllib`
     (`setuptools`, `hatchling`, `poetry`, or standard `src/`/flat layout) and fails closed if any
     packaged `.py` module has an unguarded top-level import of an unpackaged in-repo module
     (e.g. `scripts.*`, `tools.*`, `tests.*`, or an omitted sibling package) or misses a parent
     `__init__.py`.

Zero third-party dependencies (Python >= 3.12 stdlib only). Zero consumer-repo hardcoding.
"""

from __future__ import annotations

import ast
import fnmatch
from pathlib import Path
import sys
import tomllib
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from rule0._config_models import BundleManifestConfig
from rule0._guard_ast import has_rule0_ok

_DEFAULT_UNPACKAGED_FALLBACK_DIRS: frozenset[str] = frozenset(
    {"tests", "test", "scripts", "tools", "docs", "benchmarks", "examples", "build", "dist"}
)
_STDLIB_MODULES: frozenset[str] = frozenset(getattr(sys, "stdlib_module_names", ()))


def _norm_rel(raw: str) -> str:
    norm = raw.strip().replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _confine_rel_path(root: Path, rel: str) -> Optional[Path]:
    clean = _norm_rel(rel)
    if not clean or clean.startswith("..") or "/../" in f"/{clean}/":
        return None
    cand = root / clean
    try:
        resolved = cand.resolve()
        resolved.relative_to(root)
    except (OSError, ValueError):
        return None
    return resolved


def _resolve_static_str_expr(
    expr: ast.AST,
    env: Dict[str, ast.AST],
    *,
    visiting: Set[str],
) -> Optional[List[str]]:
    """Statically evaluate a Python AST expression to a list of strings without executing code."""
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return [expr.value]
    if isinstance(expr, ast.Name):
        if expr.id in visiting or expr.id not in env:
            return None
        visiting.add(expr.id)
        try:
            return _resolve_static_str_expr(env[expr.id], env, visiting=visiting)
        finally:
            visiting.discard(expr.id)
    if isinstance(expr, (ast.Tuple, ast.List, ast.Set)):
        out: List[str] = []
        for elt in expr.elts:
            if isinstance(elt, ast.Starred):
                sub = _resolve_static_str_expr(elt.value, env, visiting=visiting)
                if sub is None:
                    return None
                out.extend(sub)
            elif isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                out.append(elt.value)
            else:
                return None
        return out
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Name)
        and expr.func.id in {"tuple", "list", "set", "frozenset"}
        and len(expr.args) == 1
        and not expr.keywords
    ):
        return _resolve_static_str_expr(expr.args[0], env, visiting=visiting)
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.BitOr)):
        left = _resolve_static_str_expr(expr.left, env, visiting=visiting)
        right = _resolve_static_str_expr(expr.right, env, visiting=visiting)
        if left is None or right is None:
            return None
        return left + right
    return None


def _extract_symbol_str_paths(
    root: Path,
    manifest_name: str,
    field_label: str,
    symbol_spec: str,
) -> Tuple[List[str], List[str]]:
    """Extract a static string sequence from `'rel/path.py:SYMBOL_NAME'` via AST (fail-closed)."""
    if ":" not in symbol_spec:
        return [], [
            f"[BundleManifestSymbol] bundle={manifest_name!r} {field_label}={symbol_spec!r} "
            "must use 'rel/path.py:SYMBOL_NAME' format"
        ]
    rel_part, sym_name = symbol_spec.rsplit(":", 1)
    rel_clean = _norm_rel(rel_part)
    sym_clean = sym_name.strip()
    if not rel_clean or not sym_clean or not sym_clean.isidentifier():
        return [], [
            f"[BundleManifestSymbol] bundle={manifest_name!r} {field_label}={symbol_spec!r} "
            "has invalid file path or Python identifier"
        ]
    resolved = _confine_rel_path(root, rel_clean)
    if resolved is None or not resolved.is_file():
        return [], [
            f"[BundleManifestSymbol] bundle={manifest_name!r} {field_label} target file not found "
            f"or escapes repo root: {rel_clean!r}"
        ]
    try:
        src = resolved.read_text(encoding="utf-8-sig")
        tree = ast.parse(src, filename=rel_clean)
    except (OSError, UnicodeDecodeError, SyntaxError) as exc:
        return [], [
            f"[BundleManifestSymbol] bundle={manifest_name!r} failed parsing {rel_clean}: {exc}"
        ]

    env: Dict[str, ast.AST] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and stmt.value is not None:
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Name):
                    env[tgt.id] = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            env[stmt.target.id] = stmt.value

    if sym_clean not in env:
        return [], [
            f"[BundleManifestSymbol] bundle={manifest_name!r} symbol {sym_clean!r} not found at "
            f"module top level in {rel_clean}"
        ]

    resolved_items = _resolve_static_str_expr(env[sym_clean], env, visiting={sym_clean})
    if resolved_items is None:
        return [], [
            f"[BundleManifestSymbol] bundle={manifest_name!r} symbol {rel_clean}:{sym_clean} "
            "must evaluate statically to a sequence/set of string literals"
        ]
    return [_norm_rel(item) for item in resolved_items if _norm_rel(item)], []


def _resolve_module_to_rel(
    mod_name: str,
    repo_root: Path,
    import_roots: Sequence[Path],
    *,
    allow_stdlib_name: bool = False,
) -> Optional[Tuple[str, Path]]:
    """Resolve an importable module name to `(repo_rel_posix, matched_import_root)` if it exists in-repo."""
    parts = [p for p in mod_name.split(".") if p]
    if not parts:
        return None
    if not allow_stdlib_name and parts[0] in _STDLIB_MODULES:
        return None
    for base in import_roots:
        cand_py = base.joinpath(*parts).with_suffix(".py")
        if cand_py.is_file():
            try:
                rel = cand_py.resolve().relative_to(repo_root).as_posix()
                return (rel, base)
            except ValueError:
                continue
        cand_pkg = base.joinpath(*parts, "__init__.py")
        if cand_pkg.is_file():
            try:
                rel = cand_pkg.resolve().relative_to(repo_root).as_posix()
                return (rel, base)
            except ValueError:
                continue
    return None


def _resolve_relative_module(importer_rel_under_root: str, level: int, module: Optional[str]) -> Optional[str]:
    parts = importer_rel_under_root.removesuffix(".py").split("/")
    pkg_parts = parts[:-1]
    if level < 1 or level > len(pkg_parts):
        return None
    base = pkg_parts[: len(pkg_parts) - (level - 1)]
    if module:
        base.extend(module.split("."))
    return ".".join(base) if base else None


def _parent_package_inits(target_rel: str, repo_root: Path, matched_root: Path) -> List[str]:
    """Return repo-relative `__init__.py` paths for every parent package between `matched_root` and `target_rel`."""
    try:
        rel_under_base = (repo_root / target_rel).resolve().relative_to(matched_root.resolve()).as_posix()
    except ValueError:
        rel_under_base = target_rel
    base_prefix = ""
    try:
        bp = matched_root.resolve().relative_to(repo_root.resolve()).as_posix()
        if bp and bp != ".":
            base_prefix = bp.rstrip("/") + "/"
    except ValueError:
        base_prefix = ""

    parts = rel_under_base.split("/")
    inits: List[str] = []
    for idx in range(1, len(parts)):
        inits.append(base_prefix + "/".join(parts[:idx]) + "/__init__.py")
    return inits


def _importer_rel_under_best_root(py_path: Path, repo_root: Path, import_roots: Sequence[Path]) -> str:
    resolved = py_path.resolve()
    for base in import_roots:
        try:
            b_res = base.resolve()
            if b_res != repo_root:
                return resolved.relative_to(b_res).as_posix()
        except ValueError:
            continue
    return resolved.relative_to(repo_root).as_posix()


def _collect_top_level_import_targets(
    py_path: Path,
    rel_posix: str,
    repo_root: Path,
    import_roots: Sequence[Path],
) -> Tuple[List[Tuple[int, str, str, Path]], Optional[str]]:
    """Return `([(lineno, mod_name, target_rel, matched_root), ...], parse_error)` for module-scope imports."""
    try:
        text = py_path.read_text(encoding="utf-8-sig")
        lines = text.splitlines()
        tree = ast.parse(text, filename=rel_posix)
    except (OSError, UnicodeDecodeError, SyntaxError) as exc:
        return [], f"Failed parsing {rel_posix}: {exc}"

    rel_under_root = _importer_rel_under_best_root(py_path, repo_root, import_roots)
    findings: List[Tuple[int, str, str, Path]] = []

    def _is_type_checking_if(node: ast.If) -> bool:
        test = node.test
        return (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or (
            isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"
        )

    def _is_main_guard(node: ast.If) -> bool:
        test = node.test
        if (
            isinstance(test, ast.Compare)
            and len(test.ops) == 1
            and isinstance(test.ops[0], ast.Eq)
            and len(test.comparators) == 1
        ):
            left, right = test.left, test.comparators[0]
            return (
                isinstance(left, ast.Name)
                and left.id == "__name__"
                and isinstance(right, ast.Constant)
                and right.value == "__main__"
            )
        return False

    def _walk(stmts: List[ast.stmt], *, in_try_import: bool = False) -> None:
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(stmt, ast.If):
                if _is_type_checking_if(stmt) or _is_main_guard(stmt):
                    _walk(stmt.orelse, in_try_import=in_try_import)
                    continue
                _walk(stmt.body, in_try_import=in_try_import)
                _walk(stmt.orelse, in_try_import=in_try_import)
                continue
            if isinstance(stmt, ast.Try) or (hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar)):
                catches_import = any(
                    h.type is None
                    or any(tok in ast.unparse(h.type) for tok in ("ImportError", "ModuleNotFoundError"))
                    for h in stmt.handlers
                )
                _walk(stmt.body, in_try_import=in_try_import or catches_import)
                for h in stmt.handlers:
                    _walk(h.body, in_try_import=in_try_import)
                _walk(stmt.orelse, in_try_import=in_try_import)
                _walk(stmt.finalbody, in_try_import=in_try_import)
                continue
            if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith)):
                _walk(stmt.body, in_try_import=in_try_import)
                if hasattr(stmt, "orelse"):
                    _walk(stmt.orelse, in_try_import=in_try_import)
                continue
            if in_try_import or has_rule0_ok(lines, stmt.lineno):
                continue

            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    hit = _resolve_module_to_rel(alias.name, repo_root, import_roots)
                    if hit is not None:
                        findings.append((stmt.lineno, alias.name, hit[0], hit[1]))
            elif isinstance(stmt, ast.ImportFrom):
                is_rel = stmt.level > 0
                base_mod = (
                    _resolve_relative_module(rel_under_root, stmt.level, stmt.module)
                    if is_rel
                    else stmt.module
                )
                if not base_mod:
                    continue
                hit = _resolve_module_to_rel(
                    base_mod,
                    repo_root,
                    import_roots,
                    allow_stdlib_name=is_rel,
                )
                if hit is not None:
                    findings.append((stmt.lineno, base_mod, hit[0], hit[1]))
                for alias in stmt.names:
                    if alias.name == "*":
                        continue
                    sub_mod = f"{base_mod}.{alias.name}"
                    sub_hit = _resolve_module_to_rel(
                        sub_mod,
                        repo_root,
                        import_roots,
                        allow_stdlib_name=is_rel,
                    )
                    if sub_hit is not None:
                        findings.append((stmt.lineno, sub_mod, sub_hit[0], sub_hit[1]))

    _walk(tree.body)
    return findings, None


def _matches_any_glob(rel_posix: str, patterns: Sequence[str]) -> bool:
    for pat in patterns:
        clean = _norm_rel(pat)
        if not clean:
            continue
        if fnmatch.fnmatch(rel_posix, clean):
            return True
    return False


def _expand_manifest_globs(
    root: Path,
    include_globs: Sequence[str],
    exclude_globs: Sequence[str],
    skip_dirs: Set[str],
) -> Set[str]:
    matched: Set[str] = set()
    if not include_globs:
        return matched
    for pat in include_globs:
        clean = _norm_rel(pat)
        if not clean:
            continue
        for p in root.glob(clean):
            if not p.is_file():
                continue
            try:
                resolved = p.resolve()
                rel = resolved.relative_to(root).as_posix()
            except (OSError, ValueError):
                continue
            parts = set(rel.split("/")[:-1])
            if parts & skip_dirs:
                continue
            if exclude_globs and _matches_any_glob(rel, exclude_globs):
                continue
            matched.add(rel)
    return matched


def _check_closure_for_set(
    *,
    tag: str,
    scope_label: str,
    repo_root: Path,
    copied_files: Iterable[str],
    empty_inits: Set[str],
    import_roots: Sequence[Path],
    require_parent_init_even_if_missing_on_disk: bool = False,
) -> List[str]:
    copied_set = set(copied_files)
    available = copied_set | empty_inits
    violations: List[str] = []

    for rel in sorted(copied_set):
        if not rel.endswith(".py"):
            continue
        py_path = _confine_rel_path(repo_root, rel)
        if py_path is None or not py_path.is_file():
            continue
        targets, parse_err = _collect_top_level_import_targets(py_path, rel, repo_root, import_roots)
        if parse_err:
            violations.append(f"[{tag}] {scope_label}: {parse_err}")
            continue
        for lineno, mod_name, target_rel, matched_root in targets:
            if target_rel not in available:
                violations.append(
                    f"[{tag}] {scope_label}: {rel}:{lineno} imports `{mod_name}` -> missing `{target_rel}`"
                )
            for init_rel in _parent_package_inits(target_rel, repo_root, matched_root):
                init_exists = (repo_root / init_rel).is_file()
                if init_exists and init_rel not in available:
                    violations.append(
                        f"[{tag}] {scope_label}: {rel}:{lineno} imports `{mod_name}` -> missing package init `{init_rel}`"
                    )
                elif require_parent_init_even_if_missing_on_disk and not init_exists and target_rel in available:
                    violations.append(
                        f"[{tag}] {scope_label}: {rel}:{lineno} imports `{mod_name}` -> missing `__init__.py` on disk (`{init_rel}`)"
                    )
    return sorted(set(violations))


def audit_bundle_manifests(
    repo_root: Path,
    manifests: Sequence[BundleManifestConfig],
    *,
    skip_dirs: Sequence[str] = (),
) -> List[str]:
    """Audit all configured `rule0.bundle_manifests` for overlap, missing files, and top-level import closure."""
    if not manifests:
        return []
    root = Path(repo_root).resolve()
    skip_set = set(skip_dirs)
    import_roots: List[Path] = [root]
    src_dir = root / "src"
    if src_dir.is_dir():
        import_roots.append(src_dir)

    violations: List[str] = []
    for manifest in manifests:
        copied_explicit: List[str] = [_norm_rel(f) for f in manifest.files if _norm_rel(f)]
        empty_list: List[str] = [_norm_rel(f) for f in manifest.empty_inits if _norm_rel(f)]

        if manifest.files_symbol:
            sym_files, sym_errs = _extract_symbol_str_paths(root, manifest.name, "files_symbol", manifest.files_symbol)
            violations.extend(sym_errs)
            copied_explicit.extend(sym_files)

        if manifest.empty_inits_symbol:
            sym_inits, sym_errs = _extract_symbol_str_paths(
                root, manifest.name, "empty_inits_symbol", manifest.empty_inits_symbol
            )
            violations.extend(sym_errs)
            empty_list.extend(sym_inits)

        globbed = _expand_manifest_globs(root, manifest.include_globs, manifest.exclude_globs, skip_set)
        copied_set = set(copied_explicit) | globbed
        if manifest.exclude_globs:
            copied_set = {rel for rel in copied_set if not _matches_any_glob(rel, manifest.exclude_globs)}
        empty_set = set(empty_list)

        overlap = sorted(copied_set & empty_set)
        if overlap:
            violations.append(
                f"[BundleManifestOverlap] bundle={manifest.name!r} lists path(s) in both files and empty_inits: "
                + ", ".join(overlap)
            )

        for rel in sorted(copied_explicit):
            if manifest.exclude_globs and _matches_any_glob(rel, manifest.exclude_globs):
                continue
            resolved = _confine_rel_path(root, rel)
            if resolved is None or not resolved.is_file():
                violations.append(
                    f"[BundleManifestMissingFile] bundle={manifest.name!r} missing declared file `{rel}`"
                )

        violations.extend(
            _check_closure_for_set(
                tag="BundleImportClosure",
                scope_label=f"bundle={manifest.name!r}",
                repo_root=root,
                copied_files=copied_set,
                empty_inits=empty_set,
                import_roots=import_roots,
            )
        )
    return violations


def _collect_py_files_in_dir(
    root: Path,
    pkg_dir: Path,
    skip_dirs: Set[str],
) -> Set[str]:
    out: Set[str] = set()
    if not pkg_dir.is_dir():
        return out
    for p in pkg_dir.rglob("*.py"):
        if not p.is_file():
            continue
        try:
            rel = p.resolve().relative_to(root).as_posix()
        except (OSError, ValueError):
            continue
        if set(rel.split("/")[:-1]) & skip_dirs:
            continue
        out.add(rel)
    return out


def _discover_setuptools_find_packages(
    root: Path,
    find_cfg: Dict[str, object],
    skip_dirs: Set[str],
) -> Tuple[Set[str], List[Path]]:
    raw_where = find_cfg.get("where", ["."])
    where_list = [str(w) for w in raw_where] if isinstance(raw_where, list) else ["."]
    raw_inc = find_cfg.get("include", ["*"])
    inc_pats = [str(p) for p in raw_inc] if isinstance(raw_inc, list) else ["*"]
    raw_exc = find_cfg.get("exclude", [])
    exc_pats = [str(p) for p in raw_exc] if isinstance(raw_exc, list) else []

    packaged_files: Set[str] = set()
    import_roots: List[Path] = []
    for raw_w in where_list:
        w_dir = root if raw_w.strip() in {"", "."} else _confine_rel_path(root, raw_w)
        if w_dir is None or not w_dir.is_dir():
            continue
        import_roots.append(w_dir)
        for init_py in sorted(w_dir.rglob("__init__.py")):
            if not init_py.is_file():
                continue
            pkg_dir = init_py.parent
            try:
                rel_from_where = pkg_dir.relative_to(w_dir)
            except ValueError:
                continue
            if not rel_from_where.parts:
                continue
            if set(rel_from_where.parts) & skip_dirs:
                continue
            dotted = ".".join(rel_from_where.parts)
            if not any(fnmatch.fnmatch(dotted, pat) for pat in inc_pats):
                continue
            if any(fnmatch.fnmatch(dotted, pat) for pat in exc_pats):
                continue
            # Include all direct `.py` files inside this matched package directory
            for py_f in pkg_dir.glob("*.py"):
                if py_f.is_file():
                    try:
                        packaged_files.add(py_f.resolve().relative_to(root).as_posix())
                    except ValueError:
                        continue
    return packaged_files, import_roots


def _discover_pyproject_packaged_files(
    root: Path,
    data: Dict[str, object],
    skip_dirs: Set[str],
) -> Tuple[Set[str], List[Path]]:
    """Determine packaged `.py` files and import roots declared in `pyproject.toml`."""
    tool = data.get("tool")
    tool_map = tool if isinstance(tool, dict) else {}

    packaged_files: Set[str] = set()
    import_roots: List[Path] = []
    explicit_found = False

    # 1. Setuptools (`[tool.setuptools.packages.find]` / `packages` / `py-modules`)
    st_cfg = tool_map.get("setuptools")
    if isinstance(st_cfg, dict):
        pkgs = st_cfg.get("packages")
        if isinstance(pkgs, dict) and isinstance(pkgs.get("find"), dict):
            explicit_found = True
            pf, ir = _discover_setuptools_find_packages(root, pkgs["find"], skip_dirs)
            packaged_files.update(pf)
            import_roots.extend(ir)
        elif isinstance(pkgs, list):
            explicit_found = True
            pkg_dir_map = st_cfg.get("package-dir")
            base_dir = root
            if isinstance(pkg_dir_map, dict) and isinstance(pkg_dir_map.get(""), str):
                cand = _confine_rel_path(root, pkg_dir_map[""])
                if cand is not None and cand.is_dir():
                    base_dir = cand
            import_roots.append(base_dir)
            for pkg in pkgs:
                if isinstance(pkg, str) and pkg.strip():
                    pdir = base_dir.joinpath(*pkg.strip().split("."))
                    packaged_files.update(_collect_py_files_in_dir(root, pdir, skip_dirs))
        py_mods = st_cfg.get("py-modules")
        if isinstance(py_mods, list):
            explicit_found = True
            if root not in import_roots:
                import_roots.append(root)
            for mod in py_mods:
                if isinstance(mod, str) and mod.strip():
                    cand = _confine_rel_path(root, f"{mod.strip()}.py")
                    if cand is not None and cand.is_file():
                        packaged_files.add(cand.relative_to(root).as_posix())

    # 2. Hatchling (`[tool.hatch.build.targets.wheel].packages`)
    hatch_cfg = tool_map.get("hatch")
    if isinstance(hatch_cfg, dict):
        build_cfg = hatch_cfg.get("build")
        targets = build_cfg.get("targets") if isinstance(build_cfg, dict) else None
        wheel_cfg = targets.get("wheel") if isinstance(targets, dict) else None
        h_pkgs = wheel_cfg.get("packages") if isinstance(wheel_cfg, dict) else None
        if isinstance(h_pkgs, list):
            explicit_found = True
            for raw_p in h_pkgs:
                if not isinstance(raw_p, str) or not raw_p.strip():
                    continue
                p_res = _confine_rel_path(root, raw_p)
                if p_res is not None and p_res.is_dir():
                    import_roots.append(p_res.parent)
                    packaged_files.update(_collect_py_files_in_dir(root, p_res, skip_dirs))

    # 3. Poetry (`[tool.poetry].packages`)
    poetry_cfg = tool_map.get("poetry")
    if isinstance(poetry_cfg, dict) and isinstance(poetry_cfg.get("packages"), list):
        explicit_found = True
        for entry in poetry_cfg["packages"]:
            if not isinstance(entry, dict) or not isinstance(entry.get("include"), str):
                continue
            inc = entry["include"].strip()
            from_dir = str(entry.get("from") or ".").strip()
            base_dir = root if from_dir in {"", "."} else _confine_rel_path(root, from_dir)
            if base_dir is None or not base_dir.is_dir():
                continue
            import_roots.append(base_dir)
            cand_dir = base_dir / inc
            cand_file = base_dir / f"{inc}.py"
            if cand_dir.is_dir():
                packaged_files.update(_collect_py_files_in_dir(root, cand_dir, skip_dirs))
            elif cand_file.is_file():
                packaged_files.add(cand_file.resolve().relative_to(root).as_posix())

    # 4. Standard PEP 517 `src/` or flat-layout fallback when no explicit backend package table is configured
    if not explicit_found:
        src_dir = root / "src"
        if src_dir.is_dir():
            import_roots.append(src_dir)
            for child in sorted(src_dir.iterdir()):
                if child.is_dir() and child.name not in skip_dirs and (child / "__init__.py").is_file():
                    packaged_files.update(_collect_py_files_in_dir(root, child, skip_dirs))
        else:
            import_roots.append(root)
            for child in sorted(root.iterdir()):
                if (
                    child.is_dir()
                    and not child.name.startswith(".")
                    and child.name not in skip_dirs
                    and child.name not in _DEFAULT_UNPACKAGED_FALLBACK_DIRS
                    and (child / "__init__.py").is_file()
                ):
                    packaged_files.update(_collect_py_files_in_dir(root, child, skip_dirs))

    # Always include repo root last as an import resolution root so imports of unpackaged `scripts.*` / `tools.*`
    # are detected as in-repo modules missing from `packaged_files`!
    dedup_roots: List[Path] = []
    seen_roots: Set[Path] = set()
    for r in (*import_roots, root):
        r_res = r.resolve()
        if r_res not in seen_roots:
            seen_roots.add(r_res)
            dedup_roots.append(r_res)
    return packaged_files, dedup_roots


def audit_package_import_closure(
    repo_root: Path,
    *,
    skip_dirs: Sequence[str] = (),
) -> List[str]:
    """Fail closed if any module packaged by `pyproject.toml` imports an unpackaged in-repo module."""
    root = Path(repo_root).resolve()
    pyproject_path = root / "pyproject.toml"
    if not pyproject_path.is_file():
        return [
            "[PackageImportClosure] Missing pyproject.toml while rule0.check_package_import_closure=true"
        ]
    try:
        pyproject_path.resolve().relative_to(root)
    except ValueError:
        return [f"[PackageImportClosure] pyproject.toml symlink escapes repository root: {pyproject_path}"]

    try:
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        return [f"[PackageImportClosure] Failed parsing pyproject.toml: {exc}"]

    skip_set = set(skip_dirs)
    packaged_files, import_roots = _discover_pyproject_packaged_files(root, data, skip_set)
    if not packaged_files:
        return [
            "[PackageImportClosure] pyproject.toml resolved zero packaged Python files under repository root"
        ]

    return _check_closure_for_set(
        tag="PackageImportClosure",
        scope_label="pyproject.toml",
        repo_root=root,
        copied_files=packaged_files,
        empty_inits=set(),
        import_roots=import_roots,
        require_parent_init_even_if_missing_on_disk=True,
    )
