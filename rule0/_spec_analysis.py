"""Glob matching, AST import/coverage audits, index rendering, hazard readouts, and context slicing for `rule0.spec`.

Pure Python standard library; depends only on `rule0.config`, `rule0._spec_yaml`, and `rule0._spec_pending`.
"""

from __future__ import annotations

import ast
import difflib
import fnmatch
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from rule0._spec_pending import (
    SDID_ACK_FILENAME,
    SHA256_HEX_RE,
    compute_merge_base_diff_sha256,
    resolve_merge_base,
    resolve_pending_dir,
)
from rule0._spec_brownfield import (
    build_spec_first_diff_segments,
    collect_worktree_diff_entries,
    compute_node_cap_and_all_paths,
    compute_node_spec_bindings,
    diff_touches_any_spec_prefix,
    is_brownfield_exempt_unspecd_node,
    load_git_base_node_ids,
    read_worktree_or_git_text,
)
from rule0._spec_parity import validate_verification_test_refs
from rule0._spec_decision_meta import (
    render_decision_lineage_and_alternatives_index_lines,
    render_decision_metadata_context_lines,
)
from rule0._spec_yaml import (
    DEC_FLAT_MAPPING_KEYS,
    SpecGuardError,
    ensure_path_inside_root,
    parse_yaml_subset_frontmatter,
    resolve_inside_root,
)
from rule0.config import ProjectConfig, load_config

_RULE0_OK_RE = re.compile(r"#\s*rule0-ok\s*:\s*\S+", re.IGNORECASE)
_UPPER_SNAKE_RE = re.compile(r"^[A-Z][A-Z0-9_]+$")
_ENUM_BASE_NAMES: frozenset[str] = frozenset({"Enum", "IntEnum", "StrEnum", "Flag", "IntFlag", "ReprEnum"})
_ALLOWLIST_CALL_NAMES: frozenset[str] = frozenset({"frozenset", "set", "tuple"})
_RUN_REF_RE = re.compile(r"\brun:([A-Za-z0-9_.-]+)")
_TEST_REF_RE = re.compile(r"\btest:([A-Za-z0-9_./-]+)")
_REOPEN_TRIGGER_CITE_RE = re.compile(r"\breopen_trigger\s*:\s*(\S.{3,})", re.IGNORECASE)

POLYGLOT_PROJECT_MANIFESTS: Tuple[str, ...] = (
    "Cargo.toml", "go.mod", "package.json", "pom.xml",
    "build.gradle", "build.gradle.kts", "pyproject.toml", "CMakeLists.txt",
)

POLYGLOT_SOURCE_EXTENSIONS: Tuple[str, ...] = (
    ".rs", ".ts", ".tsx", ".js", ".jsx", ".go", ".java",
    ".cpp", ".cc", ".cxx", ".c", ".h", ".hpp", ".kt", ".swift", ".cs",
)

_DEFAULT_NON_CODE_TOP_DIRS: frozenset[str] = frozenset(
    {
        "tests", "test", "docs", "doc", "spec", "examples", "scripts",
        "enforcement", "adapters", "skills", "standards", "benchmarks",
        "fixtures", "assets", "static", "public", "migrations", "vendor", "third_party",
    }
)

_POLYGLOT_BUILD_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git", "__pycache__", "node_modules", "target", "dist", "build",
        "out", "vendor", ".next", ".nuxt", ".gradle", ".cargo", ".venv",
    }
)

HAZARD_SEVERITY_ORDER: Dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def md_cell(val: str) -> str:
    return val.replace("|", "\\|").replace("\n", " ").strip()


def group_hazards_by_node(hazards_map: Mapping[str, Mapping[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    by_node: Dict[str, List[Dict[str, Any]]] = {}
    for haz in hazards_map.values():
        for nid in haz.get("affected_nodes") or ():
            by_node.setdefault(nid, []).append(dict(haz))
    for nid in by_node:
        by_node[nid].sort(key=lambda h: (HAZARD_SEVERITY_ORDER.get(h["severity"], 99), h["id"]))
    return {nid: by_node[nid] for nid in sorted(by_node)}


def render_hazards_markdown(validated: Mapping[str, Any]) -> str:
    """Render a subsystem-grouped Hazard / FMEA safety-case Markdown table."""
    hazards_map = validated.get("hazards") or {}
    if not hazards_map:
        return "OK: 0 hazards registered."
    by_node = group_hazards_by_node(hazards_map)
    lines: List[str] = [f"# Hazard / FMEA Safety-Case Readout ({len(hazards_map)} hazards)", ""]
    for nid, items in by_node.items():
        lines.extend(
            [
                f"## Node: `{nid}`",
                "",
                "| ID | Severity | Status | Title | Mitigated By | Contracts | Verification Tests | Tracking Issues |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for haz in items:
            lines.append(
                f"| `{md_cell(haz['id'])}` | `{md_cell(haz['severity'])}` | `{md_cell(haz['status'])}` | "
                f"{md_cell(haz['title'])} | "
                f"{md_cell(', '.join(haz['mitigated_by_decisions']) or '-')} | "
                f"{md_cell(', '.join(haz['mitigating_contracts']) or '-')} | "
                f"{md_cell(', '.join(haz['verification_tests']) or '-')} | "
                f"{md_cell(', '.join(haz['tracking_issues']) or '-')} |"
            )
        lines.append("")
    return "\n".join(lines).rstrip()



def _glob_star_repl(match: re.Match[str]) -> str:
    tok = match.group(0)
    if tok == r"\*\*/":
        return r"(?:[^/]+/)*"
    if tok == r"\*\*":
        return r".*"
    if tok == r"\*":
        return r"[^/]*"
    return r"[^/]"


def match_module_glob(rel_posix: str, pattern: str) -> bool:
    """Match a repo-relative POSIX path against a glob pattern (`**/`, `/**`, `*`, `?`)."""
    norm = rel_posix.replace("\\", "/").lstrip("./")
    pat = pattern.replace("\\", "/").strip().lstrip("./")
    if not pat:
        return False
    if pat.endswith("/**"):
        prefix = pat[:-3].rstrip("/")
        return norm == prefix or norm.startswith(prefix + "/")
    if "**" in pat:
        regex = "^" + re.sub(r"\\\*\\\*/|\\\*\\\*|\\\*|\\\?", _glob_star_repl, re.escape(pat)) + "$"
        return bool(re.match(regex, norm))
    return fnmatch.fnmatch(norm, pat)


def _walk_spec_source_files(
    base_dir: Path,
    skip_dirs: Set[str],
    extensions: Sequence[str] = (".py",),
) -> List[Path]:
    found: List[Path] = []
    if not base_dir.is_dir():
        return found
    ext_set = {ext.lower() for ext in extensions}
    for dirpath, dirnames, filenames in os.walk(base_dir, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if d not in skip_dirs and not (Path(dirpath) / d).is_symlink()
        )
        for fn in sorted(filenames):
            if Path(fn).suffix.lower() in ext_set:
                cand = Path(dirpath) / fn
                if not cand.is_symlink():
                    found.append(cand)
    return found


def _walk_spec_py_files(base_dir: Path, skip_dirs: Set[str]) -> List[Path]:
    return _walk_spec_source_files(base_dir, skip_dirs, (".py",))


def _is_non_package_source_root(root: Path, norm_root: str) -> bool:
    """Return True only when ``norm_root`` is a repo-local directory with no ``__init__.py`` on itself or ancestors."""
    parts = [p for p in norm_root.replace("\\", "/").split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        return False
    cand_dir = root.joinpath(*parts)
    if not cand_dir.is_dir():
        return False
    try:
        ensure_path_inside_root(cand_dir, root, source="source_roots")
    except SpecGuardError:
        return False
    cur = root
    for part in parts:
        cur = cur / part
        if (cur / "__init__.py").is_file():
            return False
    return True


def _module_to_candidate_relpaths(
    mod_name: str,
    source_roots: Sequence[str] = (),
    *,
    repo_root: Optional[Path] = None,
    is_relative: bool = False,
) -> Tuple[str, ...]:
    parts = [p for p in mod_name.split(".") if p]
    if not parts:
        return ()
    joined = "/".join(parts)
    candidates: List[str] = [f"{joined}.py", f"{joined}/__init__.py"]
    if is_relative or not source_roots or parts[0] in sys.stdlib_module_names:
        return tuple(candidates)
    seen: Set[str] = set(candidates)
    for raw_root in source_roots:
        prefix = str(raw_root or "").replace("\\", "/").strip("/")
        if not prefix or prefix == ".":
            continue
        for cand in (f"{prefix}/{joined}.py", f"{prefix}/{joined}/__init__.py"):
            if cand in seen:
                continue
            if repo_root is not None and not (repo_root / cand).is_file():
                continue
            seen.add(cand)
            candidates.append(cand)
    return tuple(candidates)


def _resolve_relative_import_module(file_rel_posix: str, level: int, module: Optional[str]) -> str:
    parts = file_rel_posix.replace("\\", "/").split("/")
    if not parts:
        return module or ""
    pkg_parts = parts[:-1]
    if level > 1:
        trim = level - 1
        pkg_parts = pkg_parts[:-trim] if trim <= len(pkg_parts) else []
    if module:
        return ".".join([*pkg_parts, module]) if pkg_parts else module
    return ".".join(pkg_parts)


def audit_spec_graph_imports_impl(
    repo_root: Path,
    *,
    validate_system_graph_fn: Callable[[Path, Path, str, List[str]], Dict[str, Dict[str, Any]]],
    spec_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
    strict_undeclared_deps: Optional[bool] = None,
) -> List[str]:
    """Enforce `spec/architecture/system_graph.json` import boundaries against Python AST imports.

    Nodes with `module_globs` map source files under `config.rule0.scan_dirs` to architectural nodes.
    Any Python import from a file owned by node A into a module owned by node B where B is in A's
    `forbidden_deps` fails closed with `[SpecForbiddenImport]` unless annotated with `# rule0-ok:`.
    When `strict_undeclared_deps` (or `config.spec.enforce_declared_depends_on`) is True, any cross-node
    import (`A != B`) where B is not declared in A's `depends_on` (and not already reported as
    `[SpecForbiddenImport]`) also fails closed with `[SpecUndeclaredImport]`.
    """
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    eff_strict = cfg.spec.enforce_declared_depends_on if strict_undeclared_deps is None else bool(strict_undeclared_deps)
    errors: List[str] = []

    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="graph_imports")
    except SpecGuardError as exc:
        return [f"[SpecGraphImports] {exc}"]
    if not spec_path.is_dir():
        return [f"[SpecGraphImports] Spec directory does not exist: {eff_spec_dir}"]

    spec_rel = spec_path.relative_to(root).as_posix()
    nodes_by_id = validate_system_graph_fn(spec_path, root, spec_rel, errors)
    if errors:
        return errors

    node_globs: Dict[str, Tuple[str, ...]] = {
        nid: tuple(node.get("module_globs") or ())
        for nid, node in nodes_by_id.items()
        if node.get("module_globs")
    }
    if not node_globs:
        return []

    def _matching_nodes(rel_posix: str) -> Set[str]:
        matched: Set[str] = set()
        for nid, globs in node_globs.items():
            if any(match_module_glob(rel_posix, g) for g in globs):
                matched.add(nid)
        return matched

    skip_dirs = set(cfg.rule0.skip_dirs)
    seen: Set[Path] = set()
    py_files: List[Path] = []
    for raw_dir in cfg.rule0.scan_dirs:
        base = (root / raw_dir).resolve()
        if base.is_file() and base.suffix == ".py" and base not in seen:
            seen.add(base)
            py_files.append(base)
        elif base.is_dir():
            for fp in _walk_spec_source_files(base, skip_dirs, (".py",)):
                if fp not in seen:
                    seen.add(fp)
                    py_files.append(fp)

    source_roots: List[str] = []
    for raw_src_root in (*cfg.rule0.strict_src_dirs, *cfg.rule0.scan_dirs):
        norm_root = str(raw_src_root or "").replace("\\", "/").strip("/")
        if (
            norm_root
            and norm_root != "."
            and norm_root not in source_roots
            and _is_non_package_source_root(root, norm_root)
        ):
            source_roots.append(norm_root)

    violations: List[str] = []
    for fp in sorted(py_files):
        rel = fp.relative_to(root).as_posix()
        src_nodes = _matching_nodes(rel)
        if not src_nodes:
            continue
        forbidden_targets: Dict[str, Set[str]] = {}
        declared_targets: Dict[str, Set[str]] = {}
        for sn in src_nodes:
            fdeps = set(nodes_by_id[sn].get("forbidden_deps") or ())
            if fdeps:
                forbidden_targets[sn] = fdeps
            declared_targets[sn] = set(nodes_by_id[sn].get("depends_on") or ())
        if not forbidden_targets and not eff_strict:
            continue

        text = fp.read_text(encoding="utf-8-sig", errors="replace")
        lines = text.splitlines()
        try:
            tree = ast.parse(text, filename=rel)
        except SyntaxError as exc:
            violations.append(f"[SpecGraphImports] SyntaxError in {rel}:{exc.lineno}: {exc.msg}")
            continue

        file_findings: Dict[Tuple[str, int, str, str, str], Tuple[int, bool, str]] = {}
        for node in ast.walk(tree):
            imported_mods: List[Tuple[int, str, bool, bool]] = []
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_mods.append((node.lineno, alias.name, False, False))
            elif isinstance(node, ast.ImportFrom):
                lvl = int(getattr(node, "level", 0) or 0)
                is_rel = lvl > 0
                base_mod = (
                    _resolve_relative_import_module(rel, lvl, node.module)
                    if is_rel
                    else (node.module or "")
                )
                if base_mod:
                    imported_mods.append((node.lineno, base_mod, is_rel, False))
                    for alias in node.names:
                        if alias.name != "*":
                            imported_mods.append((node.lineno, f"{base_mod}.{alias.name}", is_rel, True))

            for lineno, mod, is_rel, is_alias in imported_mods:
                line_txt = lines[lineno - 1] if 1 <= lineno <= len(lines) else ""
                if _RULE0_OK_RE.search(line_txt):
                    continue
                dst_nodes: Set[str] = set()
                for cand_rel in _module_to_candidate_relpaths(
                    mod,
                    source_roots=source_roots,
                    repo_root=root,
                    is_relative=is_rel,
                ):
                    dst_nodes.update(_matching_nodes(cand_rel))
                if not dst_nodes:
                    continue
                specificity = mod.count(".")
                for sn in sorted(src_nodes):
                    fdeps = forbidden_targets.get(sn, set())
                    for dn in sorted(dst_nodes & fdeps):
                        key = (rel, lineno, sn, dn, "forbidden")
                        prev = file_findings.get(key)
                        if prev is None or (specificity, is_alias) > (prev[0], prev[1]):
                            file_findings[key] = (specificity, is_alias, mod)
                    if eff_strict:
                        declared = declared_targets.get(sn, set())
                        for dn in sorted(dst_nodes):
                            if dn == sn or dn in fdeps or dn in declared:
                                continue
                            key = (rel, lineno, sn, dn, "undeclared")
                            prev = file_findings.get(key)
                            if prev is None or (specificity, is_alias) > (prev[0], prev[1]):
                                file_findings[key] = (specificity, is_alias, mod)

        for (f_rel, lineno, sn, dn, kind), (_specificity, _is_alias, mod) in sorted(
            file_findings.items(), key=lambda item: (item[0][1], item[0][2], item[0][3], item[0][4])
        ):
            if kind == "forbidden":
                violations.append(
                    f"[SpecForbiddenImport] {f_rel}:{lineno} (node '{sn}') imports `{mod}` "
                    f"(node '{dn}'), which is forbidden by {spec_rel}/architecture/system_graph.json"
                )
            else:
                violations.append(
                    f"[SpecUndeclaredImport] {f_rel}:{lineno} (node '{sn}') imports `{mod}` "
                    f"(node '{dn}'), which is not declared in '{sn}'.depends_on in {spec_rel}/architecture/system_graph.json"
                )

    return violations


def audit_spec_module_coverage_impl(
    repo_root: Path,
    *,
    validate_system_graph_fn: Callable[[Path, Path, str, List[str]], Dict[str, Dict[str, Any]]],
    spec_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
    check_ambiguous: Optional[bool] = None,
) -> List[str]:
    """Fail closed when source modules under `rule0.strict_src_dirs` lack `system_graph.json` ownership.

    Every source file matching `spec.source_extensions` (default `[".py"]`) under
    `config.rule0.strict_src_dirs` (excluding `spec.module_coverage_ignore_globs`) must match
    at least one node's `module_globs` in `spec/architecture/system_graph.json`.
    When `check_ambiguous` (or `config.spec.enforce_unique_module_ownership`) is True, modules matching
    more than one node also fail closed with `[SpecAmbiguousModuleOwnership]`.
    """
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    errors: List[str] = []

    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="module_coverage")
    except SpecGuardError as exc:
        return [f"[SpecModuleCoverage] {exc}"]
    if not spec_path.is_dir():
        return [f"[SpecModuleCoverage] Spec directory does not exist: {eff_spec_dir}"]

    spec_rel = spec_path.relative_to(root).as_posix()
    nodes_by_id = validate_system_graph_fn(spec_path, root, spec_rel, errors)
    if errors:
        return errors

    node_globs: Dict[str, Tuple[str, ...]] = {
        nid: tuple(nodes_by_id[nid].get("module_globs") or ())
        for nid in sorted(nodes_by_id)
        if nodes_by_id[nid].get("module_globs")
    }

    skip_dirs = set(cfg.rule0.skip_dirs)
    source_exts = {ext.lower() for ext in cfg.spec.source_extensions}
    seen: Set[Path] = set()
    source_files: List[Tuple[str, Path]] = []
    for raw_dir in cfg.rule0.strict_src_dirs:
        base = (root / raw_dir).resolve()
        candidates: List[Path] = []
        if base.is_file() and base.suffix.lower() in source_exts:
            candidates.append(base)
        elif base.is_dir():
            candidates.extend(_walk_spec_source_files(base, skip_dirs, cfg.spec.source_extensions))
        for fp in candidates:
            if fp in seen:
                continue
            try:
                rel = fp.relative_to(root).as_posix()
            except ValueError:
                errors.append(f"[SpecModuleCoverage] Source file escapes repo_root: {fp}")
                continue
            seen.add(fp)
            source_files.append((rel, fp))

    if errors:
        return errors

    ignore_globs = cfg.spec.module_coverage_ignore_globs
    eff_check_ambiguous = (
        cfg.spec.enforce_unique_module_ownership if check_ambiguous is None else bool(check_ambiguous)
    )

    violations: List[str] = []
    for rel, _fp in sorted(source_files, key=lambda item: item[0]):
        if any(match_module_glob(rel, pat) for pat in ignore_globs):
            continue
        matched_nodes = sorted(
            nid for nid, globs in node_globs.items() if any(match_module_glob(rel, g) for g in globs)
        )
        if not matched_nodes:
            violations.append(
                f"[SpecModuleCoverage] {rel} matches 0 nodes in {spec_rel}/architecture/system_graph.json "
                "(register in a node's module_globs or exclude via spec.module_coverage_ignore_globs)"
            )
        elif eff_check_ambiguous and len(matched_nodes) > 1:
            violations.append(
                f"[SpecAmbiguousModuleOwnership] {rel} matches {len(matched_nodes)} nodes in "
                f"{spec_rel}/architecture/system_graph.json: {matched_nodes}"
            )

    return violations


def _compact_node_summary(node: Mapping[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "id": node["id"],
        "name": node["name"],
        "tier": node["tier"],
        "purpose": node["purpose"],
    }
    if node.get("module_globs"):
        out["module_globs"] = list(node["module_globs"])
    return out


def _resolve_context_target_path(raw_target: str, root: Path) -> str:
    """Resolve a target path strictly inside ``root`` without requiring it to exist on disk."""
    if "\x00" in raw_target:
        raise SpecGuardError(f"Target {raw_target!r} contains NUL byte")
    cand = Path(raw_target)
    if cand.is_absolute() or (len(raw_target) >= 2 and raw_target[1] == ":"):
        resolved = cand.resolve()
        try:
            return resolved.relative_to(root).as_posix()
        except ValueError as exc:
            raise SpecGuardError(f"Target {raw_target!r} escapes repo_root") from exc
    resolved = resolve_inside_root(raw_target, root, field="context_for", source="ContextQuery")
    return resolved.relative_to(root).as_posix()




def build_spec_context_from_validated(
    root: Path,
    targets: Sequence[str],
    validated: Mapping[str, Any],
    *,
    include_bodies: bool = False,
) -> Dict[str, Any]:
    """Slice a validated spec mapping into the minimal subgraph for ``targets``."""
    if not validated["ok"]:
        return {
            "ok": False,
            "errors": validated["errors"],
            "spec_dir": validated["spec_dir"],
        }

    nodes = validated["nodes"]
    caps = validated["capabilities"]
    decs = validated["decisions"]
    hazards = validated.get("hazards") or {}
    schemas = validated["schemas"]
    contracts = set(validated["contracts"])

    caps_by_path = {c["path"]: cid for cid, c in caps.items()}
    decs_by_path = {d["path"]: did for did, d in decs.items()}
    hazards_by_path = {h["path"]: hid for hid, h in hazards.items()}

    matched_node_ids: Set[str] = set()
    matched_cap_ids: Set[str] = set()
    matched_dec_ids: Set[str] = set()
    matched_haz_ids: Set[str] = set()
    resolved_targets: List[Dict[str, Any]] = []
    errors: List[str] = []

    for raw_target in targets:
        target = str(raw_target).strip()
        if not target:
            errors.append("[ContextQuery] Empty --context-for target")
            continue

        if target in nodes:
            matched_node_ids.add(target)
            matched_cap_ids.update(nodes[target]["capabilities"])
            resolved_targets.append({"target": target, "matched_by": "node_id", "matches": [target]})
            continue
        if target in caps:
            matched_cap_ids.add(target)
            matched_node_ids.add(caps[target]["owner_node"])
            resolved_targets.append({"target": target, "matched_by": "capability_id", "matches": [target]})
            continue
        if target in decs:
            matched_dec_ids.add(target)
            for cid in decs[target]["capabilities"]:
                matched_cap_ids.add(cid)
                if cid in caps:
                    matched_node_ids.add(caps[cid]["owner_node"])
            resolved_targets.append({"target": target, "matched_by": "decision_id", "matches": [target]})
            continue
        if target in hazards:
            matched_haz_ids.add(target)
            matched_node_ids.update(hazards[target]["affected_nodes"])
            matched_cap_ids.update(hazards[target]["capabilities"])
            matched_dec_ids.update(hazards[target]["mitigated_by_decisions"])
            resolved_targets.append({"target": target, "matched_by": "hazard_id", "matches": [target]})
            continue

        try:
            rel_posix = _resolve_context_target_path(target, root)
        except SpecGuardError as exc:
            errors.append(f"[ContextQuery] {exc}")
            continue

        path_matched = False
        glob_hits = sorted(
            nid
            for nid, node in nodes.items()
            if any(match_module_glob(rel_posix, g) for g in (node.get("module_globs") or ()))
        )
        if glob_hits:
            path_matched = True
            for nid in glob_hits:
                matched_node_ids.add(nid)
                matched_cap_ids.update(nodes[nid]["capabilities"])
            resolved_targets.append({"target": target, "normalized": rel_posix, "matched_by": "module_glob", "matches": glob_hits})

        if rel_posix in caps_by_path:
            path_matched = True
            cid = caps_by_path[rel_posix]
            matched_cap_ids.add(cid)
            matched_node_ids.add(caps[cid]["owner_node"])
            resolved_targets.append({"target": target, "normalized": rel_posix, "matched_by": "capability_path", "matches": [cid]})

        if rel_posix in decs_by_path:
            path_matched = True
            did = decs_by_path[rel_posix]
            matched_dec_ids.add(did)
            for cid in decs[did]["capabilities"]:
                matched_cap_ids.add(cid)
                if cid in caps:
                    matched_node_ids.add(caps[cid]["owner_node"])
            resolved_targets.append({"target": target, "normalized": rel_posix, "matched_by": "decision_path", "matches": [did]})

        if rel_posix in hazards_by_path:
            path_matched = True
            hid = hazards_by_path[rel_posix]
            matched_haz_ids.add(hid)
            matched_node_ids.update(hazards[hid]["affected_nodes"])
            matched_cap_ids.update(hazards[hid]["capabilities"])
            matched_dec_ids.update(hazards[hid]["mitigated_by_decisions"])
            resolved_targets.append({"target": target, "normalized": rel_posix, "matched_by": "hazard_path", "matches": [hid]})

        if rel_posix in schemas:
            path_matched = True
            ref_caps = sorted(cid for cid, cap in caps.items() if rel_posix in cap["schemas"])
            for cid in ref_caps:
                matched_cap_ids.add(cid)
                matched_node_ids.add(caps[cid]["owner_node"])
            resolved_targets.append({"target": target, "normalized": rel_posix, "matched_by": "schema_path", "matches": ref_caps})

        if rel_posix in contracts:
            path_matched = True
            ref_caps = sorted(cid for cid, cap in caps.items() if rel_posix in cap["contracts"])
            for cid in ref_caps:
                matched_cap_ids.add(cid)
                matched_node_ids.add(caps[cid]["owner_node"])
            resolved_targets.append({"target": target, "normalized": rel_posix, "matched_by": "contract_path", "matches": ref_caps})

        if not path_matched:
            errors.append(
                f"[ContextQuery] Target {raw_target!r} matched 0 nodes, capabilities, decisions, "
                f"hazards, schemas, or contracts in {validated['spec_dir']}"
            )

    if errors:
        return {"ok": False, "errors": errors, "spec_dir": validated["spec_dir"], "targets": resolved_targets}

    # Expand decisions, schemas, and contracts strictly from the matched capabilities
    matched_schema_paths: Set[str] = set()
    matched_contract_paths: Set[str] = set()
    for cid in sorted(matched_cap_ids):
        cap = caps.get(cid)
        if not cap:
            continue
        matched_dec_ids.update(cap["decisions"])
        matched_schema_paths.update(cap["schemas"])
        matched_contract_paths.update(cap["contracts"])

    # Automatically inject all hazards linked to matched nodes or capabilities
    for hid, haz in hazards.items():
        if (set(haz["affected_nodes"]) & matched_node_ids) or (set(haz["capabilities"]) & matched_cap_ids):
            matched_haz_ids.add(hid)
    for hid in sorted(matched_haz_ids):
        if hid in hazards:
            matched_contract_paths.update(hazards[hid]["mitigating_contracts"])

    # Also keep directly queried schema/contract paths even if unreferenced by any capability
    for entry in resolved_targets:
        if entry["matched_by"] == "schema_path":
            matched_schema_paths.add(entry["normalized"])
        elif entry["matched_by"] == "contract_path":
            matched_contract_paths.add(entry["normalized"])

    # Neighbor topology around matched nodes
    depends_on_ids: Set[str] = set()
    dependent_ids: Set[str] = set()
    forbidden_ids: Set[str] = set()
    forbidden_by_ids: Set[str] = set()

    for nid in matched_node_ids:
        node = nodes[nid]
        depends_on_ids.update(dep for dep in node["depends_on"] if dep not in matched_node_ids)
        forbidden_ids.update(fdep for fdep in node["forbidden_deps"] if fdep in nodes)
    for other_id, other_node in nodes.items():
        if other_id not in matched_node_ids and any(dep in matched_node_ids for dep in other_node["depends_on"]):
            dependent_ids.add(other_id)
        if any(fdep in matched_node_ids for fdep in other_node["forbidden_deps"]):
            forbidden_by_ids.add(other_id)

    cap_list: List[Dict[str, Any]] = []
    for cid in sorted(matched_cap_ids):
        if cid not in caps:
            continue
        c_copy = dict(caps[cid])
        if include_bodies:
            c_path = resolve_inside_root(c_copy["path"], root, field="capability_path", source="ContextQuery")
            c_copy["body"] = parse_yaml_subset_frontmatter(
                c_path.read_text(encoding="utf-8"), source=c_copy["path"]
            ).body.strip()
        cap_list.append(c_copy)

    dec_list: List[Dict[str, Any]] = []
    for did in sorted(matched_dec_ids):
        if did not in decs:
            continue
        d_copy = dict(decs[did])
        if include_bodies:
            d_path = resolve_inside_root(d_copy["path"], root, field="decision_path", source="ContextQuery")
            d_copy["body"] = parse_yaml_subset_frontmatter(
                d_path.read_text(encoding="utf-8"), source=d_copy["path"], flat_mapping_keys=DEC_FLAT_MAPPING_KEYS
            ).body.strip()
        dec_list.append(d_copy)

    anti_specs: List[Dict[str, str]] = []
    for d_item in dec_list:
        for anti in d_item["anti_specs"]:
            anti_specs.append({"decision_id": d_item["id"], "status": d_item["status"], "anti_spec": anti})
    anti_specs.sort(key=lambda item: (item["decision_id"], item["anti_spec"]))

    pending_slice = [dict(item) for item in (validated.get("pending_decisions") or ()) if item["decision_id"] in matched_dec_ids]

    def _attach_body(copy_obj: Dict[str, Any], field_name: str) -> Dict[str, Any]:
        if include_bodies:
            p = resolve_inside_root(copy_obj["path"], root, field=field_name, source="ContextQuery")
            copy_obj["body"] = parse_yaml_subset_frontmatter(p.read_text(encoding="utf-8"), source=copy_obj["path"]).body.strip()
        return copy_obj

    haz_list = [
        _attach_body(dict(hazards[hid]), "hazard_path")
        for hid in sorted(
            matched_haz_ids,
            key=lambda h: (HAZARD_SEVERITY_ORDER.get(hazards[h]["severity"], 99), h) if h in hazards else (99, h),
        )
        if hid in hazards
    ]

    return {
        "ok": True, "errors": [], "spec_dir": validated["spec_dir"], "targets": resolved_targets,
        "nodes": [dict(nodes[nid]) for nid in sorted(matched_node_ids)],
        "neighbors": {
            "depends_on": [_compact_node_summary(nodes[nid]) for nid in sorted(depends_on_ids)],
            "dependent_nodes": [_compact_node_summary(nodes[nid]) for nid in sorted(dependent_ids)],
            "forbidden_deps": [_compact_node_summary(nodes[nid]) for nid in sorted(forbidden_ids)],
            "forbidden_by": [_compact_node_summary(nodes[nid]) for nid in sorted(forbidden_by_ids)],
        },
        "capabilities": cap_list, "decisions": dec_list, "hazards": haz_list,
        "schemas": [dict(schemas[sp]) for sp in sorted(matched_schema_paths) if sp in schemas],
        "contracts": sorted(matched_contract_paths), "anti_specs": anti_specs, "pending_decisions": pending_slice,
    }


def render_context_markdown(ctx: Mapping[str, Any]) -> str:
    """Render a compact, agent-friendly Markdown summary of a `query_spec_context()` slice."""
    target_labels = ", ".join(t["target"] for t in ctx.get("targets", ()))
    lines: List[str] = [f"# SDID Context Slice ({target_labels})", ""]

    nodes = list(ctx.get("nodes") or ())
    neighbors = ctx.get("neighbors") or {}
    lines.append("## Nodes")
    if not nodes:
        lines.append("- None")
    for node in nodes:
        globs = ", ".join(node.get("module_globs") or ()) or "-"
        lines.append(f"- `{node['id']}` (`{node['tier']}`) — {node['purpose']} (globs: `{globs}`)")

    for label, key in (
        ("Depends On", "depends_on"),
        ("Dependent Nodes", "dependent_nodes"),
        ("Forbidden Deps (Do Not Import)", "forbidden_deps"),
        ("Forbidden By", "forbidden_by"),
    ):
        items = list(neighbors.get(key) or ())
        if items:
            formatted = ", ".join(
                f"`{it['id']}`" + (f" (`{', '.join(it['module_globs'])}`)" if it.get("module_globs") else "")
                for it in items
            )
            lines.append(f"- **{label}:** {formatted}")

    lines.extend(["", "## Capabilities"])
    caps = list(ctx.get("capabilities") or ())
    if not caps:
        lines.append("- None")
    for cap in caps:
        lines.append(
            f"- `{cap['id']}` (`{cap['status']}`) — {cap['title']} (`{cap['path']}`)"
        )
        if cap.get("schemas"):
            lines.append(f"  - schemas: {', '.join(f'`{s}`' for s in cap['schemas'])}")
        if cap.get("contracts"):
            lines.append(f"  - contracts: {', '.join(f'`{c}`' for c in cap['contracts'])}")
        if cap.get("body"):
            lines.extend(["", cap["body"], ""])

    lines.extend(["", "## Decisions"])
    decs = list(ctx.get("decisions") or ())
    if not decs:
        lines.append("- None")
    for dec in decs:
        lines.append(f"- `{dec['id']}` (`{dec['status']}`) — {dec['title']} (`{dec['path']}`)")
        lines.extend(render_decision_metadata_context_lines(dec))
        if dec.get("reopen_triggers"):
            lines.append(f"  - reopen_triggers: {'; '.join(dec['reopen_triggers'])}")
        if dec.get("evidence_refs"):
            lines.append(f"  - evidence_refs: {', '.join(dec['evidence_refs'])}")
        if dec.get("body"):
            lines.extend(["", dec["body"], ""])

    lines.extend(["", "## Anti-Specs (Do Not Rebuild)"])
    antis = list(ctx.get("anti_specs") or ())
    if not antis:
        lines.append("- None")
    for anti in antis:
        lines.append(f"- `{anti['decision_id']}` (`{anti['status']}`): {anti['anti_spec']}")

    lines.extend(["", "## Pending Decisions & Open Questions"])
    pend = list(ctx.get("pending_decisions") or ())
    if not pend:
        lines.append("- None")
    for item in pend:
        ti = f" [tracking_issue: {item['tracking_issue']}]" if item.get("tracking_issue") else ""
        lines.append(
            f"- `{item['decision_id']}` ({item['kind']}:{item['item_id']}) "
            f"[blocking_for={item['blocking_for']}] {item['summary']} "
            f"| default_in_code: {item['default_in_code']} "
            f"| options: {'; '.join(item['options'])}{ti}"
        )

    hazards = list(ctx.get("hazards") or ())
    if hazards:
        lines.extend(["", "## Hazards (FMEA — Do Not Reintroduce)"])
        for haz in hazards:
            lines.append(
                f"- `{haz['id']}` (`{haz['severity']}`, `{haz['status']}`) — {haz['title']} (`{haz['path']}`)"
            )
            if haz.get("mitigated_by_decisions"):
                lines.append(f"  - mitigated_by_decisions: {', '.join(haz['mitigated_by_decisions'])}")
            if haz.get("verification_tests"):
                lines.append(f"  - verification_tests: {', '.join(haz['verification_tests'])}")
            if haz.get("negative_verification_tests"):
                lines.append(f"  - negative_verification_tests: {', '.join(haz['negative_verification_tests'])}")
            if haz.get("reopen_triggers"):
                lines.append(f"  - reopen_triggers: {'; '.join(haz['reopen_triggers'])}")
            if haz.get("tracking_issues"):
                lines.append(f"  - tracking_issues: {', '.join(haz['tracking_issues'])}")
            if haz.get("body"):
                lines.extend(["", haz["body"], ""])

    schemas = list(ctx.get("schemas") or ())
    contracts = list(ctx.get("contracts") or ())
    if schemas or contracts:
        lines.extend(["", "## Schemas & Contracts"])
        for sch in schemas:
            lines.append(f"- Schema `{sch['path']}` ({sch['title']}, `{sch['type']}`)")
        for ctr in contracts:
            lines.append(f"- Contract `{ctr}`")

    return "\n".join(lines)


def _reject_non_finite_json(const_str: str) -> Any:
    raise ValueError(f"Non-finite JSON constant forbidden: {const_str!r}")


def _collect_merge_base_name_status(
    root: Path,
    merge_base: str,
    target_rev: str = "HEAD",
) -> Tuple[List[Tuple[str, Optional[str], str]], Optional[str]]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "-c", "core.quotepath=false", "diff", "--name-status", "-z", "-M", merge_base, target_rev],
            capture_output=True,
            check=False,
            timeout=20.0,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return [], f"Failed running git diff --name-status against {merge_base[:12]}: {exc}"
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        return [], f"git diff --name-status failed against {merge_base[:12]}: {detail}"

    tokens = [tok.decode("utf-8", errors="replace") for tok in proc.stdout.split(b"\x00") if tok]
    entries: List[Tuple[str, Optional[str], str]] = []
    idx = 0
    while idx < len(tokens):
        status = tokens[idx]
        idx += 1
        if status.startswith(("R", "C")):
            if idx + 1 >= len(tokens):
                return [], f"Malformed git diff --name-status -z rename record for {status!r}"
            old_p = tokens[idx].replace("\\", "/")
            new_p = tokens[idx + 1].replace("\\", "/")
            idx += 2
            entries.append((status, old_p, new_p))
        else:
            if idx >= len(tokens):
                return [], f"Malformed git diff --name-status -z record for {status!r}"
            path_p = tokens[idx].replace("\\", "/")
            idx += 1
            old_p = None if status == "A" else path_p
            entries.append((status, old_p, path_p))
    return entries, None


def _git_show_text(root: Path, rev: str, rel_posix: str) -> Optional[str]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "show", f"{rev}:{rel_posix}"],
            capture_output=True,
            check=False,
            timeout=15.0,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8-sig", errors="replace")


def _iter_assigned_target_names(target: ast.AST) -> List[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        out: List[str] = []
        for elt in target.elts:
            out.extend(_iter_assigned_target_names(elt))
        return out
    return []


def _is_allowlist_expr(node: ast.AST) -> bool:
    if isinstance(node, (ast.Tuple, ast.Set)):
        return True
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _ALLOWLIST_CALL_NAMES


def _extract_func_defaults(node: ast.FunctionDef | ast.AsyncFunctionDef) -> Dict[str, str]:
    out: Dict[str, str] = {}
    pos_args = list(node.args.posonlyargs) + list(node.args.args)
    defaults = list(node.args.defaults)
    offset = len(pos_args) - len(defaults)
    for idx, default_expr in enumerate(defaults):
        out[pos_args[offset + idx].arg] = ast.dump(default_expr, include_attributes=False)
    for kw_arg, kw_def in zip(node.args.kwonlyargs, node.args.kw_defaults):
        if kw_def is not None:
            out[kw_arg.arg] = ast.dump(kw_def, include_attributes=False)
    return out


def _is_enum_class(node: ast.ClassDef, known_enums: Set[str]) -> bool:
    for base in node.bases:
        if isinstance(base, ast.Name) and (base.id in _ENUM_BASE_NAMES or base.id in known_enums):
            return True
        if isinstance(base, ast.Attribute) and base.attr in _ENUM_BASE_NAMES:
            return True
    return False


def _extract_public_api_snapshot(
    source: str,
    filename: str,
) -> Tuple[
    Dict[str, int],
    Dict[str, int],
    Dict[str, Tuple[str, int, bool]],
    Dict[str, Tuple[Dict[str, str], int]],
    Dict[str, Tuple[int, Dict[str, Tuple[str, int]]]],
]:
    tree = ast.parse(source, filename=filename)
    funcs: Dict[str, int] = {}
    classes: Dict[str, int] = {}
    consts: Dict[str, Tuple[str, int, bool]] = {}
    func_defaults: Dict[str, Tuple[Dict[str, str], int]] = {}
    enums: Dict[str, Tuple[int, Dict[str, Tuple[str, int]]]] = {}
    known_enums: Set[str] = set()

    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not stmt.name.startswith("_"):
                funcs[stmt.name] = stmt.lineno
                func_defaults[stmt.name] = (_extract_func_defaults(stmt), stmt.lineno)
        elif isinstance(stmt, ast.ClassDef):
            if not stmt.name.startswith("_"):
                classes[stmt.name] = stmt.lineno
                is_enum = _is_enum_class(stmt, known_enums)
                if is_enum:
                    known_enums.add(stmt.name)
                members: Dict[str, Tuple[str, int]] = {}
                for member in stmt.body:
                    if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        if not member.name.startswith("_") or member.name in ("__init__", "__call__"):
                            func_defaults[f"{stmt.name}.{member.name}"] = (
                                _extract_func_defaults(member),
                                member.lineno,
                            )
                    elif is_enum and isinstance(member, ast.Assign):
                        val_dump = ast.dump(member.value, include_attributes=False)
                        for target in member.targets:
                            for mname in _iter_assigned_target_names(target):
                                if not mname.startswith("_"):
                                    members[mname] = (val_dump, member.lineno)
                    elif (
                        is_enum
                        and isinstance(member, ast.AnnAssign)
                        and isinstance(member.target, ast.Name)
                        and member.value is not None
                        and not member.target.id.startswith("_")
                    ):
                        members[member.target.id] = (
                            ast.dump(member.value, include_attributes=False),
                            member.lineno,
                        )
                if is_enum:
                    enums[stmt.name] = (stmt.lineno, members)
        elif isinstance(stmt, ast.Assign):
            val_dump = ast.dump(stmt.value, include_attributes=False)
            is_allowlist = _is_allowlist_expr(stmt.value)
            for target in stmt.targets:
                for name in _iter_assigned_target_names(target):
                    if _UPPER_SNAKE_RE.match(name):
                        consts[name] = (val_dump, stmt.lineno, is_allowlist)
        elif isinstance(stmt, ast.AnnAssign):
            if (
                isinstance(stmt.target, ast.Name)
                and stmt.value is not None
                and _UPPER_SNAKE_RE.match(stmt.target.id)
            ):
                consts[stmt.target.id] = (
                    ast.dump(stmt.value, include_attributes=False),
                    stmt.lineno,
                    _is_allowlist_expr(stmt.value),
                )
    return funcs, classes, consts, func_defaults, enums


def _extract_top_level_public_symbols(
    source: str,
    filename: str,
) -> Tuple[Dict[str, int], Dict[str, int], Dict[str, Tuple[str, int]]]:
    funcs, classes, consts, _fdefs, _enums = _extract_public_api_snapshot(source, filename)
    return funcs, classes, {k: (v[0], v[1]) for k, v in consts.items()}


def _load_sdid_ack_manifest(
    root: Path,
    spec_path: Path,
    expected_diff_sha: str,
    explicit_manifest: Optional[Path | str],
) -> Optional[Dict[str, Any]]:
    if explicit_manifest is not None:
        raw_mp = Path(explicit_manifest)
        cand = raw_mp.resolve() if raw_mp.is_absolute() else (root / raw_mp).resolve()
        label = str(explicit_manifest)
        if not cand.is_file():
            raise SpecGuardError(f"[SpecApiDrift] no_spec_change manifest does not exist: {label}")
    else:
        cand = spec_path / SDID_ACK_FILENAME
        if not cand.is_file():
            return None
        label = cand.relative_to(root).as_posix()

    try:
        data = json.loads(cand.read_text(encoding="utf-8"), parse_constant=_reject_non_finite_json)
    except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
        raise SpecGuardError(f"[SpecApiDrift] Failed reading no_spec_change manifest {label}: {exc}") from exc

    if not isinstance(data, dict):
        raise SpecGuardError(f"[SpecApiDrift] no_spec_change manifest {label} must contain a JSON object")

    raw_sha = data.get("diff_sha256")
    if not isinstance(raw_sha, str) or not SHA256_HEX_RE.match(raw_sha.strip()):
        raise SpecGuardError(
            f"[SpecApiDrift] no_spec_change manifest {label} is missing valid 64-char hex 'diff_sha256' "
            f"(expected {expected_diff_sha})"
        )
    actual_sha = raw_sha.strip()
    if actual_sha != expected_diff_sha:
        raise SpecGuardError(
            f"[SpecApiDrift] Stale or mismatched diff_sha256 in {label}: "
            f"manifest has {actual_sha}, expected {expected_diff_sha}"
        )

    raw_nsc = data.get("no_spec_change")
    rationale = ""
    if isinstance(raw_nsc, str) and raw_nsc.strip():
        rationale = raw_nsc.strip()
    elif raw_nsc is True and isinstance(data.get("rationale"), str) and data["rationale"].strip():
        rationale = data["rationale"].strip()
    else:
        raise SpecGuardError(
            f"[SpecApiDrift] no_spec_change manifest {label} must provide a non-empty string 'no_spec_change' "
            "rationale (or no_spec_change=true with non-empty string 'rationale')"
        )

    covered_nodes: Optional[Set[str]] = None
    if "nodes" in data and data["nodes"] is not None:
        raw_nodes = data["nodes"]
        if (
            not isinstance(raw_nodes, list)
            or not raw_nodes
            or not all(isinstance(n, str) and n.strip() for n in raw_nodes)
        ):
            raise SpecGuardError(
                f"[SpecApiDrift] no_spec_change manifest {label} field 'nodes' must be a non-empty list of strings"
            )
        covered_nodes = {n.strip() for n in raw_nodes}

    return {
        "source": label,
        "diff_sha256": actual_sha,
        "rationale": rationale,
        "nodes": covered_nodes,
    }


def _git_diff_added_text(root: Path, merge_base: str, rel_posix: str) -> str:
    cmd = ["git", "-C", str(root), "-c", "core.quotepath=false", "diff", "--no-ext-diff", "--unified=0", merge_base, "HEAD", "--", rel_posix]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False, timeout=15.0)
    except (OSError, subprocess.SubprocessError):
        return ""
    if proc.returncode != 0:
        return ""
    return "\n".join(ln[1:] for ln in proc.stdout.splitlines() if ln.startswith("+") and not ln.startswith("+++"))


def _spec_doc_mentions_drift(text: str, node_id: str, rel_posix: str, symbol: str) -> bool:
    if rel_posix in text:
        return True
    base_name = Path(rel_posix).name
    if re.search(rf"(?<![A-Za-z0-9_]){re.escape(base_name)}(?![A-Za-z0-9_])", text):
        return True
    if re.search(rf"(?<![A-Za-z0-9_]){re.escape(node_id)}(?![A-Za-z0-9_])", text):
        return True
    candidates = [symbol]
    base_sym = symbol.split("(", 1)[0]
    if base_sym and base_sym not in candidates:
        candidates.append(base_sym)
    if "." in base_sym:
        owner, member = base_sym.split(".", 1)
        if owner and owner not in candidates:
            candidates.append(owner)
        if member and len(member) >= 3 and member not in ("__init__", "__call__") and member not in candidates:
            candidates.append(member)
    for cand in candidates:
        if re.search(rf"(?<![A-Za-z0-9_]){re.escape(cand)}(?![A-Za-z0-9_])", text):
            return True
    return False


def audit_spec_api_drift_impl(
    repo_root: Path,
    *,
    base_ref: str,
    validate_spec_fn: Callable[..., Dict[str, Any]],
    spec_dir: Optional[str] = None,
    no_spec_change_manifest: Optional[Path | str] = None,
    config: Optional[ProjectConfig] = None,
) -> List[str]:
    """Fail closed when `<merge-base>..HEAD` adds public API symbols or modifies `UPPER_SNAKE_CASE` constants without spec sync.

    Detects inside owned `module_globs`:
      - newly added top-level public functions or classes (`FunctionDef`, `AsyncFunctionDef`, `ClassDef` not starting with `_`),
      - added or modified top-level `UPPER_SNAKE_CASE` module-level constant assignments (`Assign` / `AnnAssign`).
    Requires either a matching `spec/` update in `<merge-base>..HEAD` covering the owning node's
    `CAP-*`/`CONTRACT-*`/`DEC-*` (or any updated `spec/` doc mentioning the node ID, module, or symbol),
    OR an explicit diff-SHA-256-bound `no_spec_change` rationale manifest.
    """
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir

    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="api_drift")
    except SpecGuardError as exc:
        return [f"[SpecApiDrift] {exc}"]
    if not spec_path.is_dir():
        return [f"[SpecApiDrift] Spec directory does not exist: {eff_spec_dir}"]
    spec_rel = spec_path.relative_to(root).as_posix()

    validated = validate_spec_fn(root, spec_dir=eff_spec_dir, config=cfg)
    if not validated["ok"]:
        return list(validated["errors"])

    merge_base, mb_err = resolve_merge_base(root, base_ref)
    if mb_err is not None or merge_base is None:
        return [f"[SpecApiDrift] {mb_err}"]

    excludes = [spec_rel, f"{spec_rel}/{SDID_ACK_FILENAME}"]
    try:
        _pp, pending_rel_drift, _sp, _sr = resolve_pending_dir(root, cfg, eff_spec_dir, None)
        excludes.append(pending_rel_drift)
    except SpecGuardError as exc:
        return [f"[SpecApiDrift] {exc}"]
    if no_spec_change_manifest is not None:
        raw_mp = Path(no_spec_change_manifest)
        resolved_mp = raw_mp.resolve() if raw_mp.is_absolute() else (root / raw_mp).resolve()
        try:
            excludes.append(resolved_mp.relative_to(root).as_posix())
        except ValueError:
            pass

    expected_diff_sha, sha_err = compute_merge_base_diff_sha256(root, merge_base, exclude_relpaths=excludes)
    if sha_err is not None or expected_diff_sha is None:
        return [f"[SpecApiDrift] {sha_err}"]

    ack_obj: Optional[Dict[str, Any]] = None
    ack_err: Optional[str] = None
    try:
        ack_obj = _load_sdid_ack_manifest(root, spec_path, expected_diff_sha, no_spec_change_manifest)
    except SpecGuardError as exc:
        ack_err = str(exc)
    if no_spec_change_manifest is not None and ack_err is not None:
        return [ack_err]

    diff_entries, ns_err = _collect_merge_base_name_status(root, merge_base)
    if ns_err is not None:
        return [f"[SpecApiDrift] {ns_err}"]

    nodes_by_id: Dict[str, Dict[str, Any]] = validated["nodes"]
    caps_by_id: Dict[str, Dict[str, Any]] = validated["capabilities"]
    decs_by_id: Dict[str, Dict[str, Any]] = validated["decisions"]
    hazards_by_id: Dict[str, Dict[str, Any]] = validated.get("hazards") or {}

    node_globs: Dict[str, Tuple[str, ...]] = {
        nid: tuple(node.get("module_globs") or ())
        for nid, node in sorted(nodes_by_id.items())
        if node.get("module_globs")
    }
    if not node_globs:
        return []

    def _matching_nodes(rel_posix: str) -> List[str]:
        return sorted(nid for nid, globs in node_globs.items() if any(match_module_glob(rel_posix, g) for g in globs))

    spec_prefixes = [f"{spec_rel}/"]
    if cfg.spec.hazards_dir is not None:
        try:
            haz_path = resolve_inside_root(cfg.spec.hazards_dir, root, field="hazards_dir", source="api_drift")
            haz_prefix = f"{haz_path.relative_to(root).as_posix()}/"
            if haz_prefix not in spec_prefixes:
                spec_prefixes.append(haz_prefix)
        except SpecGuardError:
            pass

    ignored_spec_names = {"SPEC_INDEX.md", "spec_graph.json", SDID_ACK_FILENAME}
    changed_spec_files: List[str] = []
    for status, _old_p, new_p in diff_entries:
        if status == "D":
            continue
        if any(new_p.startswith(pfx) for pfx in spec_prefixes) and Path(new_p).name not in ignored_spec_names:
            changed_spec_files.append(new_p)
    changed_spec_set = set(changed_spec_files)

    # Precompute node-scoped spec docs (excluding shared schemas & shared ADRs from blanket waivers)
    node_caps: Dict[str, Set[str]] = {
        nid: set(node.get("capabilities") or ()) | {cid for cid, cap in caps_by_id.items() if cap.get("owner_node") == nid}
        for nid, node in nodes_by_id.items()
    }
    schema_nodes: Dict[str, Set[str]] = {}
    dec_nodes: Dict[str, Set[str]] = {}
    node_decs: Dict[str, Set[str]] = {}
    for nid, cap_ids in node_caps.items():
        dids: Set[str] = set()
        for cid in cap_ids:
            cap = caps_by_id.get(cid)
            if cap:
                for sp in cap.get("schemas") or ():
                    schema_nodes.setdefault(sp, set()).add(nid)
                dids.update(cap.get("decisions") or ())
        for did, dec in decs_by_id.items():
            if set(dec.get("capabilities") or ()) & cap_ids:
                dids.add(did)
        node_decs[nid] = dids
        for did in dids:
            dec_nodes.setdefault(did, set()).add(nid)

    shared_schema_paths: Set[str] = {sp for sp, nids in schema_nodes.items() if len(nids) > 1}
    linked_spec_paths: Dict[str, Set[str]] = {}
    linked_spec_hints: Dict[str, str] = {}
    for nid in nodes_by_id:
        paths: Set[str] = set()
        hint_ids: List[str] = []
        cap_ids = node_caps[nid]
        for cid in sorted(cap_ids):
            cap = caps_by_id.get(cid)
            if not cap:
                continue
            hint_ids.append(cid)
            paths.add(cap["path"])
            paths.update(cap.get("contracts") or ())
            for sp in cap.get("schemas") or ():
                if sp not in shared_schema_paths and len(schema_nodes.get(sp, ())) == 1:
                    paths.add(sp)
        for did in sorted(node_decs[nid]):
            dec = decs_by_id.get(did)
            if dec and len(dec_nodes.get(did, ())) == 1:
                paths.add(dec["path"])
                hint_ids.append(did)
        for hid, haz in hazards_by_id.items():
            if nid in (haz.get("affected_nodes") or ()) or (set(haz.get("capabilities") or ()) & cap_ids):
                paths.add(haz["path"])
                paths.update(haz.get("mitigating_contracts") or ())
                hint_ids.append(hid)
        linked_spec_paths[nid] = paths
        linked_spec_hints[nid] = ", ".join(hint_ids) if hint_ids else f"{spec_rel}/"

    changed_spec_added_texts: Dict[str, str] = {}

    def _get_spec_added_text(sp: str) -> str:
        if sp not in changed_spec_added_texts:
            changed_spec_added_texts[sp] = _git_diff_added_text(root, merge_base, sp)
        return changed_spec_added_texts[sp]

    violations: List[str] = []
    drift_items: List[Tuple[str, int, str, str, str]] = []

    for status, old_p, new_p in diff_entries:
        if status == "D" or not new_p.endswith(".py"):
            continue
        owning_nodes = _matching_nodes(new_p)
        if not owning_nodes:
            continue

        new_src = _git_show_text(root, "HEAD", new_p)
        if new_src is None:
            violations.append(f"[SpecApiDrift] Unable to read HEAD:{new_p} from git")
            continue
        try:
            new_funcs, new_classes, new_consts, new_fdefs, new_enums = _extract_public_api_snapshot(new_src, new_p)
        except SyntaxError as exc:
            violations.append(f"[SpecApiDrift] SyntaxError in HEAD:{new_p}:{exc.lineno}: {exc.msg}")
            continue

        old_funcs: Dict[str, int] = {}
        old_classes: Dict[str, int] = {}
        old_consts: Dict[str, Tuple[str, int, bool]] = {}
        old_fdefs: Dict[str, Tuple[Dict[str, str], int]] = {}
        old_enums: Dict[str, Tuple[int, Dict[str, Tuple[str, int]]]] = {}
        if old_p is not None and not status.startswith("C"):
            old_src = _git_show_text(root, merge_base, old_p)
            if old_src is not None:
                try:
                    old_funcs, old_classes, old_consts, old_fdefs, old_enums = _extract_public_api_snapshot(
                        old_src, old_p
                    )
                except SyntaxError:
                    old_funcs, old_classes, old_consts, old_fdefs, old_enums = {}, {}, {}, {}, {}

        changed_symbols: List[Tuple[int, str, str]] = []
        for fname, lineno in sorted(new_funcs.items()):
            if fname not in old_funcs:
                changed_symbols.append((lineno, "func", fname))
        for cname, lineno in sorted(new_classes.items()):
            if cname not in old_classes:
                changed_symbols.append((lineno, "class", cname))
        for kname, (new_val, lineno, _is_allow) in sorted(new_consts.items()):
            if kname not in old_consts or old_consts[kname][0] != new_val:
                changed_symbols.append((lineno, "const", kname))
        for kname, (_old_val, _old_lineno, was_allow) in sorted(old_consts.items()):
            if was_allow and kname not in new_consts:
                changed_symbols.append((1, "allowlist", kname))
        for fn_key, (new_defs, lineno) in sorted(new_fdefs.items()):
            if fn_key not in old_fdefs:
                continue
            old_defs = old_fdefs[fn_key][0]
            if old_defs != new_defs:
                for pname in sorted(set(old_defs.keys()) | set(new_defs.keys())):
                    if old_defs.get(pname) != new_defs.get(pname):
                        changed_symbols.append((lineno, "default_param", f"{fn_key}({pname})"))
        for ename, (class_lineno, new_members) in sorted(new_enums.items()):
            if ename not in old_classes:
                continue
            old_members = old_enums[ename][1] if ename in old_enums else {}
            for mname in sorted(set(old_members.keys()) | set(new_members.keys())):
                if mname not in old_members:
                    changed_symbols.append((new_members[mname][1], "enum", f"{ename}.{mname}"))
                elif mname not in new_members:
                    changed_symbols.append((class_lineno, "enum", f"{ename}.{mname}"))
                elif old_members[mname][0] != new_members[mname][0]:
                    changed_symbols.append((new_members[mname][1], "enum", f"{ename}.{mname}"))
        for ename, (_old_lineno, old_members) in sorted(old_enums.items()):
            if ename in new_classes and ename not in new_enums:
                class_lineno = new_classes[ename]
                for mname in sorted(old_members):
                    changed_symbols.append((class_lineno, "enum", f"{ename}.{mname}"))

        for lineno, kind, sym in sorted(changed_symbols):
            for nid in owning_nodes:
                drift_items.append((new_p, lineno, kind, sym, nid))

    if not drift_items:
        return violations

    mention_candidate_files = [
        sp for sp in changed_spec_files if sp not in shared_schema_paths and not sp.endswith(".schema.json")
    ]
    unresolved: List[Tuple[str, int, str, str, str]] = []
    for rel_p, lineno, kind, sym, nid in drift_items:
        if linked_spec_paths.get(nid, set()) & changed_spec_set:
            continue
        if any(_spec_doc_mentions_drift(_get_spec_added_text(sp), nid, rel_p, sym) for sp in mention_candidate_files):
            continue
        if ack_obj is not None and (ack_obj["nodes"] is None or nid in ack_obj["nodes"]):
            continue
        unresolved.append((rel_p, lineno, kind, sym, nid))

    if unresolved:
        if ack_err is not None:
            violations.append(ack_err)
        for rel_p, lineno, kind, sym, nid in unresolved:
            violations.append(
                f"[SpecApiDrift] {rel_p}:{lineno} ({kind} `{sym}`, node '{nid}') changed since {base_ref} "
                f"without matching {spec_rel}/ update (linked: {linked_spec_hints[nid]}) or "
                f"diff-SHA-bound no_spec_change ack (diff_sha256={expected_diff_sha})"
            )

    return violations


def audit_unmapped_source_roots_impl(
    repo_root: Path,
    *,
    validate_system_graph_fn: Callable[[Path, Path, str, List[str]], Dict[str, Dict[str, Any]]],
    spec_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
) -> List[str]:
    """Fail closed when top-level polyglot source roots carry unmapped non-Python source files.

    Detects top-level directories containing a recognized project manifest (`Cargo.toml`, `go.mod`,
    `package.json`, `pom.xml`, `build.gradle`, `pyproject.toml`, `CMakeLists.txt`, etc.) AND source
    files (`.rs`, `.ts`, `.tsx`, `.js`, `.jsx`, `.go`, `.java`, `.cpp`, `.c`, `.h`, `.hpp`, etc.)
    not covered by `spec.source_extensions`, any node's `module_globs` in `system_graph.json`, or
    `spec.module_coverage_ignore_globs`.
    """
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    errors: List[str] = []

    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="polyglot_roots")
    except SpecGuardError as exc:
        return [f"[SpecUnmappedSourceRoot] {exc}"]
    if not spec_path.is_dir():
        return [f"[SpecUnmappedSourceRoot] Spec directory does not exist: {eff_spec_dir}"]

    spec_rel = spec_path.relative_to(root).as_posix()
    nodes_by_id = validate_system_graph_fn(spec_path, root, spec_rel, errors)
    if errors:
        return errors

    all_node_globs: Tuple[str, ...] = tuple(
        g
        for nid in sorted(nodes_by_id)
        for g in (nodes_by_id[nid].get("module_globs") or ())
    )
    configured_exts = {ext.lower() for ext in cfg.spec.source_extensions}
    ignore_globs = cfg.spec.module_coverage_ignore_globs
    polyglot_ext_set = {ext.lower() for ext in POLYGLOT_SOURCE_EXTENSIONS}
    walk_skip_dirs = set(cfg.rule0.skip_dirs) | set(_POLYGLOT_BUILD_SKIP_DIRS)

    skip_top_dirs: Set[str] = set(_DEFAULT_NON_CODE_TOP_DIRS) | set(cfg.rule0.skip_dirs)
    skip_top_dirs.add(spec_rel.split("/", 1)[0])
    for td in cfg.test_audit.test_dirs:
        top = str(td or "").replace("\\", "/").strip("/").split("/", 1)[0]
        if top:
            skip_top_dirs.add(top)
    if cfg.spec.hazards_dir:
        haz_top = str(cfg.spec.hazards_dir).replace("\\", "/").strip("/").split("/", 1)[0]
        if haz_top:
            skip_top_dirs.add(haz_top)

    def _scan_unmapped_in_dir(scan_dir: Path, *, prune_dirs: frozenset[Path] | Set[Path] = frozenset()) -> Tuple[List[str], List[str]]:
        unmapped_files: List[str] = []
        unmapped_exts: Set[str] = set()
        for dirpath, dirnames, filenames in os.walk(scan_dir, followlinks=False):
            cur = Path(dirpath)
            dirnames[:] = sorted(
                d
                for d in dirnames
                if not d.startswith(".")
                and d not in walk_skip_dirs
                and not (cur == root and d in skip_top_dirs)
                and (cur / d) not in prune_dirs
                and not (cur / d).is_symlink()
            )
            for fn in sorted(filenames):
                ext = Path(fn).suffix.lower()
                if ext not in polyglot_ext_set or ext in configured_exts:
                    continue
                cand = cur / fn
                if cand.is_symlink():
                    continue
                rel = cand.relative_to(root).as_posix()
                if any(match_module_glob(rel, pat) for pat in ignore_globs):
                    continue
                if any(match_module_glob(rel, g) for g in all_node_globs):
                    continue
                unmapped_files.append(rel)
                unmapped_exts.add(ext)
        return unmapped_files, sorted(unmapped_exts)

    def _format_root_violation(scope_label: str, manifests: Sequence[str], unmapped: Sequence[str], exts: Sequence[str]) -> str:
        return (
            f"[SpecUnmappedSourceRoot] {scope_label} "
            f"(manifest(s): {', '.join(manifests)}) contains {len(unmapped)} unmapped source file(s) "
            f"with extension(s) {list(exts)} (e.g. {unmapped[0]}) not covered by "
            f"spec.source_extensions, {spec_rel}/architecture/system_graph.json module_globs, "
            "or spec.module_coverage_ignore_globs"
        )

    violations: List[str] = []
    claimed_subroots: Set[Path] = set()
    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        if not entry.is_dir() or entry.is_symlink():
            continue
        dir_name = entry.name
        if dir_name.startswith(".") or dir_name in skip_top_dirs or dir_name in walk_skip_dirs:
            continue
        manifests = [m for m in POLYGLOT_PROJECT_MANIFESTS if (entry / m).is_file()]
        if manifests:
            claimed_subroots.add(entry)
            unmapped_files, sorted_exts = _scan_unmapped_in_dir(entry)
            if unmapped_files:
                violations.append(_format_root_violation(f"Top-level directory '{dir_name}/'", manifests, unmapped_files, sorted_exts))
            continue

        for sub_entry in sorted(entry.iterdir(), key=lambda p: p.name):
            if not sub_entry.is_dir() or sub_entry.is_symlink():
                continue
            sub_name = sub_entry.name
            if sub_name.startswith(".") or sub_name in walk_skip_dirs:
                continue
            sub_manifests = [m for m in POLYGLOT_PROJECT_MANIFESTS if (sub_entry / m).is_file()]
            if not sub_manifests:
                continue
            claimed_subroots.add(sub_entry)
            unmapped_files, sorted_exts = _scan_unmapped_in_dir(sub_entry)
            if unmapped_files:
                violations.append(
                    _format_root_violation(f"Workspace directory '{dir_name}/{sub_name}/'", sub_manifests, unmapped_files, sorted_exts)
                )

    root_manifests = [m for m in POLYGLOT_PROJECT_MANIFESTS if (root / m).is_file()]
    if root_manifests:
        unmapped_root_files, root_exts = _scan_unmapped_in_dir(root, prune_dirs=claimed_subroots)
        if unmapped_root_files:
            violations.append(_format_root_violation("Repository root './'", root_manifests, unmapped_root_files, root_exts))

    return violations


def render_compiled_index(validated: Mapping[str, Any]) -> Tuple[str, str]:
    """Deterministically render `(spec_graph.json, SPEC_INDEX.md)` strings from validated spec state."""
    if not validated.get("ok"):
        raise SpecGuardError("Cannot compile index from invalid spec state")

    nodes = [validated["nodes"][k] for k in sorted(validated["nodes"])]
    schemas = [validated["schemas"][k] for k in sorted(validated["schemas"])]
    capabilities = [validated["capabilities"][k] for k in sorted(validated["capabilities"])]
    decisions = [validated["decisions"][k] for k in sorted(validated["decisions"])]
    contracts = list(validated["contracts"])
    coverage = validated["coverage"]
    pending_decisions = list(validated.get("pending_decisions") or ())
    hazards_map = validated.get("hazards") or {}
    hazards_list = sorted(
        hazards_map.values(),
        key=lambda h: (HAZARD_SEVERITY_ORDER.get(h["severity"], 99), h["id"]),
    )

    anti_specs: List[Dict[str, str]] = []
    for dec in decisions:
        for anti in dec["anti_specs"]:
            anti_specs.append({"decision_id": dec["id"], "status": dec["status"], "anti_spec": anti})
    anti_specs.sort(key=lambda item: (item["decision_id"], item["anti_spec"]))

    graph_payload: Dict[str, Any] = {
        "schema_version": "1.0",
        "spec_dir": validated["spec_dir"],
        "nodes": nodes,
        "schemas": schemas,
        "capabilities": capabilities,
        "decisions": decisions,
        "contracts": contracts,
        "anti_specs": anti_specs,
        "pending_decisions": pending_decisions,
        "coverage": coverage,
    }
    if hazards_list:
        graph_payload["hazards"] = hazards_list
    graph_json = json.dumps(graph_payload, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n"

    lines: List[str] = [
        "# Clean-Room Specification Index",
        "",
        "> Deterministic compiled index generated by `rule0/spec.py --compile-index`. Do not edit by hand.",
        "",
        "## System Nodes",
        "",
        "| ID | Name | Tier | Depends On | Forbidden Deps | Capabilities | Purpose |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for node in nodes:
        lines.append(
            f"| `{md_cell(node['id'])}` | {md_cell(node['name'])} | `{md_cell(node['tier'])}` | "
            f"{md_cell(', '.join(node['depends_on']) or '-')} | "
            f"{md_cell(', '.join(node['forbidden_deps']) or '-')} | "
            f"{md_cell(', '.join(node['capabilities']) or '-')} | {md_cell(node['purpose'])} |"
        )

    lines.extend(
        [
            "",
            "## Schemas",
            "",
            "| Path | Title | Type | Properties |",
            "| :--- | :--- | :--- | :--- |",
        ]
    )
    for sch in schemas:
        lines.append(
            f"| `{md_cell(sch['path'])}` | {md_cell(sch['title'])} | `{md_cell(sch['type'])}` | "
            f"{md_cell(', '.join(sch['properties']) or '-')} |"
        )

    lines.extend(
        [
            "",
            "## Capabilities",
            "",
            "| ID | Title | Status | Owner Node | Tier | Schemas | Decisions | Contracts |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for cap in capabilities:
        lines.append(
            f"| `{md_cell(cap['id'])}` | {md_cell(cap['title'])} | `{md_cell(cap['status'])}` | "
            f"`{md_cell(cap['owner_node'])}` | `{md_cell(cap['tier'])}` | "
            f"{md_cell(', '.join(cap['schemas']) or '-')} | "
            f"{md_cell(', '.join(cap['decisions']) or '-')} | "
            f"{md_cell(', '.join(cap['contracts']) or '-')} |"
        )

    lines.extend(
        [
            "",
            "## Decisions & Reopen Triggers",
            "",
            "| ID | Title | Status | Capabilities | Evidence Refs | Reopen Triggers |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for dec in decisions:
        lines.append(
            f"| `{md_cell(dec['id'])}` | {md_cell(dec['title'])} | `{md_cell(dec['status'])}` | "
            f"{md_cell(', '.join(dec['capabilities']) or '-')} | "
            f"{md_cell(', '.join(dec['evidence_refs']))} | "
            f"{md_cell('; '.join(dec['reopen_triggers']))} |"
        )
    lines.extend(render_decision_lineage_and_alternatives_index_lines(decisions, md_cell))

    lines.extend(
        [
            "",
            "## Pending Decisions & Open Questions",
            "",
            "| Decision ID | Kind | Item | Blocking For | Default In Code | Options | Tracking Issue |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for item in pending_decisions:
        tracking = md_cell(str(item.get("tracking_issue") or "-"))
        item_label = (
            f"{item['item_id']}: {item['summary']}"
            if item["kind"] == "open_question"
            else item["summary"]
        )
        lines.append(
            f"| `{md_cell(item['decision_id'])}` | `{md_cell(item['kind'])}` | "
            f"{md_cell(item_label)} | `{md_cell(item['blocking_for'])}` | "
            f"{md_cell(item['default_in_code'])} | "
            f"{md_cell('; '.join(item['options']))} | {tracking} |"
        )

    lines.extend(
        [
            "",
            "## Anti-Spec Registry",
            "",
            "| Decision ID | Status | Anti-Spec (Do Not Rebuild) |",
            "| :--- | :--- | :--- |",
        ]
    )
    for anti in anti_specs:
        lines.append(
            f"| `{md_cell(anti['decision_id'])}` | `{md_cell(anti['status'])}` | "
            f"{md_cell(anti['anti_spec'])} |"
        )

    if hazards_list:
        lines.extend(
            [
                "",
                "## Hazard / FMEA Registry",
                "",
                "| ID | Severity | Status | Affected Nodes | Title | Mitigated By (DEC) | Verification Tests | Tracking Issues |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for haz in hazards_list:
            lines.append(
                f"| `{md_cell(haz['id'])}` | `{md_cell(haz['severity'])}` | `{md_cell(haz['status'])}` | "
                f"{md_cell(', '.join(haz['affected_nodes']) or '-')} | "
                f"{md_cell(haz['title'])} | "
                f"{md_cell(', '.join(haz['mitigated_by_decisions']) or '-')} | "
                f"{md_cell(', '.join(haz['verification_tests']) or '-')} | "
                f"{md_cell(', '.join(haz['tracking_issues']) or '-')} |"
            )

    lines.extend(
        [
            "",
            "## Historical PR / Issue Reconstruction Traceability",
            "",
            "| Source Type | Ref | Capabilities | Decisions |",
            "| :--- | :--- | :--- | :--- |",
        ]
    )
    for issue_ref in coverage["source_issues"]:
        bucket = coverage["issues"][issue_ref]
        lines.append(
            f"| `issue` | `{md_cell(issue_ref)}` | "
            f"{md_cell(', '.join(bucket['capabilities']) or '-')} | "
            f"{md_cell(', '.join(bucket['decisions']) or '-')} |"
        )
    for pr_ref in coverage["source_prs"]:
        bucket = coverage["prs"][pr_ref]
        lines.append(
            f"| `pr` | `{md_cell(pr_ref)}` | "
            f"{md_cell(', '.join(bucket['capabilities']) or '-')} | "
            f"{md_cell(', '.join(bucket['decisions']) or '-')} |"
        )

    lines.append("")
    return graph_json, "\n".join(lines)


def _git_ls_tree_files(root: Path, rev: str, rel_paths: Sequence[str]) -> Tuple[Set[str], Optional[str]]:
    cmd = ["git", "-C", str(root), "-c", "core.quotepath=false", "ls-tree", "-r", "--name-only", rev, "--", *rel_paths]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False, timeout=15.0)
    except (OSError, subprocess.SubprocessError) as exc:
        return set(), f"Failed running git ls-tree at {rev[:12]}: {exc}"
    if proc.returncode != 0:
        return set(), f"git ls-tree failed at {rev[:12]}: {(proc.stderr or proc.stdout or '').strip()}"
    return {ln.strip().replace("\\", "/") for ln in proc.stdout.splitlines() if ln.strip()}, None


def _is_under_strict_src(
    rel_posix: str,
    strict_prefixes: Sequence[str],
    source_exts: Set[str],
    ignore_globs: Sequence[str],
) -> bool:
    if Path(rel_posix).suffix.lower() not in source_exts or any(match_module_glob(rel_posix, pat) for pat in ignore_globs):
        return False
    return any(pfx == "." or rel_posix == pfx or rel_posix.startswith(pfx + "/") for pfx in strict_prefixes)


def audit_spec_first_diff_impl(
    repo_root: Path,
    *,
    validate_spec_fn: Callable[..., Dict[str, Any]],
    base_ref: Optional[str] = None,
    spec_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
    force: bool = False,
    use_cache: bool = True,
) -> List[str]:
    """Fail closed with `[SpecFirstMissingSpec]` when `spec_first` mode adds unspec'd modules/symbols."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    if cfg.spec.workflow_mode != "spec_first" and not force:
        return []
    if base_ref is None or not str(base_ref).strip():
        return ["[SpecFirstMissingSpec] --base-ref is required when spec.workflow_mode == 'spec_first'"]

    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="spec_first")
    except SpecGuardError as exc:
        return [f"[SpecFirstMissingSpec] {exc}"]
    if not spec_path.is_dir():
        return [f"[SpecFirstMissingSpec] Spec directory does not exist: {eff_spec_dir}"]
    spec_rel = spec_path.relative_to(root).as_posix()
    merge_base, mb_err = resolve_merge_base(root, base_ref)
    if mb_err is not None or merge_base is None:
        return [f"[SpecFirstMissingSpec] {mb_err}"]

    strict_prefixes = tuple(str(d).replace("\\", "/").strip("/") for d in cfg.rule0.strict_src_dirs if str(d).strip())
    source_exts = {ext.lower() for ext in cfg.spec.source_extensions}
    ignore_globs = cfg.spec.module_coverage_ignore_globs
    segments = build_spec_first_diff_segments(root, merge_base, str(base_ref))

    # Fast diff pre-filter (DEC-017): inspect git diff --name-status and strict_src symbol additions first.
    precomputed_segments: List[Tuple[str, str, str, List[Tuple[str, Optional[str], str, str]]]] = []
    any_spec_touched = False
    violations: List[str] = []
    for prev_rev, curr_rev, step_label in segments:
        diff_entries, ns_err = (
            collect_worktree_diff_entries(root, prev_rev, cfg.rule0.skip_dirs)
            if curr_rev == "HEAD"
            else _collect_merge_base_name_status(root, prev_rev, curr_rev)
        )
        if ns_err is not None:
            return [f"[SpecFirstMissingSpec] {ns_err}"]
        if diff_touches_any_spec_prefix(diff_entries, spec_rel, cfg):
            any_spec_touched = True
        strict_added: List[Tuple[str, Optional[str], str, str]] = []
        for status, old_p, new_p in diff_entries:
            if status == "D" or not _is_under_strict_src(new_p, strict_prefixes, source_exts, ignore_globs):
                continue
            added_reason: Optional[str] = "new module" if status == "A" else None
            if added_reason is None and new_p.endswith(".py"):
                new_src = read_worktree_or_git_text(root, curr_rev, new_p, _git_show_text)
                if new_src is None:
                    violations.append(f"[SpecFirstMissingSpec] Unable to read {curr_rev[:12]}:{new_p}")
                    continue
                try:
                    new_funcs, new_classes, _nc = _extract_top_level_public_symbols(new_src, new_p)
                except SyntaxError as exc:
                    violations.append(f"[SpecFirstMissingSpec] SyntaxError in {curr_rev[:12]}:{new_p}:{exc.lineno}: {exc.msg}")
                    continue
                old_funcs, old_classes = {}, {}
                if old_p is not None and not status.startswith("C"):
                    old_src = _git_show_text(root, prev_rev, old_p)
                    if old_src is not None:
                        try:
                            old_funcs, old_classes, _oc = _extract_top_level_public_symbols(old_src, old_p)
                        except SyntaxError:
                            old_funcs, old_classes = {}, {}
                added_syms = sorted((set(new_funcs) - set(old_funcs)) | (set(new_classes) - set(old_classes)))
                if added_syms:
                    added_reason = f"new public symbol(s): {', '.join(added_syms)}"
            if added_reason is not None:
                strict_added.append((status, old_p, new_p, added_reason))
        if strict_added:
            precomputed_segments.append((prev_rev, curr_rev, step_label, strict_added))

    has_brownfield_ratchet = cfg.spec.unspecd_node_cap is not None or bool(cfg.spec.spec_first_legacy_nodes)
    can_short_circuit = use_cache and cfg.rule0.use_ast_cache
    if can_short_circuit and not precomputed_segments and not any_spec_touched and not violations and not has_brownfield_ratchet:
        return []

    validated = validate_spec_fn(root, spec_dir=eff_spec_dir, config=cfg, use_cache=use_cache)
    if not validated["ok"]:
        return list(validated["errors"])
    graph_rel = f"{spec_rel}/architecture/system_graph.json"
    if has_brownfield_ratchet and all(p_rev != merge_base for p_rev, _c, _l, _s in precomputed_segments):
        load_git_base_node_ids(root, merge_base, graph_rel, violations, cfg=cfg, step_label=str(base_ref))
    if not precomputed_segments:
        return violations

    nodes_by_id, caps_by_id, decs_by_id = validated["nodes"], validated["capabilities"], validated["decisions"]
    enforced_tiers = set(cfg.spec.spec_first_tiers)
    node_globs = {nid: tuple(n.get("module_globs") or ()) for nid, n in sorted(nodes_by_id.items()) if n.get("module_globs")}
    _all_bindings, unspecd_governed_nodes = compute_node_spec_bindings(
        nodes_by_id, caps_by_id, decs_by_id, spec_first_tiers=cfg.spec.spec_first_tiers
    )
    node_cap_paths, node_all_paths = compute_node_cap_and_all_paths(nodes_by_id, caps_by_id, decs_by_id)

    for prev_rev, curr_rev, step_label, strict_added in precomputed_segments:
        base_spec_files, ls_err = _git_ls_tree_files(root, prev_rev, [spec_rel])
        if ls_err is not None:
            return [f"[SpecFirstMissingSpec] {ls_err}"]
        base_node_ids, base_specd_nodes = load_git_base_node_ids(
            root, prev_rev, graph_rel, violations,
            base_spec_files=base_spec_files, spec_rel=spec_rel, cfg=cfg, step_label=step_label,
        )
        curr_spec_files: Optional[Set[str]] = None
        if curr_rev != "HEAD":
            curr_spec_files, cls_err = _git_ls_tree_files(root, curr_rev, [spec_rel])
            if cls_err is not None:
                return [f"[SpecFirstMissingSpec] {cls_err}"]

        for _status, _old_p, new_p, added_reason in strict_added:
            owning_nodes = sorted(nid for nid, globs in node_globs.items() if any(match_module_glob(new_p, g) for g in globs))
            if not owning_nodes:
                violations.append(f"[SpecFirstMissingSpec] {new_p} ({added_reason}) under strict_src_dirs has no owning node/spec pre-existing at {step_label}")
                continue
            for nid in owning_nodes:
                tier = str(nodes_by_id[nid].get("tier") or "")
                if enforced_tiers and tier not in enforced_tiers:
                    continue
                preexisting = node_all_paths[nid] & base_spec_files
                new_caps = (
                    ((node_cap_paths[nid] & curr_spec_files) - base_spec_files)
                    if curr_spec_files is not None
                    else (node_cap_paths[nid] - base_spec_files)
                )
                if not preexisting:
                    if is_brownfield_exempt_unspecd_node(
                        nid, preexisting_specs=preexisting, unspecd_governed_nodes=unspecd_governed_nodes,
                        base_node_ids=base_node_ids, base_specd_nodes=base_specd_nodes, cfg=cfg,
                    ):
                        continue
                    violations.append(
                        f"[SpecFirstMissingSpec] {new_p} ({added_reason}, node '{nid}', tier '{tier}') has no "
                        f"pre-existing owning CAP-*/DEC-*/CONTRACT-* at {step_label} (spec.workflow_mode='spec_first')"
                    )
                elif new_caps:
                    violations.append(
                        f"[SpecFirstMissingSpec] {new_p} ({added_reason}, node '{nid}', tier '{tier}') introduces "
                        f"new capability spec(s) {sorted(new_caps)} in the same diff instead of landing "
                        f"the spec first at {step_label} (spec.workflow_mode='spec_first')"
                    )
    return violations


def _collect_pending_rationale_by_target(root: Path, cfg: ProjectConfig, spec_dir: str) -> Dict[str, List[Tuple[str, Dict[str, Any], str]]]:
    by_target: Dict[str, List[Tuple[str, Dict[str, Any], str]]] = {}
    try:
        pending_path, _pr, _sp, _sr = resolve_pending_dir(root, cfg, spec_dir, None)
    except SpecGuardError:
        return by_target
    if not pending_path.is_dir():
        return by_target
    for entry in sorted(pending_path.glob("*.md")):
        if entry.is_symlink() or not entry.is_file():
            continue
        rel = entry.relative_to(root).as_posix()
        try:
            parsed = parse_yaml_subset_frontmatter(entry.read_text(encoding="utf-8"), source=rel)
        except (OSError, UnicodeDecodeError, SpecGuardError):
            continue
        targets = parsed.frontmatter.get("targets")
        if isinstance(targets, list):
            for tid in targets:
                if isinstance(tid, str) and tid.strip():
                    by_target.setdefault(tid.strip(), []).append((rel, parsed.frontmatter, parsed.body))
    return by_target


def _find_amendment_rationale_signals(
    *,
    root: Path,
    old_text: str,
    cur_text: str,
    known_triggers: Sequence[str],
    pending_hits: Sequence[Tuple[str, Dict[str, Any], str]],
) -> List[str]:
    added_blob = "\n".join(
        ln[1:]
        for ln in difflib.unified_diff(old_text.splitlines(), cur_text.splitlines(), lineterm="")
        if ln.startswith("+") and not ln.startswith("+++")
    )
    pending_chunks: List[str] = []
    pending_resolved: List[str] = []
    for _p_rel, p_fm, p_body in pending_hits:
        if isinstance(p_fm.get("evidence_refs"), list):
            pending_chunks.extend(str(x) for x in p_fm["evidence_refs"] if isinstance(x, str))
        if isinstance(p_fm.get("resolve_reopen_triggers"), list):
            pending_resolved.extend(str(x) for x in p_fm["resolve_reopen_triggers"] if isinstance(x, str) and x.strip())
        if isinstance(p_fm.get("rationale"), str) and p_fm["rationale"].strip():
            pending_chunks.append(p_fm["rationale"].strip())
        if p_body.strip():
            pending_chunks.append(p_body.strip())

    search_blob = "\n".join([added_blob, *pending_chunks])
    signals: List[str] = []
    seen: Set[str] = set()

    def _add(sig: str) -> None:
        if sig not in seen:
            seen.add(sig)
            signals.append(sig)

    for m in _RUN_REF_RE.finditer(search_blob):
        r_id = m.group(1).rstrip(".,;:`\"')")
        if r_id:
            _add(f"run:{r_id}")
    for m in _TEST_REF_RE.finditer(search_blob):
        t_rel = m.group(1).rstrip(".,;:`\"')")
        if not t_rel:
            continue
        try:
            resolved = resolve_inside_root(t_rel, root, field="amendment_test_ref", source="SpecAmendments")
        except SpecGuardError:
            continue
        if resolved.is_file():
            _add(f"test:{t_rel}")
    lower_blob = search_blob.lower()
    for trig in known_triggers:
        t_clean = trig.strip()
        if t_clean and (t_clean.lower() in lower_blob or t_clean in pending_resolved):
            _add(f"reopen_trigger:{t_clean}")
    for m in _REOPEN_TRIGGER_CITE_RE.finditer(search_blob):
        _add(f"reopen_trigger:{m.group(1).strip()}")
    return signals


def audit_accepted_spec_amendments_impl(
    repo_root: Path,
    *,
    base_ref: str,
    validate_spec_fn: Callable[..., Dict[str, Any]],
    spec_dir: Optional[str] = None,
    hazards_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
    fail_on_unacked: bool = False,
) -> Dict[str, Any]:
    """Audit `provisional -> accepted` / `open -> mitigated` promotions and already-`accepted` amendments."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir

    def _fail(errs: Sequence[str], mb: Optional[str] = None) -> Dict[str, Any]:
        return {"ok": False, "errors": list(errs), "base_ref": base_ref, "merge_base": mb, "conformance_promotions": [], "amended_accepted_specs": []}

    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="SpecAmendments")
    except SpecGuardError as exc:
        return _fail([f"[SpecAmendments] {exc}"])
    if not spec_path.is_dir():
        return _fail([f"[SpecAmendments] Spec directory does not exist: {eff_spec_dir}"])
    spec_rel = spec_path.relative_to(root).as_posix()

    validated = validate_spec_fn(root, spec_dir=eff_spec_dir, hazards_dir=hazards_dir, config=cfg)
    if not validated["ok"]:
        return _fail(validated["errors"])
    merge_base, mb_err = resolve_merge_base(root, base_ref)
    if mb_err is not None or merge_base is None:
        return _fail([f"[SpecAmendments] {mb_err}"])
    diff_entries, ns_err = _collect_merge_base_name_status(root, merge_base)
    if ns_err is not None:
        return _fail([f"[SpecAmendments] {ns_err}"], mb=merge_base)

    new_to_old: Dict[str, Optional[str]] = {new_p: old_p for _st, old_p, new_p in diff_entries}
    pending_by_target = _collect_pending_rationale_by_target(root, cfg, eff_spec_dir)
    decs_by_id, caps_by_id, hazards_by_id = validated["decisions"], validated["capabilities"], validated.get("hazards") or {}
    errors: List[str] = []
    conformance_promotions: List[Dict[str, Any]] = []
    amended_accepted_specs: List[Dict[str, Any]] = []

    all_docs: List[Tuple[str, str, Dict[str, Any]]] = [
        *[("capability", cid, caps_by_id[cid]) for cid in sorted(caps_by_id)],
        *[("decision", did, decs_by_id[did]) for did in sorted(decs_by_id)],
        *[("hazard", hid, hazards_by_id[hid]) for hid in sorted(hazards_by_id)],
    ]
    for kind, doc_id, entry in all_docs:
        rel = entry["path"]
        old_rel = new_to_old.get(rel, rel)
        old_text = _git_show_text(root, merge_base, old_rel) if old_rel is not None else None
        if old_text is None:
            continue
        try:
            cur_text = resolve_inside_root(rel, root, field="spec_path", source="SpecAmendments").read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError, SpecGuardError) as exc:
            errors.append(f"[SpecAmendments] {rel}: {exc}")
            continue
        if cur_text == old_text:
            continue
        try:
            old_fm = parse_yaml_subset_frontmatter(
                old_text,
                source=f"{merge_base[:12]}:{old_rel}",
                flat_mapping_keys=DEC_FLAT_MAPPING_KEYS if kind == "decision" else (),
            ).frontmatter
        except SpecGuardError as exc:
            errors.append(f"[SpecAmendments] {exc}")
            continue

        old_status = str(old_fm.get("status") or "").strip()
        new_status = str(entry.get("status") or "").strip()
        if (kind in ("capability", "decision") and old_status == "provisional" and new_status == "accepted") or (
            kind == "hazard" and old_status == "open" and new_status == "mitigated"
        ):
            vtests = list(entry.get("verification_tests") or ())
            neg_vtests = list(entry.get("negative_verification_tests") or ())
            if not vtests:
                errors.append(f"[SpecVerificationTests] {rel} ({doc_id}): transitioning {old_status!r} -> {new_status!r} requires non-empty existing 'verification_tests'")
            else:
                validate_verification_test_refs(
                    vtests, repo_root=root, rel=rel, prefix="[SpecVerificationTests]", field="verification_tests", errors=errors
                )
            if (kind == "hazard" and new_status == "mitigated") or (
                kind == "decision" and old_status == "provisional" and new_status == "accepted" and entry.get("anti_specs")
            ):
                if not neg_vtests:
                    errors.append(
                        f"[SpecVerificationTests] [SpecNegativeVerificationTest] {rel} ({doc_id}): "
                        f"transitioning {old_status!r} -> {new_status!r} requires non-empty 'negative_verification_tests' "
                        "(node IDs with negative assertions)"
                    )
            if neg_vtests:
                validate_verification_test_refs(
                    neg_vtests,
                    repo_root=root,
                    rel=rel,
                    prefix="[SpecVerificationTests]",
                    field="negative_verification_tests",
                    errors=errors,
                    require_node_id=True,
                    require_negative_assertion=True,
                )
            ev_refs = list(entry.get("evidence_refs") or ())
            if kind == "decision" and not ev_refs:
                errors.append(f"[SpecVerificationTests] {rel} ({doc_id}): transitioning 'provisional' -> 'accepted' requires non-empty 'evidence_refs'")
            promo_entry: Dict[str, Any] = {
                "id": doc_id, "kind": kind, "path": rel, "from_status": old_status, "to_status": new_status,
                "verification_tests": vtests, "evidence_refs": ev_refs,
            }
            if neg_vtests:
                promo_entry["negative_verification_tests"] = neg_vtests
            conformance_promotions.append(promo_entry)
            continue

        if kind in ("capability", "decision") and old_status == "accepted":
            known_triggers: List[str] = []
            if kind == "decision":
                if isinstance(old_fm.get("reopen_triggers"), list):
                    known_triggers.extend(str(t) for t in old_fm["reopen_triggers"] if isinstance(t, str) and t.strip())
            else:
                for did in entry.get("decisions") or ():
                    if did in decs_by_id:
                        known_triggers.extend(decs_by_id[did].get("reopen_triggers") or ())
            signals = _find_amendment_rationale_signals(
                root=root, old_text=old_text, cur_text=cur_text, known_triggers=known_triggers, pending_hits=pending_by_target.get(doc_id, ()),
            )
            has_rationale = bool(signals)
            amended_accepted_specs.append(
                {"id": doc_id, "kind": kind, "path": rel, "from_status": "accepted", "to_status": new_status, "has_evidence_rationale": has_rationale, "rationale_signals": signals}
            )
            if fail_on_unacked and not has_rationale:
                errors.append(
                    f"[SpecAcceptedAmendment] {rel} ({doc_id}): already-accepted spec modified since {base_ref} "
                    "without evidence-backed rationale (cite run:<id>, existing test:<path>, or a reopen_trigger)"
                )

    cap_prefix, dec_prefix = f"{spec_rel}/capabilities/CAP-", f"{spec_rel}/decisions/DEC-"
    for status, old_p, _new_p in diff_entries:
        if status != "D" or old_p is None or not old_p.endswith(".md") or not (old_p.startswith(cap_prefix) or old_p.startswith(dec_prefix)):
            continue
        old_text = _git_show_text(root, merge_base, old_p)
        if old_text is None:
            continue
        try:
            old_fm = parse_yaml_subset_frontmatter(
                old_text,
                source=f"{merge_base[:12]}:{old_p}",
                flat_mapping_keys=DEC_FLAT_MAPPING_KEYS if old_p.startswith(dec_prefix) else (),
            ).frontmatter
        except SpecGuardError:
            continue
        if str(old_fm.get("status") or "").strip() == "accepted":
            doc_id = str(old_fm.get("id") or Path(old_p).stem).strip()
            kind = "capability" if old_p.startswith(cap_prefix) else "decision"
            amended_accepted_specs.append(
                {"id": doc_id, "kind": kind, "path": old_p, "from_status": "accepted", "to_status": "deleted", "has_evidence_rationale": False, "rationale_signals": []}
            )
            if fail_on_unacked:
                errors.append(f"[SpecAcceptedAmendment] {old_p} ({doc_id}): already-accepted spec deleted since {base_ref} without evidence-backed rationale")

    return {
        "ok": not errors,
        "errors": errors,
        "base_ref": base_ref,
        "merge_base": merge_base,
        "conformance_promotions": conformance_promotions,
        "amended_accepted_specs": amended_accepted_specs,
    }



