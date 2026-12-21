"""Glob matching, AST import/coverage audits, hazard readouts, and context slicing for `rule0.spec`.

Pure Python standard library; depends only on `rule0.config` and `rule0._spec_yaml`.
"""

from __future__ import annotations

import ast
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from rule0._spec_yaml import (
    SpecGuardError,
    ensure_path_inside_root,
    normalize_ref_list,
    parse_yaml_subset_frontmatter,
    require_nonempty_str,
    require_str_list,
    resolve_inside_root,
    validate_tracking_issue,
)
from rule0.config import ProjectConfig, SpecConfig, load_config

_RULE0_OK_RE = re.compile(r"#\s*rule0-ok\s*:\s*\S+", re.IGNORECASE)
_UPPER_SNAKE_RE = re.compile(r"^[A-Z][A-Z0-9_]+$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

SDID_ACK_FILENAME = ".sdid_ack.json"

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
                d_path.read_text(encoding="utf-8"), source=d_copy["path"]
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


def _resolve_merge_base(root: Path, base_ref: str) -> Tuple[Optional[str], Optional[str]]:
    clean_ref = str(base_ref or "").strip()
    if not clean_ref or clean_ref.startswith("-"):
        return None, f"Invalid --base-ref value: {base_ref!r}"
    try:
        verify_proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--verify", f"{clean_ref}^{{commit}}"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"Failed running git rev-parse for {clean_ref!r}: {exc}"
    if verify_proc.returncode != 0:
        detail = verify_proc.stderr.strip() or verify_proc.stdout.strip() or "unknown ref"
        return None, f"Cannot resolve --base-ref {clean_ref!r}: {detail}"

    try:
        mb_proc = subprocess.run(
            ["git", "-C", str(root), "merge-base", clean_ref, "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"Failed running git merge-base for {clean_ref!r}: {exc}"
    if mb_proc.returncode != 0 or not mb_proc.stdout.strip():
        detail = mb_proc.stderr.strip() or mb_proc.stdout.strip() or "no common ancestor"
        return None, f"Cannot compute git merge-base between {clean_ref!r} and HEAD: {detail}"
    return mb_proc.stdout.strip(), None


def _compute_merge_base_diff_sha256(
    root: Path,
    merge_base: str,
    *,
    exclude_relpaths: Sequence[str] = (),
) -> Tuple[Optional[str], Optional[str]]:
    cmd = ["git", "-C", str(root), "-c", "core.quotepath=false", "diff", "--no-ext-diff", "--binary", merge_base, "HEAD", "--", "."]
    for rel in sorted({r.replace("\\", "/").lstrip("./") for r in exclude_relpaths if r}):
        cmd.append(f":(exclude){rel}")
    try:
        proc = subprocess.run(cmd, capture_output=True, check=False, timeout=30.0)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"Failed computing git diff SHA-256 against {merge_base[:12]}: {exc}"
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        return None, f"git diff failed computing SHA-256 against {merge_base[:12]}: {detail}"
    return hashlib.sha256(proc.stdout).hexdigest(), None


def compute_spec_diff_sha256(
    repo_root: Path,
    base_ref: str,
    *,
    spec_dir: Optional[str] = None,
    pending_dir: Optional[str] = None,
    no_spec_change_manifest: Optional[Path | str] = None,
    config: Optional[ProjectConfig] = None,
) -> str:
    """Compute canonical SHA-256 of non-spec `<merge-base>..HEAD` changes excluding spec/pending/ack files."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    _pending_path, pending_rel, _spec_path, spec_rel = _resolve_pending_dir(root, cfg, spec_dir, pending_dir)

    merge_base, err = _resolve_merge_base(root, base_ref)
    if err is not None or merge_base is None:
        raise SpecGuardError(err or f"Unable to resolve merge-base for {base_ref!r}")

    excludes = [spec_rel, pending_rel, f"{spec_rel}/{SDID_ACK_FILENAME}"]
    if no_spec_change_manifest is not None:
        mp = Path(no_spec_change_manifest)
        resolved_mp = mp.resolve() if mp.is_absolute() else (root / mp).resolve()
        try:
            excludes.append(resolved_mp.relative_to(root).as_posix())
        except ValueError:
            pass

    digest, diff_err = _compute_merge_base_diff_sha256(root, merge_base, exclude_relpaths=excludes)
    if diff_err is not None or digest is None:
        raise SpecGuardError(diff_err or "Failed computing diff SHA-256")
    return digest


def _collect_merge_base_name_status(
    root: Path,
    merge_base: str,
) -> Tuple[List[Tuple[str, Optional[str], str]], Optional[str]]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "-c", "core.quotepath=false", "diff", "--name-status", "-z", "-M", merge_base, "HEAD"],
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


def _extract_top_level_public_symbols(
    source: str,
    filename: str,
) -> Tuple[Dict[str, int], Dict[str, int], Dict[str, Tuple[str, int]]]:
    tree = ast.parse(source, filename=filename)
    funcs: Dict[str, int] = {}
    classes: Dict[str, int] = {}
    consts: Dict[str, Tuple[str, int]] = {}
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not stmt.name.startswith("_"):
                funcs[stmt.name] = stmt.lineno
        elif isinstance(stmt, ast.ClassDef):
            if not stmt.name.startswith("_"):
                classes[stmt.name] = stmt.lineno
        elif isinstance(stmt, ast.Assign):
            val_dump = ast.dump(stmt.value, include_attributes=False)
            for target in stmt.targets:
                for name in _iter_assigned_target_names(target):
                    if _UPPER_SNAKE_RE.match(name):
                        consts[name] = (val_dump, stmt.lineno)
        elif isinstance(stmt, ast.AnnAssign):
            if (
                isinstance(stmt.target, ast.Name)
                and stmt.value is not None
                and _UPPER_SNAKE_RE.match(stmt.target.id)
            ):
                consts[stmt.target.id] = (ast.dump(stmt.value, include_attributes=False), stmt.lineno)
    return funcs, classes, consts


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
    if not isinstance(raw_sha, str) or not _SHA256_HEX_RE.match(raw_sha.strip()):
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
    if re.search(rf"(?<![A-Za-z0-9_]){re.escape(symbol)}(?![A-Za-z0-9_])", text):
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

    merge_base, mb_err = _resolve_merge_base(root, base_ref)
    if mb_err is not None or merge_base is None:
        return [f"[SpecApiDrift] {mb_err}"]

    excludes = [spec_rel, f"{spec_rel}/{SDID_ACK_FILENAME}"]
    try:
        _pp, pending_rel_drift, _sp, _sr = _resolve_pending_dir(root, cfg, eff_spec_dir, None)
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

    expected_diff_sha, sha_err = _compute_merge_base_diff_sha256(root, merge_base, exclude_relpaths=excludes)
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
            new_funcs, new_classes, new_consts = _extract_top_level_public_symbols(new_src, new_p)
        except SyntaxError as exc:
            violations.append(f"[SpecApiDrift] SyntaxError in HEAD:{new_p}:{exc.lineno}: {exc.msg}")
            continue

        old_funcs: Dict[str, int] = {}
        old_classes: Dict[str, int] = {}
        old_consts: Dict[str, Tuple[str, int]] = {}
        if old_p is not None and not status.startswith("C"):
            old_src = _git_show_text(root, merge_base, old_p)
            if old_src is not None:
                try:
                    old_funcs, old_classes, old_consts = _extract_top_level_public_symbols(old_src, old_p)
                except SyntaxError:
                    old_funcs, old_classes, old_consts = {}, {}, {}

        changed_symbols: List[Tuple[int, str, str]] = []
        for fname, lineno in sorted(new_funcs.items()):
            if fname not in old_funcs:
                changed_symbols.append((lineno, "func", fname))
        for cname, lineno in sorted(new_classes.items()):
            if cname not in old_classes:
                changed_symbols.append((lineno, "class", cname))
        for kname, (new_val, lineno) in sorted(new_consts.items()):
            if kname not in old_consts or old_consts[kname][0] != new_val:
                changed_symbols.append((lineno, "const", kname))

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


PENDING_FRAGMENT_KINDS: frozenset[str] = frozenset({"delta", "no_spec_change"})
PENDING_STRUCTURED_APPEND_FIELDS: Tuple[str, ...] = (
    "evidence_refs", "anti_specs", "reopen_triggers", "source_issues", "source_prs",
)
PENDING_FRAGMENT_ALLOWED_KEYS: frozenset[str] = frozenset(
    {"kind", "targets", "source_pr", "diff_sha256", "rationale", *PENDING_STRUCTURED_APPEND_FIELDS}
)
_TARGET_KIND_SUPPORTED_FIELDS: Dict[str, frozenset[str]] = {
    "decision": frozenset(PENDING_STRUCTURED_APPEND_FIELDS),
    "capability": frozenset({"source_issues", "source_prs"}),
    "hazard": frozenset({"reopen_triggers"}),
    "contract": frozenset(),
    "node": frozenset(),
}
_YAML_PLAIN_TOKEN_RE = re.compile(r"^[A-Za-z0-9_./:+@#=-]+$")
_YAML_RESERVED_WORDS = frozenset({"true", "false", "null", "~", "nan", ".nan", "inf", "+inf", "-inf", ".inf", "+.inf", "-.inf"})
_PENDING_TYPED_EVIDENCE_PREFIXES: Tuple[str, ...] = ("run:", "pr:", "issue:", "commit:", "doc:", "test:", "audit:")
_PENDING_ISSUE_OR_PR_RE = re.compile(r"^(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?#?([1-9][0-9]*)$")
_PENDING_TICKET_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*-[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*$")
_PENDING_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")


def _validate_pending_evidence_refs(refs: Sequence[str], *, root: Path, source: str) -> List[str]:
    errs: List[str] = []
    for ref in refs:
        if not ref.startswith(_PENDING_TYPED_EVIDENCE_PREFIXES):
            errs.append(
                f"[SpecPendingFragment] {source}: evidence_ref {ref!r} must start with one of {_PENDING_TYPED_EVIDENCE_PREFIXES}"
            )
            continue
        if ref.startswith("run:"):
            if not ref[4:].strip():
                errs.append(f"[SpecPendingFragment] {source}: empty run_id in evidence_ref {ref!r}")
        elif ref.startswith("pr:"):
            if not _PENDING_ISSUE_OR_PR_RE.match(ref[3:].strip()):
                errs.append(f"[SpecPendingFragment] {source}: invalid pr evidence_ref {ref!r} (expected positive integer or owner/repo#N)")
        elif ref.startswith("issue:"):
            val = ref[6:].strip()
            if not (_PENDING_ISSUE_OR_PR_RE.match(val) or _PENDING_TICKET_KEY_RE.match(val)):
                errs.append(
                    f"[SpecPendingFragment] {source}: invalid issue evidence_ref {ref!r} "
                    "(expected positive integer, owner/repo#N, or ticket key)"
                )
        elif ref.startswith("commit:"):
            if not _PENDING_COMMIT_SHA_RE.match(ref[7:].strip()):
                errs.append(f"[SpecPendingFragment] {source}: invalid commit evidence_ref {ref!r} (expected 7-40 hex chars)")
        else:
            prefix, rel_target = ref.split(":", 1)
            rel_target = rel_target.strip()
            if not rel_target:
                errs.append(f"[SpecPendingFragment] {source}: empty path in {prefix} evidence_ref {ref!r}")
                continue
            try:
                resolved = resolve_inside_root(rel_target, root, field=f"evidence_refs[{prefix}]", source=source)
            except SpecGuardError as exc:
                errs.append(f"[SpecPendingFragment] {exc}")
                continue
            if not resolved.is_file():
                errs.append(f"[SpecPendingFragment] {source}: {prefix} evidence_ref {ref!r} does not exist on disk")
    return errs


def _resolve_pending_dir(
    root: Path, cfg: ProjectConfig, spec_dir: Optional[str], pending_dir: Optional[str],
) -> Tuple[Path, str, Path, str]:
    default_spec = SpecConfig()
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="pending_fragments")
    spec_rel = spec_path.relative_to(root).as_posix()
    if pending_dir is not None:
        eff_pending = pending_dir
    elif cfg.spec.pending_dir != default_spec.pending_dir:
        eff_pending = cfg.spec.pending_dir
    elif spec_rel != default_spec.spec_dir:
        eff_pending = f"{spec_rel}/pending"
    else:
        eff_pending = cfg.spec.pending_dir
    pending_path = resolve_inside_root(eff_pending, root, field="pending_dir", source="pending_fragments")
    return pending_path, pending_path.relative_to(root).as_posix(), spec_path, spec_rel


def compute_pending_diff_sha256(
    repo_root: Path,
    base_ref: str,
    *,
    spec_dir: Optional[str] = None,
    pending_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
) -> str:
    """Compute canonical SHA-256 of `<merge-base>..HEAD` excluding `<spec_dir>`, `<pending_dir>`, and `.sdid_ack.json`."""
    return compute_spec_diff_sha256(
        repo_root, base_ref, spec_dir=spec_dir, pending_dir=pending_dir, config=config,
    )


def _scan_pending_dir_entries(root: Path, pending_path: Path, pending_rel: str) -> Tuple[List[Tuple[Path, str]], List[str]]:
    if not pending_path.exists():
        return [], []
    if not pending_path.is_dir():
        return [], [f"[SpecPendingFragment] Pending fragments path is not a directory: {pending_rel}"]
    entries: List[Tuple[Path, str]] = []
    errors: List[str] = []
    for child in sorted(pending_path.iterdir(), key=lambda p: p.name):
        if child.name == ".gitkeep":
            continue
        try:
            resolved, rel = ensure_path_inside_root(child, root, source=f"{pending_rel}/{child.name}")
        except SpecGuardError as exc:
            errors.append(f"[SpecPendingFragment] {exc}")
            continue
        if resolved.is_dir():
            errors.append(f"[SpecPendingFragment] Nested directory is forbidden inside {pending_rel}: {rel}")
        elif resolved.suffix.lower() != ".md":
            errors.append(f"[SpecPendingFragment] Non-Markdown file is forbidden inside {pending_rel}: {rel}")
        else:
            entries.append((resolved, rel))
    return entries, errors


def _build_spec_target_registry(validated: Mapping[str, Any]) -> Dict[str, Tuple[str, Optional[str]]]:
    registry: Dict[str, Tuple[str, Optional[str]]] = {nid: ("node", None) for nid in (validated.get("nodes") or {})}
    for cid, cap in (validated.get("capabilities") or {}).items():
        registry[cid] = ("capability", cap["path"])
    for did, dec in (validated.get("decisions") or {}).items():
        registry[did] = ("decision", dec["path"])
    for hid, haz in (validated.get("hazards") or {}).items():
        registry[hid] = ("hazard", haz["path"])
    for cpath in validated.get("contracts") or ():
        registry[cpath] = ("contract", cpath)
        registry[Path(cpath).stem] = ("contract", cpath)
    return registry


def validate_pending_fragments_impl(
    repo_root: Path,
    *,
    validate_spec_fn: Callable[..., Dict[str, Any]],
    spec_dir: Optional[str] = None,
    pending_dir: Optional[str] = None,
    base_ref: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Validate all per-PR fragments under `<pending_dir>` fail-closed."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    try:
        pending_path, pending_rel, _spec_path, spec_rel = _resolve_pending_dir(root, cfg, spec_dir, pending_dir)
    except SpecGuardError as exc:
        return {"ok": False, "errors": [f"[SpecPendingFragment] {exc}"], "pending_dir": pending_dir or cfg.spec.pending_dir, "fragments": []}

    validated = validate_spec_fn(root, spec_dir=spec_rel, config=cfg)
    if not validated["ok"]:
        return {"ok": False, "errors": list(validated["errors"]), "pending_dir": pending_rel, "fragments": []}

    entries, errors = _scan_pending_dir_entries(root, pending_path, pending_rel)
    if not entries and not errors:
        return {"ok": True, "errors": [], "pending_dir": pending_rel, "fragments": []}

    expected_diff_sha: Optional[str] = None
    if base_ref is not None:
        try:
            expected_diff_sha = compute_pending_diff_sha256(root, base_ref, spec_dir=spec_rel, pending_dir=pending_rel, config=cfg)
        except SpecGuardError as exc:
            errors.append(f"[SpecPendingFragment] {exc}")

    registry = _build_spec_target_registry(validated)
    fragments: List[Dict[str, Any]] = []
    for fpath, rel in entries:
        try:
            parsed = parse_yaml_subset_frontmatter(fpath.read_text(encoding="utf-8"), source=rel)
        except (OSError, UnicodeDecodeError, SpecGuardError) as exc:
            errors.append(f"[SpecPendingFragment] {exc}")
            continue
        fm = parsed.frontmatter
        unknown_keys = sorted(set(fm.keys()) - PENDING_FRAGMENT_ALLOWED_KEYS)
        if unknown_keys:
            errors.append(f"[SpecPendingFragment] {rel}: Unknown frontmatter key(s): {unknown_keys}")
            continue

        frag_errors: List[str] = []
        kind = ""
        try:
            kind = require_nonempty_str(fm.get("kind"), field="kind", source=rel)
            if kind not in PENDING_FRAGMENT_KINDS:
                frag_errors.append(f"[SpecPendingFragment] {rel}: Invalid kind {kind!r}; allowed={sorted(PENDING_FRAGMENT_KINDS)}")
        except SpecGuardError as exc:
            frag_errors.append(f"[SpecPendingFragment] {exc}")

        targets: List[str] = []
        if "targets" in fm:
            try:
                targets = require_str_list(fm["targets"], field="targets", source=rel, allow_empty=(kind == "no_spec_change"))
            except SpecGuardError as exc:
                frag_errors.append(f"[SpecPendingFragment] {exc}")
        elif kind == "delta":
            frag_errors.append(f"[SpecPendingFragment] {rel}: Missing required field 'targets' for kind='delta'")
        for tid in targets:
            if tid not in registry:
                frag_errors.append(f"[SpecPendingFragment] {rel}: Target ID {tid!r} does not exist in {spec_rel}/")

        source_pr: Optional[str] = None
        if fm.get("source_pr") is not None:
            try:
                source_pr = validate_tracking_issue(fm["source_pr"], field="source_pr", source=rel)
            except SpecGuardError as exc:
                frag_errors.append(f"[SpecPendingFragment] {exc}")

        rationale: Optional[str] = None
        if fm.get("rationale") is not None:
            try:
                rationale = require_nonempty_str(fm["rationale"], field="rationale", source=rel)
            except SpecGuardError as exc:
                frag_errors.append(f"[SpecPendingFragment] {exc}")
        elif kind == "no_spec_change":
            frag_errors.append(f"[SpecPendingFragment] {rel}: Missing required non-empty 'rationale' for kind='no_spec_change'")

        diff_sha256: Optional[str] = None
        if fm.get("diff_sha256") is not None:
            raw_sha = fm["diff_sha256"]
            if not isinstance(raw_sha, str) or not _SHA256_HEX_RE.match(raw_sha.strip()):
                frag_errors.append(f"[SpecPendingFragment] {rel}: Field 'diff_sha256' must be a 64-char lowercase hex SHA-256")
            else:
                diff_sha256 = raw_sha.strip()
        elif kind == "no_spec_change":
            frag_errors.append(f"[SpecPendingFragment] {rel}: Missing required 64-char hex 'diff_sha256' for kind='no_spec_change'")
        if kind == "no_spec_change" and expected_diff_sha is not None and diff_sha256 is not None and diff_sha256 != expected_diff_sha:
            frag_errors.append(
                f"[SpecPendingFragment] {rel}: Stale or mismatched diff_sha256 "
                f"(fragment has {diff_sha256}, expected {expected_diff_sha} against {base_ref})"
            )

        structured: Dict[str, List[str]] = {}
        for field_name in PENDING_STRUCTURED_APPEND_FIELDS:
            if fm.get(field_name) is None:
                continue
            try:
                vals = (
                    normalize_ref_list(fm[field_name], field=field_name, source=rel)
                    if field_name in ("source_issues", "source_prs")
                    else require_str_list(fm[field_name], field=field_name, source=rel, allow_empty=True)
                )
            except SpecGuardError as exc:
                frag_errors.append(f"[SpecPendingFragment] {exc}")
                continue
            if vals:
                if field_name == "evidence_refs":
                    frag_errors.extend(_validate_pending_evidence_refs(vals, root=root, source=rel))
                structured[field_name] = vals

        if kind == "no_spec_change" and structured:
            frag_errors.append(f"[SpecPendingFragment] {rel}: kind='no_spec_change' cannot carry structured append fields {sorted(structured)}")
        elif kind == "delta":
            valid_target_kinds = {registry[tid][0] for tid in targets if tid in registry}
            for field_name in sorted(structured):
                if valid_target_kinds and not any(field_name in _TARGET_KIND_SUPPORTED_FIELDS[tk] for tk in valid_target_kinds):
                    frag_errors.append(f"[SpecPendingFragment] {rel}: Structured field {field_name!r} is not supported by target(s) {targets}")
            if not structured and not parsed.body.strip():
                frag_errors.append(f"[SpecPendingFragment] {rel}: kind='delta' must contain structured append fields or a non-empty Markdown body")

        if frag_errors:
            errors.extend(frag_errors)
            continue
        fragments.append(
            {
                "path": rel,
                "abs_path": str(fpath),
                "kind": kind,
                "targets": targets,
                "source_pr": source_pr,
                "diff_sha256": diff_sha256,
                "rationale": rationale,
                "structured": structured,
                "body": parsed.body.strip(),
            }
        )

    out: Dict[str, Any] = {"ok": not errors, "errors": errors, "pending_dir": pending_rel, "fragments": fragments}
    if expected_diff_sha is not None:
        out["expected_diff_sha256"] = expected_diff_sha
    return out


def check_no_pending_fragments_impl(
    repo_root: Path,
    *,
    spec_dir: Optional[str] = None,
    pending_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
) -> List[str]:
    """Fail closed with `[SpecPendingFragments]` if any unmerged fragment remains in `<pending_dir>`."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    try:
        pending_path, pending_rel, _spec_path, _spec_rel = _resolve_pending_dir(root, cfg, spec_dir, pending_dir)
    except SpecGuardError as exc:
        return [f"[SpecPendingFragments] {exc}"]
    entries, scan_errors = _scan_pending_dir_entries(root, pending_path, pending_rel)
    violations: List[str] = [e.replace("[SpecPendingFragment]", "[SpecPendingFragments]", 1) for e in scan_errors]
    if entries:
        rels = ", ".join(rel for _fp, rel in entries)
        violations.append(
            f"[SpecPendingFragments] {len(entries)} unmerged pending fragment(s) remain in {pending_rel}/ "
            f"({rels}); run `python3 rule0/spec.py --repo-root . --defrag` before promoting"
        )
    return violations


def _git_fragment_merge_order(root: Path, pending_rel: str) -> Dict[str, int]:
    """Return `{rel_posix: order_idx}` along first-parent Git history for added fragments."""
    cmd = [
        "git", "-C", str(root), "-c", "core.quotepath=false",
        "log", "-m", "--first-parent", "--reverse", "--diff-filter=A", "--format=", "--name-only", "--", pending_rel,
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False, timeout=15.0)
    except (OSError, subprocess.SubprocessError):
        return {}
    if proc.returncode != 0:
        return {}
    order: Dict[str, int] = {}
    seq = 0
    for line in proc.stdout.splitlines():
        rel = line.strip().replace("\\", "/")
        if rel:
            order[rel] = seq
            seq += 1
    return order


def _pr_sort_key(source_pr: Optional[str]) -> Tuple[int, int, str]:
    if not source_pr:
        return (2, 0, "")
    s = source_pr.strip().lstrip("#")
    return (0, int(s), "") if s.isdigit() else (1, 0, source_pr.strip())


def _format_yaml_string(val: str) -> str:
    if (
        val
        and _YAML_PLAIN_TOKEN_RE.match(val)
        and not val.endswith(":")
        and not val.startswith("#")
        and val.lower() not in _YAML_RESERVED_WORDS
        and not re.match(r"^-?[0-9]+(?:\.[0-9]+)?$", val)
    ):
        return val
    escaped = val.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
    return f'"{escaped}"'


def _format_yaml_ref_token(val: str) -> str:
    return val if val.isdigit() else _format_yaml_string(val)


def _append_yaml_frontmatter_lists(
    text: str, updates: Mapping[str, Sequence[str]], *, source: str,
) -> Tuple[str, bool]:
    """Surgically append deduplicated items into YAML-subset frontmatter list fields."""
    cleaned = text[1:] if text.startswith("\ufeff") else text
    parsed = parse_yaml_subset_frontmatter(cleaned, source=source)
    lines = cleaned.splitlines()
    close_idx = next(i for i in range(1, len(lines)) if lines[i].rstrip() == "---")
    fm_lines = list(lines[1:close_idx])
    body_lines = lines[close_idx + 1 :]
    had_trailing_nl = cleaned.endswith("\n")

    changed = False
    for key in PENDING_STRUCTURED_APPEND_FIELDS:
        additions = list(updates.get(key) or ())
        if not additions:
            continue
        is_ref_list = key in ("source_issues", "source_prs")
        existing_raw = parsed.frontmatter.get(key, [])
        existing = (
            normalize_ref_list(existing_raw, field=key, source=source)
            if is_ref_list and isinstance(existing_raw, list)
            else [str(x).strip() for x in (existing_raw if isinstance(existing_raw, list) else [])]
        )
        merged: List[str] = []
        seen: Set[str] = set()
        for item in (*existing, *additions):
            norm_item = item[1:] if (is_ref_list and item.startswith("#") and item[1:].isdigit()) else item
            if norm_item not in seen:
                seen.add(norm_item)
                merged.append(norm_item)
        if merged == existing:
            continue
        changed = True

        key_re = re.compile(rf"^{re.escape(key)}\s*:(.*)$")
        start_idx = next((idx for idx, ln in enumerate(fm_lines) if not ln.startswith(" ") and key_re.match(ln)), None)
        if start_idx is not None:
            rhs = key_re.match(fm_lines[start_idx]).group(1).strip()  # type: ignore[union-attr]
            use_inline = is_ref_list and rhs.startswith("[")
            is_block_header = not rhs or rhs.startswith("#")
            end_idx = start_idx + 1
            last_item_end = start_idx + 1
            while is_block_header and end_idx < len(fm_lines):
                sub = fm_lines[end_idx]
                sub_s = sub.strip()
                if not sub_s or sub_s.startswith("#"):
                    end_idx += 1
                    continue
                if sub_s.startswith("- ") or sub.startswith(" "):
                    last_item_end = end_idx + 1
                    end_idx += 1
                    continue
                break
            fmt = _format_yaml_ref_token if is_ref_list else _format_yaml_string
            rendered = [f"{key}: [{', '.join(fmt(v) for v in merged)}]"] if use_inline else [f"{key}:", *[f"  - {fmt(v)}" for v in merged]]
            fm_lines[start_idx:last_item_end] = rendered
        else:
            if is_ref_list:
                fm_lines.append(f"{key}: [{', '.join(_format_yaml_ref_token(v) for v in merged)}]")
            else:
                fm_lines.append(f"{key}:")
                fm_lines.extend(f"  - {_format_yaml_string(v)}" for v in merged)

    if not changed:
        return text, False
    new_text = "\n".join(["---", *fm_lines, "---", *body_lines]) + ("\n" if had_trailing_nl else "")
    parse_yaml_subset_frontmatter(new_text, source=source)
    return new_text, True


def _atomic_write_utf8(path: Path, content: str) -> None:
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass  # rule0-ok: best-effort temp file cleanup while propagating original error
        raise


def _restore_backups(backups: Sequence[Tuple[Path, Optional[str]]]) -> None:
    for b_path, b_text in backups:
        try:
            if b_text is None:
                b_path.unlink(missing_ok=True)
            else:
                _atomic_write_utf8(b_path, b_text)
        except OSError:
            pass  # rule0-ok: best-effort rollback while surfacing original failure


def _resolve_nosc_ack_nodes(ordered_nosc: Sequence[Mapping[str, Any]], validated: Mapping[str, Any]) -> Optional[List[str]]:
    if any(not f.get("targets") for f in ordered_nosc):
        return None
    nodes = validated.get("nodes") or {}
    caps = validated.get("capabilities") or {}
    decs = validated.get("decisions") or {}
    hazards = validated.get("hazards") or {}
    resolved: Set[str] = set()
    for frag in ordered_nosc:
        for tid in frag.get("targets") or ():
            if tid in nodes:
                resolved.add(tid)
            elif tid in caps:
                resolved.add(caps[tid]["owner_node"])
            elif tid in decs:
                resolved.update(caps[cid]["owner_node"] for cid in decs[tid]["capabilities"] if cid in caps)
            elif tid in hazards:
                resolved.update(hazards[tid]["affected_nodes"])
            else:
                resolved.update(cap["owner_node"] for cap in caps.values() if tid in (cap.get("contracts") or ()) or any(Path(c).stem == tid for c in (cap.get("contracts") or ())))
    return sorted(resolved) if resolved else None


def _defrag_result(
    *,
    ok: bool,
    dry_run: bool,
    pending_dir: str,
    errors: Sequence[str] = (),
    ordered_fragments: Sequence[str] = (),
    folded_fragments: Sequence[str] = (),
    cleared_no_spec_change: Sequence[Dict[str, Any]] = (),
    manual_review_required: Sequence[Dict[str, Any]] = (),
    updated_targets: Sequence[str] = (),
    compiled: Sequence[str] = (),
    ack_manifest: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "ok": ok,
        "dry_run": dry_run,
        "pending_dir": pending_dir,
        "errors": list(errors),
        "ordered_fragments": list(ordered_fragments),
        "folded_fragments": list(folded_fragments),
        "cleared_no_spec_change": list(cleared_no_spec_change),
        "manual_review_required": list(manual_review_required),
        "updated_targets": list(updated_targets),
        "compiled": list(compiled),
        "ack_manifest": ack_manifest,
    }


def defrag_pending_fragments_impl(
    repo_root: Path,
    *,
    validate_spec_fn: Callable[..., Dict[str, Any]],
    compile_index_fn: Callable[..., Dict[str, Any]],
    spec_dir: Optional[str] = None,
    pending_dir: Optional[str] = None,
    base_ref: Optional[str] = None,
    dry_run: bool = False,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Fold pending fragments in Git merge/commit order into `spec/` and recompile indexes."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)

    val_pending = validate_pending_fragments_impl(
        root, validate_spec_fn=validate_spec_fn, spec_dir=spec_dir, pending_dir=pending_dir, base_ref=base_ref, config=cfg,
    )
    pending_rel = val_pending["pending_dir"]
    if not val_pending["ok"]:
        return _defrag_result(ok=False, dry_run=dry_run, pending_dir=pending_rel, errors=val_pending["errors"])

    fragments: List[Dict[str, Any]] = list(val_pending["fragments"])
    if not fragments:
        return _defrag_result(ok=True, dry_run=dry_run, pending_dir=pending_rel)

    _pending_path, _pending_rel, _spec_path, spec_rel = _resolve_pending_dir(root, cfg, spec_dir, pending_dir)
    nosc_frags = [f for f in fragments if f["kind"] == "no_spec_change"]
    actual_spec_sha: Optional[str] = None
    if nosc_frags:
        if base_ref is None or not str(base_ref).strip():
            nosc_paths = ", ".join(f["path"] for f in nosc_frags)
            return _defrag_result(
                ok=False,
                dry_run=dry_run,
                pending_dir=pending_rel,
                errors=[
                    f"[SpecDefrag] Cannot defrag kind='no_spec_change' fragment(s) ({nosc_paths}) without "
                    "--base-ref <ref> to verify diff_sha256; re-run with `--defrag --base-ref <ref>`"
                ],
            )
        try:
            actual_spec_sha = compute_spec_diff_sha256(
                root, base_ref, spec_dir=spec_rel, pending_dir=pending_rel, config=cfg,
            )
        except SpecGuardError as exc:
            return _defrag_result(ok=False, dry_run=dry_run, pending_dir=pending_rel, errors=[f"[SpecDefrag] {exc}"])
        sha_errors = [
            f"[SpecDefrag] {f['path']}: Stale or mismatched diff_sha256 "
            f"(fragment has {f['diff_sha256']}, expected {actual_spec_sha} against {base_ref})"
            for f in nosc_frags
            if f["diff_sha256"] != actual_spec_sha
        ]
        if sha_errors:
            return _defrag_result(ok=False, dry_run=dry_run, pending_dir=pending_rel, errors=sha_errors)

    validated = validate_spec_fn(root, spec_dir=spec_rel, config=cfg)
    registry = _build_spec_target_registry(validated)

    git_order = _git_fragment_merge_order(root, pending_rel)
    ordered = sorted(
        fragments,
        key=lambda f: (0 if f["path"] in git_order else 1, git_order.get(f["path"], 0), _pr_sort_key(f.get("source_pr")), f["path"]),
    )
    ordered_paths = [f["path"] for f in ordered]

    target_updates: Dict[str, Dict[str, List[str]]] = {}
    folded_fragments: List[str] = []
    cleared_no_spec_change: List[Dict[str, Any]] = []
    ordered_nosc: List[Dict[str, Any]] = []
    manual_review_required: List[Dict[str, Any]] = []
    removable_paths: List[Path] = []

    for frag in ordered:
        rel = frag["path"]
        if frag["kind"] == "no_spec_change":
            ordered_nosc.append(frag)
            cleared_no_spec_change.append(
                {"path": rel, "source_pr": frag["source_pr"], "diff_sha256": frag["diff_sha256"], "rationale": frag["rationale"]}
            )
            removable_paths.append(Path(frag["abs_path"]))
            continue

        for tid in frag["targets"]:
            t_kind, t_rel = registry[tid]
            if t_rel is None:
                continue
            supported = _TARGET_KIND_SUPPORTED_FIELDS[t_kind]
            for field_name, vals in frag["structured"].items():
                if field_name in supported:
                    target_updates.setdefault(t_rel, {}).setdefault(field_name, []).extend(vals)

        if frag["body"]:
            manual_review_required.append(
                {
                    "path": rel,
                    "targets": list(frag["targets"]),
                    "source_pr": frag["source_pr"],
                    "body_preview": frag["body"].splitlines()[0].strip()[:120],
                    "reason": "Fragment contains prose body edits; fold prose into target spec file(s) and remove manually before promoting.",
                }
            )
        else:
            folded_fragments.append(rel)
            removable_paths.append(Path(frag["abs_path"]))

    pending_writes: List[Tuple[Path, str, str, str]] = []
    errors: List[str] = []
    for t_rel in sorted(target_updates):
        try:
            t_path = resolve_inside_root(t_rel, root, field="target", source="defrag")
            orig_text = t_path.read_text(encoding="utf-8")
            new_text, did_change = _append_yaml_frontmatter_lists(orig_text, target_updates[t_rel], source=t_rel)
            if did_change:
                pending_writes.append((t_path, t_rel, orig_text, new_text))
        except (OSError, UnicodeDecodeError, SpecGuardError) as exc:
            errors.append(f"[SpecDefrag] {exc}")

    if errors:
        return _defrag_result(
            ok=False, dry_run=dry_run, pending_dir=pending_rel, errors=errors, ordered_fragments=ordered_paths,
            folded_fragments=folded_fragments, cleared_no_spec_change=cleared_no_spec_change,
            manual_review_required=manual_review_required, updated_targets=[rel for _, rel, _, _ in pending_writes],
        )

    ack_rel: Optional[str] = f"{spec_rel}/{SDID_ACK_FILENAME}" if (ordered_nosc and actual_spec_sha is not None) else None
    compiled: List[str] = []
    if not dry_run:
        written_backups: List[Tuple[Path, Optional[str]]] = []
        try:
            for t_path, _t_rel, orig_text, new_text in pending_writes:
                _atomic_write_utf8(t_path, new_text)
                written_backups.append((t_path, orig_text))
            if ack_rel is not None and actual_spec_sha is not None:
                ack_path = resolve_inside_root(ack_rel, root, field="sdid_ack", source="defrag")
                prev_ack = ack_path.read_text(encoding="utf-8") if ack_path.is_file() else None
                combined_rat = "; ".join(dict.fromkeys(f["rationale"] for f in ordered_nosc if f.get("rationale")))
                ack_doc: Dict[str, Any] = {
                    "diff_sha256": actual_spec_sha,
                    "no_spec_change": combined_rat,
                    "rationale": combined_rat,
                    "source_fragments": [f["path"] for f in ordered_nosc],
                }
                scoped_nodes = _resolve_nosc_ack_nodes(ordered_nosc, validated)
                if scoped_nodes is not None:
                    ack_doc["nodes"] = scoped_nodes
                _atomic_write_utf8(ack_path, json.dumps(ack_doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n")
                written_backups.append((ack_path, prev_ack))
            comp = compile_index_fn(root, spec_dir=spec_rel, config=cfg)
            if not comp["ok"]:
                _restore_backups(written_backups)
                return _defrag_result(
                    ok=False, dry_run=False, pending_dir=pending_rel, errors=comp["errors"],
                    ordered_fragments=ordered_paths, manual_review_required=manual_review_required,
                )
            compiled = list(comp.get("written") or ())
            for rem_path in removable_paths:
                rem_path.unlink(missing_ok=True)
        except (OSError, SpecGuardError) as exc:
            _restore_backups(written_backups)
            return _defrag_result(
                ok=False, dry_run=False, pending_dir=pending_rel,
                errors=[f"[SpecDefrag] Failed writing defragged files: {exc}"],
                ordered_fragments=ordered_paths, manual_review_required=manual_review_required,
            )

    return _defrag_result(
        ok=dry_run or not manual_review_required, dry_run=dry_run, pending_dir=pending_rel,
        ordered_fragments=ordered_paths, folded_fragments=folded_fragments,
        cleared_no_spec_change=cleared_no_spec_change, manual_review_required=manual_review_required,
        updated_targets=[rel for _, rel, _, _ in pending_writes], compiled=compiled, ack_manifest=ack_rel,
    )

