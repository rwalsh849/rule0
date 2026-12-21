"""Two-stage `spec_first` issue target classification, `Spec-Ref` stamping, and origin verification helpers.

Pure Python standard library (`queue_tracker` node: depends ONLY on `rule0.config` and `rule0.tracker`).
"""

from __future__ import annotations

from fnmatch import fnmatch
import json
import os
from pathlib import Path
import re
import subprocess
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from rule0.config import DEFAULT_MODULE_COVERAGE_IGNORE_GLOBS, DEFAULT_SPEC_SOURCE_EXTENSIONS, ProjectConfig
from rule0.tracker import WorkQueueError

_TARGET_PATH_RE = re.compile(r"`([^`\n]+)`")
_GLOB_CHARS = frozenset({"*", "?", "["})
_VALID_SPEC_WORKFLOW_MODES = frozenset({"iterative", "spec_first"})
_VALID_SPEC_TIERS = frozenset(
    {"core", "domain", "service", "adapter", "interface", "runtime", "infra", "data", "eval", "tooling"}
)
_SPEC_REF_LINE_RE = re.compile(
    r"^\s*(?:[-*+]\s+)?(?:\*\*)?Spec-Ref(?:\*\*)?\s*:\s*(?:\*\*)?(.*?)\s*$",
    re.IGNORECASE,
)
_SPEC_REF_ID_RE = re.compile(
    r"^(?:(?:CAP|DEC|CONTRACT)-[A-Za-z0-9]+(?:-[A-Za-z0-9_]+)*|HAZ-[A-Z0-9]+(?:-[A-Z0-9]+)*)$"
)
_FEATURE_ISSUE_LABELS = frozenset(
    {"enhancement", "feature", "type:enhancement", "type:feature", "kind:enhancement", "kind:feature"}
)
_NON_FEATURE_ISSUE_LABELS = frozenset(
    {"bug", "bugfix", "hotfix", "fix", "docs", "documentation", "chore", "dependencies", "test", "tests", "ci"}
)
_FEATURE_TITLE_RE = re.compile(r"^\s*feat(?:\([^)\n]+\))?!?:\s+", re.IGNORECASE)
_NON_FEATURE_TITLE_RE = re.compile(
    r"^\s*(?:fix|bugfix|hotfix|docs|chore|ci|build|test)(?:\([^)\n]+\))?!?:\s+",
    re.IGNORECASE,
)
_DOC_EXEMPT_EXTENSIONS = frozenset({".md"})


def non_interactive_git_env() -> Dict[str, str]:
    env = dict(os.environ)
    env["GCM_INTERACTIVE"] = "never"
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def normalize_rel_path(raw: str) -> str:
    s = str(raw or "").strip().strip("`'\"").replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s.rstrip("/")


def extract_issue_label_names(issue: Mapping[str, Any]) -> List[str]:
    out: List[str] = []
    for item in issue.get("labels") or ():
        if isinstance(item, dict) and item.get("name"):
            out.append(str(item["name"]))
        elif isinstance(item, str) and item.strip():
            out.append(item.strip())
    return sorted(set(out))


def extract_issue_target_files(body: str) -> List[str]:
    """Extract repo-relative paths declared under `## Target Files` or `- **Files:**`."""
    text = str(body or "")
    lines = text.splitlines()
    found: List[str] = []
    in_section = False
    for line in lines:
        stripped = line.strip()
        if re.match(r"^#{1,3}\s+target\s+files\b", stripped, re.IGNORECASE):
            in_section = True
            continue
        if in_section and re.match(r"^#{1,3}\s+", stripped):
            in_section = False
            continue
        if in_section or re.match(r"^[-*]\s+\*\*Files:\*\*", stripped, re.IGNORECASE):
            for match in _TARGET_PATH_RE.findall(stripped):
                cand = normalize_rel_path(match)
                if cand and ("/" in cand or "." in cand) and " " not in cand and cand not in found:
                    found.append(cand)
            if in_section and stripped.startswith(("-", "*")) and "`" not in stripped:
                cand = normalize_rel_path(stripped.lstrip("-* ").split()[0]) if stripped.lstrip("-* ").strip() else ""
                if cand and ("/" in cand or "." in cand) and cand not in found:
                    found.append(cand)
    return found


def _glob_static_prefix(pat: str) -> str:
    idx = len(pat)
    for i, ch in enumerate(pat):
        if ch in _GLOB_CHARS:
            idx = i
            break
    return pat[:idx].rstrip("/")


def targets_overlap(a: str, b: str) -> bool:
    na, nb = normalize_rel_path(a), normalize_rel_path(b)
    if na == nb:
        return True
    a_glob = any(c in _GLOB_CHARS for c in na)
    b_glob = any(c in _GLOB_CHARS for c in nb)
    if not a_glob and not b_glob:
        return False
    if a_glob and not b_glob:
        if na.endswith("/**"):
            prefix = na[:-3].rstrip("/")
            if nb == prefix or nb.startswith(prefix + "/"):
                return True
        return fnmatch(nb, na)
    if b_glob and not a_glob:
        if nb.endswith("/**"):
            prefix = nb[:-3].rstrip("/")
            if na == prefix or na.startswith(prefix + "/"):
                return True
        return fnmatch(na, nb)
    pa, pb = _glob_static_prefix(na), _glob_static_prefix(nb)
    if not pa or not pb:
        return True
    return pa == pb or pa.startswith(pb + "/") or pb.startswith(pa + "/")


def _glob_star_token_repl(match: re.Match[str]) -> str:
    tok = match.group(0)
    if tok == r"\*\*/":
        return r"(?:[^/]+/)*"
    if tok == r"\*\*":
        return r".*"
    if tok == r"\*":
        return r"[^/]*"
    return r"[^/]"


def match_spec_node_glob(path_or_glob: str, node_glob: str) -> bool:
    cand = normalize_rel_path(path_or_glob)
    pat = normalize_rel_path(node_glob)
    if not cand or not pat:
        return False
    if not any(ch in _GLOB_CHARS for ch in cand):
        if pat.endswith("/**"):
            prefix = pat[:-3].rstrip("/")
            return cand == prefix or cand.startswith(prefix + "/")
        if "**" in pat:
            regex = "^" + re.sub(r"\\\*\\\*/|\\\*\\\*|\\\*|\\\?", _glob_star_token_repl, re.escape(pat)) + "$"
            return bool(re.match(regex, cand))
        return fnmatch(cand, pat)
    return targets_overlap(cand, pat)


def _is_covered_by_ignore_glob(cand: str, ignore_pat: str) -> bool:
    norm_cand = normalize_rel_path(cand)
    norm_pat = normalize_rel_path(ignore_pat)
    if not norm_cand or not norm_pat:
        return False
    if not any(ch in _GLOB_CHARS for ch in norm_cand):
        return match_spec_node_glob(norm_cand, norm_pat)
    if norm_cand == norm_pat or norm_pat in ("*", "**", "**/*"):
        return True
    if norm_pat.endswith("/**"):
        prefix = norm_pat[:-3].rstrip("/")
        return norm_cand == prefix or norm_cand.startswith(prefix + "/")
    return False


def _resides_under_any_prefix(cand: str, prefixes: Sequence[str]) -> bool:
    norm_cand = normalize_rel_path(cand)
    if not norm_cand:
        return False
    cand_static = _glob_static_prefix(norm_cand) if any(ch in _GLOB_CHARS for ch in norm_cand) else norm_cand
    for raw_pref in prefixes:
        pref = normalize_rel_path(raw_pref)
        if not pref:
            continue
        if pref == ".":
            return True
        if norm_cand == pref or norm_cand.startswith(pref + "/"):
            return True
        if cand_static and (cand_static == pref or cand_static.startswith(pref + "/")):
            return True
    return False


def resolve_effective_cfg(cfg: Optional[ProjectConfig]) -> ProjectConfig:
    if cfg is None:
        return ProjectConfig()
    if not hasattr(cfg, "queue"):
        raise WorkQueueError(f"Expected ProjectConfig or None for cfg, got {type(cfg).__name__}")
    return cfg


def infer_repo_root(repo_dir: Optional[Path], cfg: Optional[ProjectConfig]) -> Path:
    if repo_dir is not None:
        return Path(repo_dir).resolve()
    if cfg is not None and cfg.config_path is not None:
        cp = Path(cfg.config_path).resolve()
        if cp.parent.name == ".agents":
            return cp.parent.parent
        return cp.parent
    return Path.cwd().resolve()


def resolve_origin_default_ref(repo_dir: Path, *, default_branch: Optional[str] = None) -> str:
    env = non_interactive_git_env()
    candidates: List[str] = []
    if default_branch and default_branch.strip():
        clean = default_branch.strip().removeprefix("origin/").removeprefix("refs/heads/").strip()
        if clean:
            candidates.append(f"origin/{clean}")
    sym = subprocess.run(
        ["git", "-C", str(repo_dir), "symbolic-ref", "--short", "refs/remotes/origin/HEAD"],
        capture_output=True,
        text=True,
        check=False,
        env=env,
        timeout=15.0,
    )
    if sym.returncode == 0 and sym.stdout.strip().startswith("origin/"):
        ref = sym.stdout.strip()
        if ref not in candidates:
            candidates.append(ref)
    for fallback in ("origin/main", "origin/master"):
        if fallback not in candidates:
            candidates.append(fallback)
    for cand in candidates:
        proc = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--verify", cand],
            capture_output=True,
            text=True,
            check=False,
            env=env,
            timeout=15.0,
        )
        if proc.returncode == 0:
            return cand
    return candidates[0]


def is_enhancement_or_feature_issue(issue: Mapping[str, Any]) -> bool:
    lower_labels = {lbl.lower() for lbl in extract_issue_label_names(issue)}
    title = str(issue.get("title") or "")
    if (lower_labels & _FEATURE_ISSUE_LABELS) or _FEATURE_TITLE_RE.match(title):
        return True
    if (lower_labels & _NON_FEATURE_ISSUE_LABELS) or _NON_FEATURE_TITLE_RE.match(title):
        return False
    return True


def _resolve_confined_repo_relpath(repo_root: Path, raw_rel: Any, field_name: str) -> Tuple[Path, str]:
    root_res = Path(repo_root).resolve()
    if not isinstance(raw_rel, str) or not raw_rel.strip() or os.path.isabs(raw_rel.strip()):
        raise WorkQueueError(
            f"[SpecFirstMissingRef] Invalid {field_name} {raw_rel!r}: must be a repo-relative path inside {root_res}."
        )
    resolved = (root_res / raw_rel.strip()).resolve()
    try:
        return resolved, resolved.relative_to(root_res).as_posix()
    except ValueError as exc:
        raise WorkQueueError(
            f"[SpecFirstMissingRef] Invalid {field_name} {raw_rel!r}: escapes repository root {root_res}."
        ) from exc


def resolve_spec_workflow_settings(
    cfg: Optional[ProjectConfig],
    workflow_mode: Optional[str],
    spec_first_tiers: Optional[Sequence[str]],
) -> Tuple[ProjectConfig, str, Tuple[str, ...]]:
    eff_cfg = resolve_effective_cfg(cfg)
    raw_mode = workflow_mode if workflow_mode is not None else getattr(eff_cfg.spec, "workflow_mode", "iterative")
    eff_mode = str(raw_mode if raw_mode is not None else "iterative").strip() or "iterative"
    if eff_mode not in _VALID_SPEC_WORKFLOW_MODES:
        raise WorkQueueError(
            f"[SpecFirstMissingRef] Invalid spec.workflow_mode {eff_mode!r}; expected 'iterative' or 'spec_first'."
        )
    raw_tiers = spec_first_tiers if spec_first_tiers is not None else getattr(eff_cfg.spec, "spec_first_tiers", ())
    if raw_tiers is None:
        raw_tiers = ()
    if isinstance(raw_tiers, (str, bytes)) or not isinstance(raw_tiers, Iterable):
        raise WorkQueueError("[SpecFirstMissingRef] Invalid spec.spec_first_tiers: expected a sequence of tier names.")
    eff_tiers = tuple(str(t).strip() for t in raw_tiers if str(t).strip())
    unknown_tiers = sorted(set(eff_tiers) - _VALID_SPEC_TIERS)
    if unknown_tiers:
        raise WorkQueueError(
            f"[SpecFirstMissingRef] Invalid spec.spec_first_tiers {unknown_tiers}; allowed={sorted(_VALID_SPEC_TIERS)}."
        )
    return eff_cfg, eff_mode, eff_tiers


def resolve_spec_first_origin_ref(
    repo_root: Path,
    eff_cfg: ProjectConfig,
    default_branch: Optional[str],
) -> str:
    chosen = default_branch if (default_branch and str(default_branch).strip()) else eff_cfg.worktree.default_branch
    if chosen and str(chosen).strip():
        clean = (
            str(chosen)
            .strip()
            .removeprefix("refs/remotes/")
            .removeprefix("origin/")
            .removeprefix("refs/heads/")
            .strip()
        )
        if clean:
            return f"origin/{clean}"
    return resolve_origin_default_ref(repo_root)


def _load_system_graph_nodes_for_spec_first(
    repo_root: Path,
    spec_path: Path,
    spec_rel: str,
    *,
    origin_ref_getter: Callable[[], str],
) -> List[Dict[str, Any]]:
    root_res = Path(repo_root).resolve()
    graph_file = (spec_path / "architecture" / "system_graph.json").resolve()
    graph_rel = f"{spec_rel}/architecture/system_graph.json"
    try:
        graph_file.relative_to(root_res)
    except ValueError as exc:
        raise WorkQueueError(
            f"[SpecFirstMissingRef] {graph_rel} escapes repository root {root_res}."
        ) from exc

    if graph_file.is_file():
        try:
            payload = json.loads(graph_file.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise WorkQueueError(f"[SpecFirstMissingRef] Failed parsing {graph_rel}: {exc}") from exc
    else:
        origin_ref = origin_ref_getter()
        proc = subprocess.run(
            ["git", "-C", str(root_res), "show", f"{origin_ref}:{graph_rel}"],
            capture_output=True,
            text=True,
            check=False,
            env=non_interactive_git_env(),
            timeout=15.0,
        )
        if proc.returncode != 0:
            raise WorkQueueError(
                f"[SpecFirstMissingRef] Missing {graph_rel} (not found on disk or {origin_ref}) required for spec_first mode."
            )
        try:
            payload = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise WorkQueueError(
                f"[SpecFirstMissingRef] Failed parsing {origin_ref}:{graph_rel}: {exc}"
            ) from exc

    if not isinstance(payload, dict) or not isinstance(payload.get("nodes"), list) or not payload["nodes"]:
        raise WorkQueueError(
            f"[SpecFirstMissingRef] Invalid {graph_rel}: expected a JSON object with a non-empty 'nodes' list."
        )
    parsed_nodes: List[Dict[str, Any]] = []
    for idx, raw_node in enumerate(payload["nodes"]):
        if not isinstance(raw_node, dict):
            raise WorkQueueError(f"[SpecFirstMissingRef] Invalid {graph_rel}: nodes[{idx}] must be an object.")
        tier = str(raw_node.get("tier") or "").strip()
        raw_globs = raw_node.get("module_globs")
        if raw_globs is None:
            globs: Tuple[str, ...] = ()
        elif isinstance(raw_globs, list) and all(isinstance(g, str) for g in raw_globs):
            globs = tuple(g.strip() for g in raw_globs if g.strip())
        else:
            raise WorkQueueError(
                f"[SpecFirstMissingRef] Invalid {graph_rel}: nodes[{idx}].module_globs must be a list of strings."
            )
        parsed_nodes.append({"id": str(raw_node.get("id") or ""), "tier": tier, "module_globs": globs})
    return parsed_nodes


def extract_issue_spec_refs(body: str) -> List[str]:
    refs: List[str] = []
    matched_lines = 0
    in_fence = False
    for line in str(body or "").splitlines():
        stripped = line.strip()
        if stripped.startswith(("```", "~~~")):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        m = _SPEC_REF_LINE_RE.match(line)
        if not m:
            continue
        matched_lines += 1
        cleaned = re.sub(r"<!--.*?-->", "", m.group(1))
        cleaned = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", cleaned).strip()
        tokens = [
            tok.strip().strip("`'\"")
            for tok in re.split(r"[,\s]+", cleaned)
            if tok.strip().strip("`'\"")
        ]
        if not tokens:
            raise WorkQueueError(
                "[SpecFirstMissingRef] Empty 'Spec-Ref:' line in issue body; "
                "expected 'Spec-Ref: <CAP|DEC|CONTRACT|HAZ ID>'."
            )
        for tok in tokens:
            if not _SPEC_REF_ID_RE.match(tok):
                raise WorkQueueError(
                    f"[SpecFirstMissingRef] Invalid Spec-Ref ID {tok!r}; "
                    "expected CAP-*, DEC-*, CONTRACT-*, or HAZ-*."
                )
            if tok not in refs:
                refs.append(tok)
    if matched_lines == 0:
        raise WorkQueueError(
            "[SpecFirstMissingRef] Missing required 'Spec-Ref: <CAP|DEC|CONTRACT|HAZ ID>' line in issue body "
            "for spec_first mode."
        )
    return refs


def parse_and_validate_spec_ref_arg(spec_ref: str) -> List[str]:
    """Validate `--spec-ref` CLI/API input and return deduplicated canonical spec IDs."""
    cleaned = str(spec_ref or "").strip()
    tokens = [
        tok.strip().strip("`'\"")
        for tok in re.split(r"[,\s]+", cleaned)
        if tok.strip().strip("`'\"")
    ]
    if not tokens:
        raise WorkQueueError(
            "[SpecFirstMissingRef] --spec-ref must specify at least one CAP-*, DEC-*, CONTRACT-*, or HAZ-* ID."
        )
    out: List[str] = []
    for tok in tokens:
        if not _SPEC_REF_ID_RE.match(tok):
            raise WorkQueueError(
                f"[SpecFirstMissingRef] Invalid --spec-ref ID {tok!r}; expected CAP-*, DEC-*, CONTRACT-*, or HAZ-*."
            )
        if tok not in out:
            out.append(tok)
    return out


def stamp_issue_spec_ref(body: str, spec_ref: str) -> Tuple[str, List[str]]:
    """Stamp or update `Spec-Ref: <IDs>` in an issue body outside fenced code blocks."""
    tokens = parse_and_validate_spec_ref_arg(spec_ref)
    header_line = f"Spec-Ref: {', '.join(tokens)}"
    raw_body = str(body or "")
    lines = raw_body.splitlines()
    out_lines: List[str] = []
    in_fence = False
    replaced = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith(("```", "~~~")):
            in_fence = not in_fence
            out_lines.append(line)
            continue
        if not in_fence and _SPEC_REF_LINE_RE.match(line):
            if not replaced:
                out_lines.append(header_line)
                replaced = True
            continue
        out_lines.append(line)
    if replaced:
        trailing_nl = "\n" if raw_body.endswith("\n") else ""
        return "\n".join(out_lines) + trailing_nl, tokens
    trimmed = raw_body.lstrip()
    if not trimmed:
        return header_line + "\n", tokens
    return f"{header_line}\n\n{trimmed}", tokens


def is_governed_spec_first_target(
    cand: str,
    *,
    nodes: Sequence[Mapping[str, Any]],
    enforced_tiers: Set[str],
    eff_cfg: ProjectConfig,
    spec_rel: str,
    hazards_rel: str,
) -> bool:
    """Classify whether a declared target file or `area:*` glob requires `Spec-Ref` under `DEC-015`."""
    norm = normalize_rel_path(cand)
    if not norm:
        return False

    raw_exts = getattr(eff_cfg.spec, "source_extensions", DEFAULT_SPEC_SOURCE_EXTENSIONS) or DEFAULT_SPEC_SOURCE_EXTENSIONS
    source_exts = {str(ext).strip().lower() for ext in raw_exts if str(ext).strip()}
    raw_ignores = (
        getattr(eff_cfg.spec, "module_coverage_ignore_globs", DEFAULT_MODULE_COVERAGE_IGNORE_GLOBS)
        or ()
    )
    ignore_globs = tuple(str(g).strip() for g in raw_ignores if str(g).strip())
    test_dirs = tuple(str(d).strip() for d in getattr(eff_cfg.test_audit, "test_dirs", ("tests",)) if str(d).strip())
    pending_dir = str(getattr(eff_cfg.spec, "pending_dir", f"{spec_rel}/pending") or f"{spec_rel}/pending").strip()

    # 1. Pure documentation / skill Markdown exemption (outside configured source_extensions)
    suffix = Path(norm).suffix.lower()
    if suffix in _DOC_EXEMPT_EXTENSIONS and suffix not in source_exts:
        return False

    # 2. Explicitly ignored globs, spec/, and test_audit.test_dirs
    if _resides_under_any_prefix(norm, (spec_rel, hazards_rel, pending_dir, *test_dirs)):
        return False
    if any(_is_covered_by_ignore_glob(norm, pat) for pat in ignore_globs):
        return False

    # 3. Mapped system_graph.json nodes: governed iff at least one matching node's tier is governed
    matching_nodes = [
        node
        for node in nodes
        if any(match_spec_node_glob(norm, mod_glob) for mod_glob in node["module_globs"])
    ]
    if matching_nodes:
        return any(not enforced_tiers or node["tier"] in enforced_tiers for node in matching_nodes)

    # 4. Unmapped targets (0 matching nodes): fail closed when matching spec.source_extensions
    #    or residing under strict_src_dirs / scan_dirs.
    if suffix and suffix in source_exts:
        return True
    code_dirs = tuple(
        str(d).strip()
        for d in (*getattr(eff_cfg.rule0, "strict_src_dirs", ()), *getattr(eff_cfg.rule0, "scan_dirs", ()))
        if str(d).strip()
    )
    if _resides_under_any_prefix(norm, code_dirs):
        return True
    return False


def validate_spec_first_issue_ref_impl(
    issue: Mapping[str, Any],
    *,
    repo_root: Path,
    cfg: Optional[ProjectConfig],
    default_branch: Optional[str] = None,
    workflow_mode: Optional[str] = None,
    spec_first_tiers: Optional[Sequence[str]] = None,
    state_cache: Optional[Dict[str, Any]] = None,
) -> Optional[str]:
    try:
        eff_cfg, eff_mode, eff_tiers = resolve_spec_workflow_settings(cfg, workflow_mode, spec_first_tiers)
        if eff_mode == "iterative":
            return None
        if not is_enhancement_or_feature_issue(issue):
            return None

        root_res = Path(repo_root).resolve()
        cache = state_cache if state_cache is not None else {}

        if "paths" not in cache:
            spec_dir_val = getattr(eff_cfg.spec, "spec_dir", "spec") or "spec"
            spec_path, spec_rel = _resolve_confined_repo_relpath(root_res, spec_dir_val, "spec.spec_dir")
            haz_dir_val = getattr(eff_cfg.spec, "hazards_dir", None)
            if haz_dir_val:
                _haz_path, hazards_rel = _resolve_confined_repo_relpath(root_res, haz_dir_val, "spec.hazards_dir")
            else:
                hazards_rel = f"{spec_rel}/hazards"
            cache["paths"] = (spec_path, spec_rel, hazards_rel)
        else:
            spec_path, spec_rel, hazards_rel = cache["paths"]

        def _get_origin_ref() -> str:
            if "origin_ref" not in cache:
                cache["origin_ref"] = resolve_spec_first_origin_ref(root_res, eff_cfg, default_branch)
            return str(cache["origin_ref"])

        if "nodes" not in cache:
            cache["nodes"] = _load_system_graph_nodes_for_spec_first(
                root_res, spec_path, spec_rel, origin_ref_getter=_get_origin_ref
            )
        nodes: List[Dict[str, Any]] = cache["nodes"]

        tier_set = set(eff_tiers)
        governed_nodes = [n for n in nodes if not tier_set or n["tier"] in tier_set]

        body = str(issue.get("body") or "")
        declared_targets = extract_issue_target_files(body)
        if declared_targets:
            candidate_targets: List[str] = declared_targets
        else:
            candidate_targets = []
            for lbl in sorted(extract_issue_label_names(issue)):
                if lbl in eff_cfg.queue.area_labels:
                    candidate_targets.extend(eff_cfg.queue.area_labels[lbl])

        if candidate_targets:
            matches_governed = any(
                is_governed_spec_first_target(
                    cand,
                    nodes=nodes,
                    enforced_tiers=tier_set,
                    eff_cfg=eff_cfg,
                    spec_rel=spec_rel,
                    hazards_rel=hazards_rel,
                )
                for cand in candidate_targets
            )
            if not matches_governed:
                return None
        elif not governed_nodes:
            return None

        spec_refs = extract_issue_spec_refs(body)

        if "tree_files" not in cache:
            origin_ref = _get_origin_ref()
            tree_paths = [spec_rel]
            if hazards_rel != spec_rel and not hazards_rel.startswith(spec_rel + "/"):
                tree_paths.append(hazards_rel)
            ls_cmd = [
                "git",
                "-C",
                str(root_res),
                "-c",
                "core.quotepath=false",
                "ls-tree",
                "-r",
                "--name-only",
                origin_ref,
                "--",
                *tree_paths,
            ]
            proc = subprocess.run(
                ls_cmd,
                capture_output=True,
                text=True,
                check=False,
                env=non_interactive_git_env(),
                timeout=15.0,
            )
            if proc.returncode != 0:
                detail = (proc.stderr or proc.stdout or "").strip() or f"exit code {proc.returncode}"
                raise WorkQueueError(
                    f"[SpecFirstMissingRef] Cannot verify Spec-Ref on {origin_ref} via git ls-tree: {detail}"
                )
            cache["tree_files"] = {ln.strip() for ln in proc.stdout.splitlines() if ln.strip()}

        origin_ref = _get_origin_ref()
        tree_files: Set[str] = cache["tree_files"]
        for ref_id in spec_refs:
            if ref_id.startswith("CAP-"):
                expected = f"{spec_rel}/capabilities/{ref_id}.md"
                found = expected in tree_files
            elif ref_id.startswith("DEC-"):
                expected = f"{spec_rel}/decisions/{ref_id}.md"
                found = expected in tree_files
            elif ref_id.startswith("HAZ-"):
                expected = f"{hazards_rel}/{ref_id}.md"
                found = expected in tree_files
            else:
                exact = f"{spec_rel}/contracts/{ref_id}.md"
                pref = f"{spec_rel}/contracts/{ref_id}-"
                expected = f"{exact} (or {pref}*.md)"
                found = (exact in tree_files) or any(p.startswith(pref) and p.endswith(".md") for p in tree_files)
            if not found:
                raise WorkQueueError(
                    f"[SpecFirstMissingRef] Spec-Ref {ref_id!r} ({expected}) is missing on {origin_ref}; "
                    f"land the spec on {origin_ref} before claiming or greenlighting implementation."
                )
        return None
    except WorkQueueError as exc:
        msg = str(exc)
        return msg if msg.startswith("[SpecFirstMissingRef]") else f"[SpecFirstMissingRef] {msg}"


def validate_spec_first_issue_ref(
    issue: Mapping[str, Any],
    *,
    repo_root: Path,
    cfg: Optional[ProjectConfig],
    default_branch: Optional[str] = None,
    workflow_mode: Optional[str] = None,
    spec_first_tiers: Optional[Sequence[str]] = None,
) -> Optional[str]:
    """Validate that a `spec_first` enhancement issue references an existing spec on `origin/<default_branch>`."""
    return validate_spec_first_issue_ref_impl(
        issue,
        repo_root=repo_root,
        cfg=cfg,
        default_branch=default_branch,
        workflow_mode=workflow_mode,
        spec_first_tiers=spec_first_tiers,
    )
