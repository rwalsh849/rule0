"""Harness-agnostic deterministic Rule 0 AST/Diff Guard & Lifecycle Hook Engine.

Supports:
  - L1 CLI (`--check`, `--check-diff`, `--no-cache`, `--list-swallowers`, `--list-data-swallowers`, `--stamp-diff`)
  - Portable Git hooks (`pre-commit`, `pre-push`) and CI execution
  - Optional repo-specific check plugins declared via `.agents/rule0.json` (`rule0.extra_checks_module`)
  - Lifecycle hook JSON protocol (`PreInvocation`, `PreToolUse`, `Stop`) with turn-baseline diff
    tracking so read-only turns never false-positive on pre-existing untracked/dirty files.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import importlib.util
import inspect
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple
import zipfile

sys.dont_write_bytecode = True

if __package__ in (None, ""):
    _THIS_DIR = str(Path(__file__).resolve().parent)
    _THIS_ROOT = str(Path(__file__).resolve().parent.parent)
    # Remove script directory so modules like `rule0/queue.py` cannot shadow stdlib `queue`.
    sys.path[:] = [p for p in sys.path if p and str(Path(p).resolve()) != _THIS_DIR]
    if _THIS_ROOT not in sys.path:
        sys.path.insert(0, _THIS_ROOT)

from rule0._guard_advise import (
    build_adoption_advice,
    build_brownfield_baseline_report,
    build_process_drift_inventory as build_process_drift_inventory,
    collect_ast_category_findings,
    find_dockerfiles,
    is_under_any_dir,
    iter_agents_md_files,
    resolve_git_dir,
    walk_py_files,
)
from rule0._guard_assets import (
    READ_TOOL_NAMES,
    audit_antigravity_skills_json,
    audit_workflow_version_pin_drift,
    check_materialized_asset_version_drift,
    format_claude_hook_response,
    is_claude_hook_payload,
    load_turn_baseline,
    normalize_claude_hook_payload,
    resolve_stamp_paths,
    save_turn_baseline,
    transcript_is_read_only,
)
from rule0._guard_ast import (
    RULE0_OK_RE,
    format_function_complexity_violation,
    format_signal_handler_exception_violation,
    scan_python_file,
)
from rule0._guard_context import (
    DEFAULT_MAX_SESSION_TRANSCRIPT_BYTES,
    evaluate_preinvocation_context_advisory,
    parse_zero_invocation_num,
    run_session_budget_cli,
    should_run_stop_cold_audit,
)
from rule0._guard_friction import main as _stats_main, record_hook_block, run_friction_report_cli
from rule0._guard_hooks import (
    check_cross_repo_gh_leak_guard,
    check_pr_integration_command_guard,
    classify_diff_guard_mode,
    classify_release_cmd,
    extract_issue_create_targets,
    is_read_only_shell_segment as is_read_only_shell_segment,
    matches_non_readonly_shell_patterns as matches_non_readonly_shell_patterns,
)
from rule0._guard_issue_claim import (
    audit_pre_push_stdin,
    audit_push_issue_claims,
    check_issue_claim_command_guard,
    check_public_issue_author_guard,
)
from rule0._guard_pr_author import check_public_pr_author_guard
from rule0._guard_java import (
    audit_diff_java_guard,
    has_java_header_rule0_ok,
    is_java_guard_enabled,
)
from rule0._guard_layer_gravity import (
    audit_diff_layer_gravity,
    audit_repo_layer_gravity,
)
from rule0._guard_bundle_closure import (
    audit_bundle_manifests,
    audit_package_import_closure,
)
from rule0._guard_packaging import (
    audit_forbid_public_pypi_publish,
    audit_private_package_namespace,
)
from rule0._guard_pass_cache import (
    build_diff_check_mode,
    lookup_guard_pass_cache,
    record_guard_pass_cache,
    resolve_clean_staged_tree_sha,
)
from rule0._guard_test_quality import audit_code_diff_requires_tests
from rule0.config import (
    ConfigError,
    DEFAULT_FORBIDDEN_RUNTIME_PREFIXES,
    GIT_EMPTY_TREE_SHAS,
    ProjectConfig,
    build_canonical_git_diff_cmd,
    infer_friction_source,
    load_config,
    record_friction_event,
    resolve_git_head_or_empty_tree,
)
from rule0.plugins import (
    PluginLoadError,
    run_plugin_checks,
    run_plugin_diff_checks,
    run_plugin_pre_tool_use,
    run_plugin_read_tool_use,
)

_WORKAROUND_AUTH_RE = re.compile(
    r"\b(?:do the workaround|use the hack|approved workaround)\b",
    re.IGNORECASE,
)



def _normalize_bundle_member(raw: str) -> str:
    norm = raw.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def check_bundle_airgap(
    target: Path,
    *,
    forbidden_prefixes: Sequence[str] = DEFAULT_FORBIDDEN_RUNTIME_PREFIXES,
) -> List[str]:
    """Fail-closed check ensuring dev-governance paths never leak into a deploy archive or directory."""
    path = Path(target).resolve()
    if not path.exists():
        raise FileNotFoundError(f"Bundle target does not exist: {path}")

    norm_prefixes = tuple(p.rstrip("/") + "/" for p in forbidden_prefixes)
    norm_exact = tuple(p.rstrip("/") for p in forbidden_prefixes)
    members: List[str] = []

    if path.is_dir():
        for dirpath, dirs, files in os.walk(path, followlinks=False):
            rel_dir = Path(dirpath).relative_to(path).as_posix()
            for d in dirs:
                members.append(f"{rel_dir}/{d}" if rel_dir != "." else d)
            for f in files:
                members.append(f"{rel_dir}/{f}" if rel_dir != "." else f)
    elif tarfile.is_tarfile(path):
        with tarfile.open(path, "r:*") as tf:
            members = [m.name for m in tf.getmembers()]
    elif zipfile.is_zipfile(path):
        with zipfile.ZipFile(path, "r") as zf:
            members = zf.namelist()
    else:
        raise ValueError(f"Unsupported bundle target (expected directory, tar archive, or zip archive): {path}")

    violations: List[str] = []
    for raw in sorted(members):
        norm = _normalize_bundle_member(raw)
        if not norm:
            continue
        if norm in norm_exact or any(norm.startswith(pref) for pref in norm_prefixes):
            violations.append(f"[BundleAirgap] Forbidden dev-governance path in bundle {path.name}: {norm}")
    return violations




def _dockerignore_neg_overlaps(pat_segs: Tuple[str, ...], bare_segs: Tuple[str, ...]) -> bool:
    seen: Set[Tuple[int, int, bool]] = set()
    stack: List[Tuple[int, int, bool]] = [(0, 0, False)]
    n_pat, n_bare = len(pat_segs), len(bare_segs)
    while stack:
        st = stack.pop()
        if st in seen:
            continue
        seen.add(st)
        i, j, matched = st
        if i == n_pat:
            if matched:
                return True
            continue
        seg = pat_segs[i]
        if seg == "**":
            stack.append((i + 1, j, matched))
            stack.append((i, j + 1, True) if j < n_bare else (i + 1, n_bare, True))
        elif j == n_bare or fnmatch.fnmatchcase(bare_segs[j], seg):
            stack.append((i + 1, min(j + 1, n_bare), True))
    return False


def _check_dockerignore_airgap(
    root: Path,
    forbidden_prefixes: Sequence[str],
    skip_dirs: Optional[Set[str]] = None,
) -> List[str]:
    dockerfiles = find_dockerfiles(root, skip_dirs=skip_dirs)
    if not dockerfiles:
        return []
    root_di = root / ".dockerignore"
    missing_di: List[str] = []
    di_targets: Dict[Path, str] = {}
    for df_rel in dockerfiles:
        local_di = root / f"{df_rel}.dockerignore"
        if local_di.is_file():
            di_targets[local_di] = f"{df_rel}.dockerignore"
        elif root_di.is_file():
            di_targets[root_di] = ".dockerignore"
        else:
            missing_di.append(df_rel)
    violations: List[str] = []
    if missing_di:
        sample = ", ".join(missing_di[:3])
        violations.append(
            f"[DockerignoreAirgap] Dockerfile(s) ({sample}) present without .dockerignore excluding .rule0 and .agents"
        )
    for di_path, label in di_targets.items():
        rules: List[Tuple[bool, str]] = []
        for ln in di_path.read_text(encoding="utf-8", errors="replace").splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            is_neg = s.startswith("!")
            if is_neg:
                s = s[1:].strip()
            s = s.replace("\\", "/")
            while s.startswith("./"):
                s = s[2:]
            norm = "**" if (is_neg and s in {".", "/"}) else "/".join(seg for seg in s.strip("/").split("/") if seg)
            if norm:
                rules.append((is_neg, norm))
        for raw in forbidden_prefixes:
            bare_segs = tuple(seg for seg in raw.replace("\\", "/").strip().strip("/").split("/") if seg)
            if not bare_segs:
                continue
            bare = "/".join(bare_segs)
            pos_pats = {"*", "**", "**/*"}
            for k in range(1, len(bare_segs) + 1):
                pref = "/".join(bare_segs[:k])
                pos_pats.update((pref, f"{pref}/*", f"{pref}/**", f"**/{pref}", f"**/{pref}/*", f"**/{pref}/**"))
            excluded = False
            was_excluded = False
            for is_neg, norm in rules:
                if not is_neg:
                    if norm in pos_pats:
                        excluded = True
                        was_excluded = True
                elif excluded and _dockerignore_neg_overlaps(tuple(norm.split("/")), bare_segs):
                    excluded = False
            if not excluded:
                if was_excluded:
                    violations.append(
                        f"[DockerignoreAirgap] {label} re-includes forbidden dev-governance path {bare!r} via '!' negation"
                    )
                else:
                    violations.append(f"[DockerignoreAirgap] {label} is missing dev-governance exclusion {bare!r}")
    return violations




def resolve_plugin_cache_path(repo_root: Path, plugin_name: str) -> Optional[Path]:
    """Return a collision-free cache path under `<gitdir>` for an `extra_checks_module` plugin.

    Prevents repo-specific check plugins from clobbering `<gitdir>/rule0_ast_cache.json`
    (which is owned exclusively by `rule0/guard.py`).
    """
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(plugin_name or "").strip()).strip("._")
    if not safe:
        raise ValueError("plugin_name must contain at least one alphanumeric character")
    git_dir = resolve_git_dir(repo_root)
    if git_dir is not None:
        return git_dir / f"rule0_plugin_{safe}_cache.json"
    return None




def _load_extra_checks_plugin(repo_root: Path, rel_module_path: str) -> Any:
    root = Path(repo_root).resolve()
    mod_path = (root / rel_module_path).resolve()
    try:
        mod_path.relative_to(root)
    except ValueError as exc:
        raise ConfigError(f"extra_checks_module escapes repo_root: {rel_module_path!r}") from exc
    if not mod_path.is_file():
        raise FileNotFoundError(f"Configured extra_checks_module not found: {mod_path}")
    spec = importlib.util.spec_from_file_location("_rule0_repo_extra_checks", mod_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load extra_checks_module from {mod_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod




def _strip_dot_slash_prefix(path_str: str) -> str:
    norm = path_str.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _is_under_locked_clean_path(rel_posix: str, locked_prefixes: Sequence[str]) -> bool:
    norm = _strip_dot_slash_prefix(rel_posix)
    for raw in locked_prefixes:
        pref = _strip_dot_slash_prefix(raw.strip()).rstrip("/")
        if not pref:
            continue
        if norm == pref or norm.startswith(pref + "/"):
            return True
    return False




def audit_repo_rule0_invariants(
    repo_root: Path,
    *,
    config: Optional[ProjectConfig] = None,
    use_cache: bool = True,
    allow_tree_pass_cache: Optional[bool] = None,
    cache_hit_out: Optional[Dict[str, str]] = None,
) -> List[str]:
    """Run all configured deterministic Rule 0 structural invariants across ``repo_root``."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    r0 = cfg.rule0
    if sys.version_info[:2] < r0.min_python_version:
        raise RuntimeError(
            f"rule0 guard requires Python >= {r0.min_python_version[0]}.{r0.min_python_version[1]} "
            f"(configured in rule0.min_python_version); running {sys.version_info[0]}.{sys.version_info[1]}."
        )
    eff_pass_cache = bool(use_cache if allow_tree_pass_cache is None else allow_tree_pass_cache)
    pass_tree_sha: Optional[str] = None
    pass_cache_key: Optional[str] = None
    if eff_pass_cache:
        is_hit, pass_tree_sha, pass_cache_key = lookup_guard_pass_cache(root, cfg, check_mode="check")
        if is_hit and pass_tree_sha:
            if cache_hit_out is not None:
                cache_hit_out["tree_sha"] = pass_tree_sha
                cache_hit_out["check_mode"] = "check"
            return []
    skip_dirs = set(r0.skip_dirs)
    violations: List[str] = []

    if r0.check_dockerignore_airgap:
        violations.extend(_check_dockerignore_airgap(root, r0.forbidden_runtime_prefixes, skip_dirs=skip_dirs))

    if r0.check_workflow_version_pins:
        violations.extend(item["message"] for item in audit_workflow_version_pin_drift(root))

    if r0.private_package_prefix is not None:
        violations.extend(audit_private_package_namespace(root, r0.private_package_prefix))

    if r0.forbid_public_pypi_publish:
        violations.extend(audit_forbid_public_pypi_publish(root))

    if r0.check_package_import_closure:
        violations.extend(audit_package_import_closure(root, skip_dirs=skip_dirs))

    if r0.bundle_manifests:
        violations.extend(audit_bundle_manifests(root, r0.bundle_manifests, skip_dirs=skip_dirs))

    for am in iter_agents_md_files(root, skip_dirs):
        sz = am.stat().st_size
        if sz >= r0.agents_md_max_bytes:
            violations.append(
                f"[L4 AGENTS Budget] {am.relative_to(root).as_posix()} is {sz} bytes (>= {r0.agents_md_max_bytes})"
            )

    for req_rel in r0.required_governance_files:
        if not (root / req_rel).is_file():
            violations.append(f"[GovernanceMissing] Required governance file missing: {req_rel}")

    violations.extend(audit_antigravity_skills_json(root))

    syntax_violations, by_category, scanned_rels = collect_ast_category_findings(root, cfg, use_cache=use_cache)
    violations.extend(syntax_violations)

    if r0.max_module_lines is not None:
        for rel in scanned_rels:
            fp = (root / rel).resolve()
            if not fp.is_file() or not is_under_any_dir(fp, root, r0.strict_src_dirs):
                continue
            mod_lines = fp.read_text(encoding="utf-8-sig", errors="replace").splitlines()
            if len(mod_lines) > r0.max_module_lines and not (
                any(RULE0_OK_RE.search(ln) for ln in mod_lines[:5])
                or (rel.endswith(".java") and has_java_header_rule0_ok(mod_lines[:5]))
            ):
                violations.append(
                    f"[ModuleLineBudget] {rel} has {len(mod_lines)} lines (> max_module_lines={r0.max_module_lines})"
                )

    for cat, items in by_category.items():
        if cat not in r0.ratchet_caps:
            violations.extend(msg for _rel, msg in items)
            continue
        cap = int(r0.ratchet_caps[cat])
        locked_hits: List[str] = []
        ratcheted_items: List[str] = []
        for rel, msg in items:
            if _is_under_locked_clean_path(rel, r0.locked_clean_paths):
                locked_hits.append(f"[LockedCleanPath] {msg}")
            else:
                ratcheted_items.append(msg)
        violations.extend(locked_hits)
        if len(ratcheted_items) > cap:
            violations.append(
                f"[RatchetCapExceeded] category '{cat}' has {len(ratcheted_items)} violations (ratchet cap={cap}; tighten debt, never increase)"
            )
            violations.extend(ratcheted_items)

    if r0.layer_gravity is not None:
        violations.extend(audit_repo_layer_gravity(root, cfg))

    try:
        violations.extend(run_plugin_checks(root, cfg, use_cache=use_cache))
    except PluginLoadError as exc:
        violations.append(f"[Rule0PluginFailClosed] {exc}")

    if r0.extra_checks_module:
        try:
            plugin = _load_extra_checks_plugin(root, r0.extra_checks_module)
            audit_fn = getattr(plugin, "audit_repo", None)
            if not callable(audit_fn):
                violations.append(
                    f"[ExtraChecksInvalid] {r0.extra_checks_module} must expose callable `audit_repo(repo_root, config)`"
                )
            else:
                effective_use_cache = bool(use_cache and r0.use_ast_cache)
                sig = inspect.signature(audit_fn)
                accepts_use_cache = "use_cache" in sig.parameters or any(
                    p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
                )
                extra_findings = (
                    audit_fn(root, cfg, use_cache=effective_use_cache)
                    if accepts_use_cache
                    else audit_fn(root, cfg)
                )
                violations.extend(str(item) for item in extra_findings)
        except (OSError, ImportError, ConfigError, ValueError, RuntimeError) as exc:
            violations.append(f"[ExtraChecksFailClosed] Failed running {r0.extra_checks_module}: {exc}")

    for cmd in r0.extra_check_commands:
        cmd_display = " ".join(cmd)
        try:
            proc = subprocess.run(
                list(cmd),
                cwd=str(root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=r0.extra_check_command_timeout_seconds,
            )
        except subprocess.TimeoutExpired:
            violations.append(
                f"[ExtraCheckCommand] Command `{cmd_display}` timed out after "
                f"{r0.extra_check_command_timeout_seconds}s"
            )
            continue
        except OSError as exc:
            violations.append(f"[ExtraCheckCommand] Failed executing `{cmd_display}`: {exc}")
            continue
        if proc.returncode != 0:
            raw_out = (proc.stderr or proc.stdout or "").strip()
            snippet_lines = [ln.strip() for ln in raw_out.splitlines() if ln.strip()][:3]
            snippet = " | ".join(snippet_lines)[:240]
            suffix = f": {snippet}" if snippet else ""
            violations.append(
                f"[ExtraCheckCommand] Command `{cmd_display}` failed (exit {proc.returncode}){suffix}"
            )

    if not violations and eff_pass_cache and pass_tree_sha:
        record_guard_pass_cache(
            root,
            cfg,
            tree_sha=pass_tree_sha,
            check_mode="check",
            cache_key=pass_cache_key,
        )

    return violations


def resolve_diff_base_ref(
    root: Path,
    base_ref: Optional[str] = None,
    *,
    default_branch: Optional[str] = None,
) -> Optional[str]:
    if base_ref:
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--verify", base_ref],
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Explicit --base-ref {base_ref!r} could not be resolved: {proc.stderr.strip()}")
        if base_ref != "HEAD":
            mb = subprocess.run(
                ["git", "-C", str(root), "merge-base", base_ref, "HEAD"],
                capture_output=True,
                text=True,
                check=False,
                timeout=10.0,
            )
            if mb.returncode == 0 and mb.stdout.strip():
                return mb.stdout.strip()
        return base_ref
    candidates: List[str] = []
    if default_branch and default_branch.strip():
        clean = default_branch.strip().removeprefix("origin/").removeprefix("refs/heads/").strip()
        if clean:
            for c in (f"origin/{clean}", clean):
                if c not in candidates:
                    candidates.append(c)
    sym = subprocess.run(
        ["git", "-C", str(root), "symbolic-ref", "--short", "refs/remotes/origin/HEAD"],
        capture_output=True,
        text=True,
        check=False,
        timeout=10.0,
    )
    if sym.returncode == 0 and sym.stdout.strip():
        ref = sym.stdout.strip()
        if ref not in candidates:
            candidates.append(ref)
    for fallback in ("origin/main", "origin/master", "main", "master", "HEAD"):
        if fallback not in candidates:
            candidates.append(fallback)
    for cand in candidates:
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--verify", cand],
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )
        if proc.returncode == 0:
            if cand != "HEAD":
                mb = subprocess.run(
                    ["git", "-C", str(root), "merge-base", cand, "HEAD"],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=10.0,
                )
                if mb.returncode == 0 and mb.stdout.strip():
                    return mb.stdout.strip()
            return cand
    empty_or_head = resolve_git_head_or_empty_tree(root)
    if empty_or_head in GIT_EMPTY_TREE_SHAS:
        return empty_or_head
    return None


def _write_stamp_atomic(stamp_path: Path, sha: str) -> None:
    stamp_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_sp = stamp_path.with_name(f"{stamp_path.name}.tmp.{os.getpid()}")
    tmp_sp.write_text(sha, encoding="utf-8")
    os.replace(tmp_sp, stamp_path)


def _collect_diff_added_python_lines(
    root: Path,
    base_ref: Optional[str] = None,
    *,
    resolved_base: Optional[str] = None,
    staged: bool = False,
) -> Dict[str, Set[int]]:
    if staged:
        diff_cmd = build_canonical_git_diff_cmd(root, ["--cached", "--unified=0", "--", "*.py"])
        diff_label = "staged index"
    else:
        eff_base = resolved_base if resolved_base is not None else resolve_diff_base_ref(root, base_ref=base_ref)
        if eff_base is None:
            return {}
        diff_cmd = build_canonical_git_diff_cmd(root, ["--unified=0", eff_base, "--", "*.py"])
        diff_label = eff_base
    proc = subprocess.run(
        diff_cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=30.0,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git diff failed against {diff_label}: {proc.stderr.strip()}")

    added_map: Dict[str, Set[int]] = {}
    cur_file: Optional[str] = None
    cur_line = 0
    for raw in proc.stdout.splitlines():
        if raw.startswith("+++ b/"):
            cur_file = raw[6:].strip()
            added_map.setdefault(cur_file, set())
        elif raw.startswith("@@ "):
            m = re.search(r"\+(\d+)(?:,(\d+))?", raw)
            if m:
                cur_line = int(m.group(1))
        elif cur_file is not None and raw.startswith("+") and not raw.startswith("+++"):
            added_map[cur_file].add(cur_line)
            cur_line += 1
        elif cur_file is not None and not raw.startswith("-"):
            cur_line += 1
    return added_map


def compute_code_diff_sha256(root: Path, *, config: Optional[ProjectConfig] = None) -> str:
    """Hash modified/untracked files under configured ``watch_paths`` (empty string when clean)."""
    resolved = Path(root).resolve()
    cfg = config if config is not None else load_config(resolved)
    existing_watches = [rel for rel in cfg.rule0.watch_paths if (resolved / rel).exists()]
    if not existing_watches:
        return ""
    try:
        st = subprocess.run(
            ["git", "-C", str(resolved), "-c", "core.quotepath=false", "status", "--porcelain", "--", *existing_watches],
            capture_output=True,
            text=True,
            check=True,
            timeout=15.0,
        )
        diff_ref = resolve_git_head_or_empty_tree(resolved)
        df = subprocess.run(
            build_canonical_git_diff_cmd(resolved, [diff_ref, "--", *existing_watches]),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True,
            timeout=30.0,
        )
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"git inspection failed: {exc}") from exc
    if not st.stdout.strip() and not df.stdout.strip():
        return ""
    h = hashlib.sha256()
    h.update(st.stdout.encode("utf-8"))
    h.update(b"\n--\n")
    h.update(df.stdout.encode("utf-8"))
    return h.hexdigest()


def audit_diff_rule0_invariants(
    repo_root: Path,
    *,
    base_ref: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
    staged: bool = False,
    pr_body: Optional[str] = None,
    use_cache: bool = True,
    allow_tree_pass_cache: Optional[bool] = None,
    cache_hit_out: Optional[Dict[str, str]] = None,
) -> List[str]:
    """Audit Python files touched in the active diff (or staged index when ``staged=True``)."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    r0 = cfg.rule0
    if sys.version_info[:2] < r0.min_python_version:
        raise RuntimeError(
            f"rule0 diff guard requires Python >= {r0.min_python_version[0]}.{r0.min_python_version[1]}; "
            f"running {sys.version_info[0]}.{sys.version_info[1]}."
        )
    eff_pass_cache = bool(use_cache if allow_tree_pass_cache is None else allow_tree_pass_cache)
    diff_check_mode: Optional[str] = None
    pass_tree_sha: Optional[str] = None
    pass_cache_key: Optional[str] = None
    if staged:
        eff_base = None
        added_map = _collect_diff_added_python_lines(root, staged=True)
        untracked: Set[str] = set()
    else:
        eff_base = resolve_diff_base_ref(root, base_ref=base_ref, default_branch=cfg.worktree.default_branch)
        if eff_pass_cache:
            diff_check_mode = build_diff_check_mode(root, eff_base, pr_body=pr_body)
            if diff_check_mode is not None:
                is_hit, pass_tree_sha, pass_cache_key = lookup_guard_pass_cache(
                    root, cfg, check_mode=diff_check_mode
                )
                if is_hit and pass_tree_sha:
                    if cache_hit_out is not None:
                        cache_hit_out["tree_sha"] = pass_tree_sha
                        cache_hit_out["check_mode"] = diff_check_mode
                    return []
        added_map = _collect_diff_added_python_lines(root, base_ref=base_ref, resolved_base=eff_base)
        zero_config_diff = cfg.config_path is None and not any((root / d).exists() for d in r0.strict_src_dirs)
        untracked_globs: List[str] = []
        if zero_config_diff:
            untracked_globs = ["*.py", "**/*.py"]
        else:
            for d in r0.scan_dirs:
                norm = d.rstrip("/")
                if norm.endswith(".py") or (root / norm).is_file():
                    untracked_globs.append(norm)
                else:
                    untracked_globs.append(f"{norm}/*.py")
                    untracked_globs.append(f"{norm}/**/*.py")
        st = subprocess.run(
            ["git", "-C", str(root), "-c", "core.quotepath=false", "ls-files", "--others", "--exclude-standard", "--", *untracked_globs],
            capture_output=True,
            text=True,
            check=False,
            timeout=15.0,
        )
        if st.returncode != 0:
            raise RuntimeError(f"git ls-files (untracked files) failed: {st.stderr.strip()}")
        skip_dirs = set(r0.skip_dirs)
        untracked = {
            ln.strip()
            for ln in st.stdout.splitlines()
            if ln.strip() and not (set(Path(ln.strip()).parts) & skip_dirs)
        }
    if staged:
        zero_config_diff = cfg.config_path is None and not any((root / d).exists() for d in r0.strict_src_dirs)
    touched_files = sorted(set(added_map.keys()) | untracked)

    violations: List[str] = []
    root_resolved = root.resolve()
    skip_dirs_all = set(r0.skip_dirs)
    test_dirs_cfg = tuple(cfg.test_audit.test_dirs)
    test_dir_names = set(test_dirs_cfg) | {"tests", "test", "__tests__"}
    for rel in touched_files:
        raw_fp = root_resolved / rel
        fp = raw_fp.resolve()
        if fp.suffix != ".py":
            continue
        if not staged:
            if raw_fp.is_symlink() or not fp.is_file():
                continue
        if zero_config_diff:
            if not fp.is_relative_to(root_resolved):
                continue
            rel_resolved_parts = fp.relative_to(root_resolved).parts
            if (set(Path(rel).parts) & skip_dirs_all) or (set(rel_resolved_parts) & skip_dirs_all):
                continue
            fname = Path(rel).name
            if (
                is_under_any_dir(fp, root_resolved, test_dirs_cfg)
                or (set(Path(rel).parts[:-1]) & test_dir_names)
                or (set(rel_resolved_parts[:-1]) & test_dir_names)
                or fname == "conftest.py"
                or fname.startswith("test_")
                or fname.endswith("_test.py")
            ):
                continue
            in_strict_src = True
        else:
            if not is_under_any_dir(fp, root, r0.scan_dirs):
                continue
            in_strict_src = is_under_any_dir(fp, root, r0.strict_src_dirs)
        added_lns = added_map.get(rel)
        source_override: Optional[str] = None
        if staged:
            blob = subprocess.run(
                ["git", "-C", str(root), "show", f":{rel}"],
                capture_output=True,
                text=True,
                encoding="utf-8-sig",
                errors="replace",
                check=False,
                timeout=15.0,
            )
            if blob.returncode != 0:
                if not added_lns:
                    continue
                raise RuntimeError(f"git show :{rel} failed: {blob.stderr.strip()}")
            source_override = blob.stdout
        try:
            res = scan_python_file(fp, rel, in_strict_src=in_strict_src, cfg=cfg, source_override=source_override)
        except SyntaxError as exc:
            violations.append(f"[SyntaxError] {rel}:{exc.lineno}: {exc.msg}")
            continue

        def _is_touched(ln: int) -> bool:
            return rel in untracked or (added_lns is not None and ln in added_lns)

        if r0.check_broad_except:
            for item in res["broad"]:
                if _is_touched(int(item["line"])):
                    violations.append(f"[Diff BroadExcept] {rel}:{item['line']} `{item['handler']}`")
        if r0.check_data_swallowers:
            for item in res["data_swallow"]:
                if _is_touched(int(item["line"])):
                    violations.append(f"[Diff SilentSwallower] {rel}:{item['line']} `{item['handler']}`")
        if r0.check_auto_defaults:
            for item in res["auto_defaults"]:
                if _is_touched(int(item["line"])):
                    violations.append(f"[Diff AutoDefault] {rel}:{item['line']} `{item['func']}({item['param']}='auto')`")
        if r0.check_private_imports:
            for item in res["priv_imports"]:
                if _is_touched(int(item["line"])):
                    violations.append(f"[Diff PrivateImport] {rel}:{item['line']} `from {item['module']} import {item['symbol']}`")
        if r0.check_hardcoded_paths_in_src:
            for item in res["hardcoded_paths"]:
                if _is_touched(int(item["line"])):
                    violations.append(f"[Diff HardcodedPath] {rel}:{item['line']} literal `{item['literal']!r}`")
        if r0.check_runtime_airgap:
            for item in res.get("runtime_airgap", ()):
                if _is_touched(int(item["line"])):
                    violations.append(
                        f"[Diff RuntimeAirgap] {rel}:{item['line']} production code must not import dev-governance package (`{item['stmt']}`)"
                    )
        if r0.check_inline_vocab_in_diff:
            for item in res["inline_vocabs"]:
                start_ln = int(item["line"])
                end_ln = int(item.get("end_line") or start_ln)
                if any(_is_touched(ln) for ln in range(start_ln, end_ln + 1)):
                    violations.append(
                        f"[Diff InlineVocab] {rel}:{start_ln} `{item['target']}` has {item['count']} inline strings"
                    )
        if r0.check_magic_numbers_in_diff and in_strict_src:
            for item in res.get("magic_numbers", ()):
                if _is_touched(int(item["line"])):
                    violations.append(
                        f"[Diff MagicNumber] {rel}:{item['line']} bare numeric literal `{item['value']}` — promote to a named UPPER_CASE constant or annotate with `# rule0-ok:`"
                    )
            for item in res.get("unguarded_env_casts", ()):
                if _is_touched(int(item["line"])):
                    violations.append(
                        f"[Diff UnguardedEnvCast] {rel}:{item['line']} unguarded `{item['expr']}` numeric cast without bounds clamping/validation"
                    )
        if r0.check_subprocess_timeout:
            for item in res.get("subprocess_timeouts", ()):
                if _is_touched(int(item["line"])):
                    violations.append(
                        f"[Diff SubprocessNoTimeout] {rel}:{item['line']} `{item.get('call', 'subprocess.run')}()` must specify an explicit finite `timeout=`"
                    )
        for item in res.get("http_timeouts", ()):
            if _is_touched(int(item["line"])):
                violations.append(
                    f"[Diff HttpNoTimeout] {rel}:{item['line']} `{item.get('call', 'urlopen')}()` must specify an explicit finite `timeout=`"
                )
        for item in res.get("nan_equalities", ()):
            if _is_touched(int(item["line"])):
                violations.append(
                    f"[Diff NanEquality] {rel}:{item['line']} direct equality comparison against NaN is always False/True — use `math.isnan()` or `math.isfinite()`"
                )
        for item in res.get("non_atomic_state_writes", ()):
            if _is_touched(int(item["line"])):
                violations.append(
                    f"[Diff NonAtomicStateWrite] {rel}:{item['line']} direct `.{item['method']}()` on state/cache target `{item['target']}` — write to a sibling temp file and `os.replace()` atomically (or annotate `# rule0-ok:`)"
                )
        if r0.check_unsafe_path_strip:
            for item in res.get("unsafe_path_strips", ()):
                if _is_touched(int(item["line"])):
                    violations.append(
                        f"[Diff UnsafePathLstrip] {rel}:{item['line']} `.lstrip({item['chars']!r})` strips character sets and corrupts dot-directories; use `.removeprefix('./')` or `PurePosixPath`"
                    )
        if r0.check_signal_handler_base_exception:
            for item in res.get("signal_handler_exceptions", ()):
                raise_start = int(item["line"])
                raise_end = int(item.get("end_line") or raise_start)
                reg_lines = [int(ln) for ln in (item.get("reg_lines") or [item["reg_line"]])]
                exc_lines = [int(ln) for ln in (item.get("exc_def_lines") or ())]
                if not exc_lines and item.get("exc_def_line") is not None:
                    exc_lines.append(int(item["exc_def_line"]))
                candidate_lines = [
                    *range(raise_start, raise_end + 1),
                    int(item["handler_line"]),
                    *reg_lines,
                    *exc_lines,
                ]
                if any(_is_touched(ln) for ln in candidate_lines):
                    violations.append(
                        format_signal_handler_exception_violation(item, prefix="[Diff SignalHandlerException]")
                    )
        for item in res.get("function_complexity", ()):
            start_ln = int(item.get("span_start") or item["line"])
            end_ln = int(item.get("end_line") or item["line"])
            if any(_is_touched(ln) for ln in range(start_ln, end_ln + 1)):
                violations.append(format_function_complexity_violation(item, prefix="[Diff FunctionComplexity]"))

    if is_java_guard_enabled(cfg):
        violations.extend(audit_diff_java_guard(root, cfg, resolved_base=eff_base, staged=staged))

    if r0.layer_gravity is not None:
        violations.extend(audit_diff_layer_gravity(root, cfg, resolved_base=eff_base, staged=staged))

    if cfg.test_audit.code_diff_test_policy == "enforce":
        violations.extend(audit_code_diff_requires_tests(root, cfg, base_ref=eff_base, staged=staged))

    try:
        plugin_diff_viols = run_plugin_diff_checks(
            root,
            cfg,
            staged=staged,
            base_ref=base_ref,
            resolved_base=eff_base,
            diff_files=sorted(touched_files),
            diff_entries=[("M", rel) for rel in sorted(touched_files)],
            pr_body=pr_body,
            use_cache=use_cache,
        )
        seen_pv = set(violations)
        for pv in plugin_diff_viols:
            if pv not in seen_pv:
                seen_pv.add(pv)
                violations.append(pv)
    except PluginLoadError as exc:
        violations.append(f"[Rule0PluginFailClosed] {exc}")

    if r0.extra_checks_module:
        try:
            plugin = _load_extra_checks_plugin(root, r0.extra_checks_module)
            diff_fn = getattr(plugin, "audit_diff", None)
            if callable(diff_fn):
                violations.extend(str(x) for x in diff_fn(root, touched_files, added_map, cfg))
        except (OSError, ImportError, ConfigError, ValueError, RuntimeError) as exc:
            violations.append(f"[ExtraDiffChecksFailClosed] Failed running {r0.extra_checks_module}: {exc}")

    if not violations and not staged and eff_pass_cache and diff_check_mode is not None and pass_tree_sha:
        record_guard_pass_cache(
            root,
            cfg,
            tree_sha=pass_tree_sha,
            check_mode=diff_check_mode,
            cache_key=pass_cache_key,
        )

    return violations


def find_unannotated_broad_excepts(
    repo_root: Path,
    target_paths: Sequence[str],
    *,
    config: Optional[ProjectConfig] = None,
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Return unannotated broad except handlers under ``target_paths``."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    skip_dirs = set(cfg.rule0.skip_dirs)
    items: List[Dict[str, Any]] = []
    errs: List[str] = []
    for raw in target_paths:
        p = Path(raw)
        cand = p.resolve() if p.is_absolute() else (root / p).resolve()
        if not cand.exists():
            raise FileNotFoundError(f"Path does not exist: {raw!r}")
        files = [cand] if cand.is_file() else walk_py_files(cand, skip_dirs)
        for fp in files:
            rel = fp.relative_to(root).as_posix()
            try:
                res = scan_python_file(fp, rel, in_strict_src=True, cfg=cfg)
                items.extend(res["broad"])
            except SyntaxError as exc:
                errs.append(f"{rel}:{exc.lineno}: {exc.msg}")
    return items, errs


def find_silent_data_swallowers(
    repo_root: Path,
    target_paths: Sequence[str],
    *,
    config: Optional[ProjectConfig] = None,
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Return silent data-corruption exception handlers under ``target_paths``."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    skip_dirs = set(cfg.rule0.skip_dirs)
    items: List[Dict[str, Any]] = []
    errs: List[str] = []
    for raw in target_paths:
        p = Path(raw)
        cand = p.resolve() if p.is_absolute() else (root / p).resolve()
        if not cand.exists():
            raise FileNotFoundError(f"Path does not exist: {raw!r}")
        files = [cand] if cand.is_file() else walk_py_files(cand, skip_dirs)
        for fp in files:
            rel = fp.relative_to(root).as_posix()
            try:
                res = scan_python_file(fp, rel, in_strict_src=True, cfg=cfg)
                items.extend(res["data_swallow"])
            except SyntaxError as exc:
                errs.append(f"{rel}:{exc.lineno}: {exc.msg}")
    return items, errs


# ---------------------------------------------------------------------------
# Lifecycle Hook JSON Handler (PreInvocation / PreToolUse / Stop)
# ---------------------------------------------------------------------------


def _resolve_repo_root_from_payload(payload: Mapping[str, Any]) -> Path:
    ws_paths = payload.get("workspacePaths")
    if isinstance(ws_paths, list):
        for raw in ws_paths:
            if isinstance(raw, str) and raw.strip():
                cand = Path(raw.strip())
                if cand.exists():
                    return cand.resolve()
    cwd = payload.get("cwd")
    if isinstance(cwd, str) and cwd.strip():
        cand = Path(cwd.strip())
        if cand.exists():
            return cand.resolve()
    return Path.cwd().resolve()


def _resolve_hook_target_config(
    target_root: Path,
    fallback_root: Path,
    fallback_cfg: ProjectConfig,
    loaded_target_cfg: Optional[ProjectConfig] = None,
) -> ProjectConfig:
    if loaded_target_cfg is not None:
        return loaded_target_cfg if loaded_target_cfg.config_path is not None else fallback_cfg
    if target_root == fallback_root:
        return fallback_cfg
    if (target_root / ".agents" / "rule0.json").is_file() or (target_root / ".rule0.json").is_file():
        return load_config(target_root)
    return fallback_cfg


_HOOK_MAX_VIOLATIONS = 100


def _format_hook_violation_list(items: Sequence[str], *, max_items: int = _HOOK_MAX_VIOLATIONS) -> str:
    shown = list(items[:max_items])
    out = "- " + "\n- ".join(shown)
    remaining = len(items) - len(shown)
    if remaining > 0:
        out += f"\n- ... (+{remaining} more; run 'rule0 guard --repo-root . --check --no-cache' to see all)"
    return out


def _format_combined_hook_violations(
    structural_violations: Sequence[str],
    diff_violations: Sequence[str],
    *,
    structural_header: str,
    diff_header: str,
) -> str:
    parts: List[str] = []
    if structural_violations:
        parts.append(f"{structural_header}:\n{_format_hook_violation_list(structural_violations)}")
    if diff_violations:
        parts.append(f"{diff_header}:\n{_format_hook_violation_list(diff_violations)}")
    return "\n\n".join(parts)


def handle_hook_payload(
    payload: Mapping[str, Any],
    *,
    repo_root: Optional[Path] = None,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Handle `PreInvocation`, `PreToolUse`, and `Stop` lifecycle hook JSON payloads."""
    if not isinstance(payload, Mapping):
        raise ValueError(f"Hook payload must be a JSON object, got {type(payload).__name__}")
    if is_claude_hook_payload(payload):
        norm = normalize_claude_hook_payload(payload)
        event_norm = str(norm.get("hookEventName") or "")
        if event_norm.strip() == "PreInvocation":
            norm = {**norm, "transcriptPath": ""}
        return format_claude_hook_response(
            event_norm,
            handle_hook_payload(norm, repo_root=repo_root, config=config),
        )
    root = Path(repo_root).resolve() if repo_root else _resolve_repo_root_from_payload(payload)
    cfg = config if config is not None else load_config(root)
    event_name = str(payload.get("hookEventName") or "").strip()
    conv_id = str(payload.get("conversationId") or "").strip()
    artifact_dir = payload.get("artifactDirectoryPath")

    if event_name == "PreInvocation":
        # Capture exact pre-turn diff hash on invocationNum == 0 so Stop knows whether
        # THIS turn actually mutated watched files (eliminating read-only false positives).
        if parse_zero_invocation_num(payload.get("invocationNum", 0)):
            try:
                base_sha = compute_code_diff_sha256(root, config=cfg)
                save_turn_baseline(root, artifact_dir, conv_id, base_sha)
            except RuntimeError:
                pass
            return evaluate_preinvocation_context_advisory(payload, repo_root=root, config=cfg)
        return {}

    if event_name == "PreToolUse":
        tool_call = payload.get("toolCall") or {}
        tool_name = str(tool_call.get("name") or "").strip()
        args = tool_call.get("args") or {}
        cmd_line = str(args.get("CommandLine") or args.get("commandLine") or "")
        raw_cmd_cwd = str(args.get("Cwd") or args.get("cwd") or payload.get("cwd") or "").strip()
        cmd_worktree = Path(raw_cmd_cwd).resolve() if raw_cmd_cwd and Path(raw_cmd_cwd).exists() else root
        is_mutating_release, force_full_sweep, audit_root = classify_release_cmd(
            cmd_line, cmd_worktree, root, config=cfg
        )
        has_local_repo_marker = (cmd_worktree / ".git").exists() or (
            (cmd_worktree / ".agents" / "rule0.json").is_file() or (cmd_worktree / ".rule0.json").is_file()
        )
        hook_root = audit_root if audit_root != root else (cmd_worktree if has_local_repo_marker else root)
        hook_cfg = _resolve_hook_target_config(hook_root, root, cfg)

        if tool_name.lower() in READ_TOOL_NAMES and not cmd_line.strip():
            if not hook_cfg.rule0.pre_read_hook:
                return {"decision": "allow"}
            read_payload = {
                **payload,
                "_rule0_hook_root": str(hook_root),
                "_rule0_repo_root": str(root),
                "_rule0_cmd_worktree": str(cmd_worktree),
            }
            try:
                read_advisory = run_plugin_read_tool_use(hook_root, hook_cfg, read_payload)
            except (PluginLoadError, ConfigError, ValueError, OSError) as exc:
                print(f"WARNING: read-tool plugin advisory skipped: {exc}", file=sys.stderr)
                return {"decision": "allow"}
            if isinstance(read_advisory, Mapping) and read_advisory.get("additionalContext"):
                return {"decision": "allow", "additionalContext": str(read_advisory["additionalContext"])}
            return {"decision": "allow"}

        integration_violation = check_pr_integration_command_guard(
            cmd_line,
            cmd_worktree,
            enforce_pr_integration=hook_cfg.rule0.enforce_pr_integration_guard,
            enforce_dependabot_gate=hook_cfg.rule0.enforce_dependabot_gate,
            default_branch=hook_cfg.worktree.default_branch,
        )
        if integration_violation:
            return {"decision": "deny", "reason": record_hook_block(hook_root, source="pre_tool_use", reason=integration_violation, config=hook_cfg)}

        leak_violation = check_cross_repo_gh_leak_guard(
            cmd_line,
            cmd_worktree,
            config=hook_cfg,
            source_root=root,
        )
        if leak_violation:
            return {"decision": "deny", "reason": record_hook_block(hook_root, source="pre_tool_use", reason=leak_violation, config=hook_cfg)}

        public_issue_violation = check_public_issue_author_guard(
            cmd_line,
            cmd_worktree,
            config=hook_cfg,
            source_root=root,
        )
        if public_issue_violation:
            return {"decision": "deny", "reason": record_hook_block(hook_root, source="pre_tool_use", reason=public_issue_violation, config=hook_cfg)}

        public_pr_violation = check_public_pr_author_guard(
            cmd_line,
            cmd_worktree,
            config=hook_cfg,
            source_root=root,
        )
        if public_pr_violation:
            return {"decision": "deny", "reason": record_hook_block(hook_root, source="pre_tool_use", reason=public_pr_violation, config=hook_cfg)}

        claim_violation, claim_warnings = check_issue_claim_command_guard(
            cmd_line,
            cmd_worktree,
            config=hook_cfg,
        )
        for claim_warn in claim_warnings:
            print(f"WARNING: {claim_warn}", file=sys.stderr)
        if claim_violation:
            return {"decision": "deny", "reason": record_hook_block(hook_root, source="pre_tool_use", reason=claim_violation, config=hook_cfg)}

        issue_targets = (
            extract_issue_create_targets(cmd_line, cmd_worktree, config=hook_cfg, source_root=hook_root)
            if cmd_line.strip()
            else []
        )
        plugin_payload = {
            **payload,
            "_rule0_hook_root": str(hook_root),
            "_rule0_repo_root": str(root),
            "_rule0_cmd_worktree": str(cmd_worktree),
            "_rule0_issue_create_targets": issue_targets,
        }
        try:
            plugin_decision = run_plugin_pre_tool_use(hook_root, hook_cfg, plugin_payload)
        except PluginLoadError as exc:
            plugin_decision = {"decision": "deny", "reason": f"[Rule0PluginFailClosed] {exc}"}
        if plugin_decision is not None and plugin_decision.get("decision") == "deny":
            reason_msg = str(plugin_decision.get("reason") or "[Rule0Plugin] Blocked by plugin")
            return {"decision": "deny", "reason": record_hook_block(hook_root, source="pre_tool_use", reason=reason_msg, config=hook_cfg)}

        if is_mutating_release:
            audit_cfg = cfg if audit_root == root else load_config(audit_root)
            block_cfg = _resolve_hook_target_config(audit_root, root, cfg, audit_cfg)
            violations = audit_repo_rule0_invariants(
                audit_root,
                config=audit_cfg,
                use_cache=not force_full_sweep,
                allow_tree_pass_cache=True,
            )
            diff_violations: List[str] = []
            diff_mode = classify_diff_guard_mode(cmd_line, cmd_worktree)
            if diff_mode is not None:
                try:
                    diff_violations = audit_diff_rule0_invariants(
                        audit_root,
                        config=audit_cfg,
                        staged=(diff_mode == "staged"),
                        use_cache=not force_full_sweep,
                        allow_tree_pass_cache=True,
                    )
                except RuntimeError as exc:
                    if not violations:
                        return {"decision": "deny", "reason": record_hook_block(audit_root, source="pre_tool_use", reason=f"[Rule 0 Diff Fail-Closed] {exc}", config=block_cfg)}
                    diff_violations = [f"[Rule 0 Diff Fail-Closed] {exc}"]
            if violations or diff_violations:
                all_viols = [*violations, *diff_violations]
                reason = _format_combined_hook_violations(
                    violations,
                    diff_violations,
                    structural_header="[Rule 0 AST Gate] Fix structural Rule 0 violations before commit/push/merge",
                    diff_header="[Rule 0 Diff AST Gate] Fix diff-introduced Rule 0 violations",
                )
                return {"decision": "deny", "reason": record_hook_block(audit_root, source="pre_tool_use", reason=reason, config=block_cfg, violations=all_viols)}
        return {"decision": "allow"}

    if event_name == "Stop":
        if not payload.get("fullyIdle", True):
            return {"decision": "stop"}
        if str(payload.get("terminationReason") or "") not in ("", "NO_TOOL_CALL"):
            return {"decision": "stop"}
        if transcript_is_read_only(payload.get("transcriptPath")):
            return {"decision": "stop"}

        try:
            diff_sha = compute_code_diff_sha256(root, config=cfg)
        except RuntimeError as exc:
            return {"decision": "continue", "reason": record_hook_block(root, source="stop", reason=f"[Rule 0 Diff Fail-Closed] {exc}", config=cfg)}
        if not diff_sha:
            return {"decision": "stop"}

        # Primary fix for read-only false positives: if PreInvocation captured a turn-start
        # baseline and watched files did not change during this turn, allow stopping cleanly.
        baseline_sha = load_turn_baseline(root, artifact_dir, conv_id)
        if baseline_sha is not None and baseline_sha == diff_sha:
            return {"decision": "stop"}

        if bool(payload.get("continuationActive", False)):
            return {"decision": "stop"}

        violations = audit_repo_rule0_invariants(root, config=cfg, use_cache=True)
        last_user = str(payload.get("lastUserInput") or "")
        workaround_authorized = bool(_WORKAROUND_AUTH_RE.search(last_user))

        diff_violations: List[str] = []
        if not workaround_authorized:
            try:
                diff_violations = audit_diff_rule0_invariants(root, config=cfg)
            except RuntimeError as exc:
                if not violations:
                    return {"decision": "continue", "reason": record_hook_block(root, source="stop", reason=f"[Rule 0 Diff Fail-Closed] {exc}", config=cfg)}
                diff_violations = [f"[Rule 0 Diff Fail-Closed] {exc}"]

        if violations or diff_violations:
            all_viols = [*violations, *diff_violations]
            reason = _format_combined_hook_violations(
                violations,
                diff_violations,
                structural_header="[Rule 0 AST Gate] Fix structural Rule 0 violations before ending turn",
                diff_header="[Rule 0 Diff AST Gate] Fix diff-introduced Rule 0 violations before ending turn",
            )
            return {"decision": "continue", "reason": record_hook_block(root, source="stop", reason=reason, config=cfg, violations=all_viols)}

        if workaround_authorized:
            return {"decision": "stop"}

        if not should_run_stop_cold_audit(root, cfg):
            return {"decision": "stop"}

        stamp_paths = resolve_stamp_paths(root, artifact_dir)
        for p in stamp_paths:
            if not p.is_file():
                continue
            try:
                if p.read_text(encoding="utf-8").strip() == diff_sha:
                    return {"decision": "stop"}
            except (OSError, UnicodeDecodeError):
                continue
        for p in stamp_paths:
            try:
                _write_stamp_atomic(p, diff_sha)
            except OSError:
                pass
        return {
            "decision": "continue",
            "reason": (
                "[Rule 0 Cold Diff Audit] Watched files changed during this turn. Run the `rule0-diff-audit` "
                "failure-inversion cold review (`rule0 review-pack --allow-dirty --cold-audit-brief`) against "
                "`standards/RULE0.md`, execute `FIX_NOW` findings cleanly, and log `LOG_ISSUE` tickets for "
                "out-of-scope harms. (Single-bounce nudge: the current diff SHA has been recorded for this "
                "turn; further edits will re-trigger this prompt, and Git hooks / CI enforce the final gate.)"
            ),
        }

    return {}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="rule0 AST/Diff Guard & Lifecycle Hook")
    parser.add_argument("--check", action="store_true", help="Run structural Rule 0 checks (and diff audit on dirty Git trees unless --no-check-diff)")
    parser.add_argument("--check-diff", action="store_true", help="Run diff-level Rule 0 AST guard")
    parser.add_argument(
        "--no-check-diff",
        action="store_true",
        help="Skip automatic diff audit during --check in dirty Git working trees",
    )
    parser.add_argument(
        "--check-issue-claim",
        action="store_true",
        help="Enforce opt-in queue.enforce_issue_claim_on_push gate on referenced feature-branch/commit issues",
    )
    parser.add_argument(
        "--pre-push-stdin",
        action="store_true",
        help="Read Git pre-push hook `<local_ref> <local_sha> <remote_ref> <remote_sha>` lines from stdin for --check-issue-claim",
    )
    parser.add_argument(
        "--staged",
        action="store_true",
        help="Diff staged index changes (`git diff --cached`) instead of working tree for --check-diff",
    )
    parser.add_argument("--base-ref", type=str, default=None, help="Explicit git base ref for --check-diff")
    parser.add_argument("--pr-body", type=str, default=None, help="Optional PR body for --check-diff spec_first checks")
    parser.add_argument("--no-cache", action="store_true", help="Bypass rule0_ast_cache.json for cold sweep")
    parser.add_argument("--stamp-diff", action="store_true", help="Stamp current diff SHA-256 as audited")
    parser.add_argument("--list-swallowers", nargs="+", default=None, metavar="PATH")
    parser.add_argument("--list-data-swallowers", nargs="+", default=None, metavar="PATH")
    parser.add_argument("--check-bundle", type=str, default=None, metavar="PATH", help="Fail-closed air-gap check on a deploy archive or directory")
    parser.add_argument("--baseline-report", action="store_true", help="Emit read-only brownfield onboarding baseline & suggested one-way ratchet config")
    parser.add_argument("--advise", action="store_true", help="Emit read-only, non-intrusive suggestions for newly applicable rule0 capabilities")
    parser.add_argument(
        "--check-tracker",
        action="store_true",
        help="Opt-in read-only `gh` issue check with --advise to flag clustered exemptions citing closed issues and stale blocked governance issues",
    )
    parser.add_argument("--friction-report", action="store_true", help="Emit read-only local friction telemetry report (DEC-010)")
    parser.add_argument("--since", type=float, default=None, metavar="DAYS", help="Filter --friction-report to last DAYS days")
    parser.add_argument("--check-session-budget", action="store_true", help="Evaluate session transcript size & tail prompt-token budget before spawning rolling trains (DEC-017)")
    parser.add_argument("--transcript-path", type=str, default=None, help="Explicit transcript.jsonl path for --check-session-budget")
    parser.add_argument("--max-transcript-bytes", type=int, default=DEFAULT_MAX_SESSION_TRANSCRIPT_BYTES, help="Max transcript byte ceiling for --check-session-budget")
    parser.add_argument("--max-prompt-tokens", type=int, default=None, help="Max latest prompt token ceiling for --check-session-budget")
    parser.add_argument("--json", action="store_true", help="Emit JSON output for --list-* / --baseline-report / --advise / --friction-report")
    parser.add_argument("--fail-on-swallowers", action="store_true", help="Exit non-zero if --list-* finds items")
    parser.add_argument("--repo-root", type=str, default=None, help="Target repository root")
    parser.add_argument("--config", type=str, default=None, help="Explicit path to rule0.json")
    parser.add_argument("--artifact-dir", type=str, default=None, help="Artifact directory for stamp files")
    return parser


def _has_dirty_git_diff(repo_root: Path, *, staged: bool = False) -> bool:
    """Return True when ``repo_root`` is inside a Git repo with a valid HEAD and dirty/untracked changes."""
    try:
        head_proc = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--verify", "HEAD^{commit}"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5.0,
        )
        if head_proc.returncode != 0:
            return False
        diff_cmd = (
            build_canonical_git_diff_cmd(repo_root, ["--cached", "--name-only"])
            if staged
            else ["git", "-C", str(repo_root), "status", "--porcelain", "--untracked-files=normal"]
        )
        diff_proc = subprocess.run(
            diff_cmd,
            capture_output=True,
            text=True,
            check=False,
            timeout=15.0,
        )
        if diff_proc.returncode != 0:
            sys.stderr.write(
                f"WARNING: unable to inspect dirty Git status in {repo_root} (exit={diff_proc.returncode}); "
                "run --check-diff explicitly to audit working-tree diffs.\n"
            )
            return False
        return bool((diff_proc.stdout or "").strip())
    except (OSError, subprocess.SubprocessError) as exc:
        sys.stderr.write(
            f"WARNING: unable to inspect dirty Git status in {repo_root} ({exc}); "
            "run --check-diff explicitly to audit working-tree diffs.\n"
        )
        return False


def main(argv: Optional[Sequence[str]] = None) -> int:
    if argv is None and sys.version_info < (3, 12):
        hook_py = Path(__file__).resolve().with_name("hook_python.py")
        spec = importlib.util.spec_from_file_location("rule0_hook_python", hook_py)
        if spec is None or spec.loader is None:
            raise ImportError(f"Unable to load {hook_py}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mod.ensure_hook_python_312(__file__)

    parser = build_parser()
    args = parser.parse_args(argv)
    if args.since is not None and not args.friction_report:
        print("ERROR: --since requires --friction-report.", file=sys.stderr)
        return 2
    if args.check_tracker and not args.advise:
        print("ERROR: --check-tracker requires --advise.", file=sys.stderr)
        return 2
    if args.check_diff and args.no_check_diff:
        print("ERROR: --check-diff and --no-check-diff are mutually exclusive.", file=sys.stderr)
        return 2

    cli_mode = any(
        [
            args.check,
            args.check_diff,
            args.check_issue_claim,
            args.stamp_diff,
            args.list_swallowers is not None,
            args.list_data_swallowers is not None,
            args.check_bundle is not None,
            args.baseline_report,
            args.advise,
            args.friction_report,
            args.check_session_budget,
        ]
    )

    if not cli_mode:
        if sys.stdin.isatty():
            parser.print_help()
            return 0
        raw_stdin = sys.stdin.read()
        if not raw_stdin.strip():
            return 0
        payload = json.loads(raw_stdin)
        if not isinstance(payload, Mapping):
            raise ValueError(f"Hook stdin payload must be a JSON object, got {type(payload).__name__}")
        explicit_root = Path(args.repo_root).resolve() if args.repo_root else None
        explicit_cfg = (
            load_config(
                explicit_root or _resolve_repo_root_from_payload(payload),
                config_path=Path(args.config) if args.config else None,
            )
            if args.config
            else None
        )
        result = handle_hook_payload(payload, repo_root=explicit_root, config=explicit_cfg)
        sys.stdout.write(json.dumps(result) + "\n")
        return 0

    root = Path(args.repo_root).resolve() if args.repo_root else Path.cwd().resolve()
    cfg = load_config(root, config_path=Path(args.config) if args.config else None)
    exit_code = 0

    auto_check_diff = (
        bool(args.check)
        and not bool(args.check_diff)
        and not bool(args.no_check_diff)
        and _has_dirty_git_diff(root, staged=bool(args.staged))
    )
    check_violations: List[str] = []

    if args.check:
        drift_warning = check_materialized_asset_version_drift(root)
        if drift_warning:
            print(f"WARNING: {drift_warning}", file=sys.stderr)
        check_cache_hit: Dict[str, str] = {}
        violations = audit_repo_rule0_invariants(
            root, config=cfg, use_cache=not args.no_cache, cache_hit_out=check_cache_hit
        )
        check_violations = list(violations)
        if not auto_check_diff:
            record_friction_event(root, source=infer_friction_source(), tool="guard", outcome="fail" if violations else "pass", messages=violations, config=cfg)
        if violations:
            for v in violations:
                print(f"VIOLATION: {v}")
            exit_code = 1
        else:
            if check_cache_hit.get("tree_sha"):
                print(f"[Rule 0 Cache HIT: tree={check_cache_hit['tree_sha'][:12]}]")
            elif args.staged and not args.no_cache:
                staged_tree_sha = resolve_clean_staged_tree_sha(root, cfg)
                if staged_tree_sha:
                    record_guard_pass_cache(root, cfg, tree_sha=staged_tree_sha, check_mode="check")
            print(f"OK: 0 Rule 0 structural violations in {root}")

    if args.check_diff or auto_check_diff:
        if args.staged and args.base_ref:
            print("ERROR: --staged and --base-ref are mutually exclusive.", file=sys.stderr)
            return 2
        eff_diff_base = args.base_ref
        if auto_check_diff and eff_diff_base is None and not args.staged:
            eff_diff_base = "HEAD"
        diff_cache_hit: Dict[str, str] = {}
        diff_violations = audit_diff_rule0_invariants(
            root,
            base_ref=eff_diff_base,
            config=cfg,
            staged=args.staged,
            pr_body=args.pr_body,
            use_cache=not args.no_cache,
            cache_hit_out=diff_cache_hit,
        )
        combined_msgs = [*check_violations, *diff_violations] if auto_check_diff else diff_violations
        record_friction_event(root, source=infer_friction_source(), tool="guard", outcome="fail" if combined_msgs else "pass", messages=combined_msgs, config=cfg)
        if diff_violations:
            for v in diff_violations:
                print(f"DIFF VIOLATION: {v}")
            exit_code = 1
        else:
            if diff_cache_hit.get("tree_sha"):
                print(f"[Rule 0 Cache HIT: tree={diff_cache_hit['tree_sha'][:12]}]")
            print(f"OK: 0 Rule 0 diff violations in {root}")

    if args.check_issue_claim:
        if args.pre_push_stdin and not sys.stdin.isatty():
            claim_violations, claim_warnings = audit_pre_push_stdin(root, sys.stdin.read(), config=cfg)
        else:
            claim_violations, claim_warnings = audit_push_issue_claims(root, config=cfg)
        for claim_warn in claim_warnings:
            print(f"WARNING: {claim_warn}", file=sys.stderr)
        if cfg.queue.enforce_issue_claim_on_push:
            record_friction_event(
                root,
                source=infer_friction_source(),
                tool="guard",
                outcome="fail" if claim_violations else "pass",
                messages=claim_violations,
                config=cfg,
            )
            if claim_violations:
                for v in claim_violations:
                    print(f"VIOLATION: {v}")
                exit_code = 1
            else:
                print(f"OK: 0 Rule 0 issue-claim violations in {root}")

    if args.stamp_diff:
        sha = compute_code_diff_sha256(root, config=cfg)
        for sp in resolve_stamp_paths(root, args.artifact_dir):
            _write_stamp_atomic(sp, sha)
        print(f"Stamped diff SHA-256: {sha or '(clean)'}")

    if args.list_swallowers is not None:
        items, errs = find_unannotated_broad_excepts(root, args.list_swallowers, config=cfg)
        if args.json:
            print(json.dumps({"items": items, "errors": errs}, indent=2))
        else:
            for item in items:
                print(f"{item['file']}:{item['line']} {item['handler']} -> {item['body_preview']}")
            for err in errs:
                print(f"ERROR: {err}", file=sys.stderr)
        if (items and args.fail_on_swallowers) or errs:
            exit_code = 1

    if args.list_data_swallowers is not None:
        items, errs = find_silent_data_swallowers(root, args.list_data_swallowers, config=cfg)
        if args.json:
            print(json.dumps({"items": items, "errors": errs}, indent=2))
        else:
            for item in items:
                print(f"{item['file']}:{item['line']} {item['handler']} -> {item['body_preview']}")
            for err in errs:
                print(f"ERROR: {err}", file=sys.stderr)
        if (items and args.fail_on_swallowers) or errs:
            exit_code = 1

    if args.check_bundle is not None:
        b_violations = check_bundle_airgap(
            Path(args.check_bundle),
            forbidden_prefixes=cfg.rule0.forbidden_runtime_prefixes,
        )
        if b_violations:
            for v in b_violations:
                print(f"VIOLATION: {v}")
            exit_code = 1
        else:
            print(f"OK: 0 dev-governance air-gap violations in {args.check_bundle}")

    if args.baseline_report:
        report = build_brownfield_baseline_report(root, config=cfg)
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(
                f"Brownfield Rule 0 Baseline ({report['repo_root']}): "
                f"{report['total_files_scanned']} files scanned "
                f"({report['clean_file_count']} clean, {report['dirty_file_count']} with debt)"
            )
            print("Counts by category:", json.dumps(report["counts_by_category"]))
            if report.get("skipped_dirs"):
                print("Skipped directories (with .py files):", json.dumps(report["skipped_dirs"]))
            for warn in report.get("warnings") or ():
                print(f"WARNING: {warn}")
            for hint in report.get("migration_hints") or ():
                print(f"HINT: {hint}")
            if report.get("suggested_scan_dirs"):
                print("Suggested scan_dirs:", json.dumps(report["suggested_scan_dirs"]))
            print(
                f"Domain probes doc ({report['domain_probes_doc']}): "
                f"{'PRESENT' if report['domain_probes_exists'] else 'MISSING (run adopt-rule0 cold start)'}"
            )
            if report["suggested_ratchet_caps"]:
                print("Suggested one-way ratchet_caps:", json.dumps(report["suggested_ratchet_caps"]))
            if report["suggested_locked_clean_paths"]:
                print("Suggested locked_clean_paths:", json.dumps(report["suggested_locked_clean_paths"]))
            if report["tighten_opportunities"]:
                print("Ratchet tighten opportunities:", json.dumps(report["tighten_opportunities"]))

    if args.advise:
        advice = build_adoption_advice(root, config=cfg, check_tracker=args.check_tracker)
        drift_parse_errors = int((advice.get("process_drift") or {}).get("parse_error_count") or 0)
        if args.json:
            print(json.dumps(advice, indent=2))
        elif not advice["recommendations"]:
            print(f"OK: 0 adoption recommendations in {root}")
        else:
            print(f"Adoption recommendations ({advice['recommendation_count']}) for {root}:")
            actionable_recs = [r for r in advice["recommendations"] if r.get("category") == "actionable_followup"]
            config_recs = [r for r in advice["recommendations"] if r.get("category") != "actionable_followup"]

            def _print_rec(rec: Mapping[str, Any]) -> None:
                prio = str(rec.get("priority", "medium")).upper()
                print(f"  - [P:{prio} | Level {rec['level']} / {rec['id']}] {rec['reason']} -> {rec['suggestion']}")
                if rec.get("id") == "clustered_exemption_harvest":
                    for cl in rec.get("clustered_exemptions") or ():
                        refs = ", ".join(f"#{n}" for n in (cl.get("referenced_issues") or ()))
                        ref_suffix = f" | issues: {refs}" if refs else ""
                        files_str = ", ".join(cl.get("files") or ())
                        print(
                            f"      * {cl['reason']!r}: {cl['occurrence_count']} occ(s) across "
                            f"{cl['file_count']} file(s){ref_suffix} [{files_str}]"
                        )
                elif rec.get("id") == "orphaned_closed_issue_exemptions":
                    for orph in rec.get("orphaned_closed_issue_clusters") or ():
                        c_refs = ", ".join(f"#{ci['number']} ({ci['state']})" for ci in (orph.get("closed_issues") or ()))
                        files_str = ", ".join(orph.get("files") or ())
                        print(
                            f"      * {orph['reason']!r}: {orph['occurrence_count']} occ(s) across "
                            f"{orph['file_count']} file(s) | closed: {c_refs} [{files_str}]"
                        )
                elif rec.get("id") == "workflow_version_pin_drift":
                    for d in rec.get("drifts") or ():
                        print(f"      * {d['message']}")

            if actionable_recs:
                print("  Actionable Burn-Down / Hygiene Follow-Ups:")
                for rec in actionable_recs:
                    _print_rec(rec)
            if config_recs:
                print("  Config Opt-Ins:")
                for rec in config_recs:
                    _print_rec(rec)
        if drift_parse_errors > 0:
            if not args.json:
                print(
                    f"ERROR: Process drift inventory encountered {drift_parse_errors} unparseable Python file(s).",
                    file=sys.stderr,
                )
            exit_code = 1

    if args.friction_report:
        fr_rc = run_friction_report_cli(root, config=cfg, as_json=args.json, since_days=args.since)
        if fr_rc:
            exit_code = fr_rc

    if args.check_session_budget:
        sb_rc = run_session_budget_cli(
            root, config=cfg, transcript_path=args.transcript_path,
            max_transcript_bytes=args.max_transcript_bytes, max_prompt_tokens=args.max_prompt_tokens, as_json=args.json,
        )
        if sb_rc:
            exit_code = sb_rc

    return exit_code


def stats_main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entrypoint for ``rule0 stats`` delegating to ``rule0._guard_friction``."""
    return _stats_main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
