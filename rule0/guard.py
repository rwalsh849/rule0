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
import ast
import fnmatch
import glob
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

from rule0._guard_assets import (
    advise_leaf_spec_doc_bloat,
    check_materialized_asset_version_drift,
    evaluate_pre_edit_context_gate,
    filter_unmapped_new_strict_modules,
    format_claude_hook_response,
    is_claude_hook_payload,
    is_pre_edit_context_enforced,
    load_turn_baseline,
    normalize_claude_hook_payload,
    resolve_stamp_paths,
    save_turn_baseline,
    transcript_is_read_only,
)
from rule0._guard_ast import RULE0_OK_RE, scan_python_file
from rule0._guard_context import (
    DEFAULT_MAX_SESSION_TRANSCRIPT_BYTES,
    evaluate_preinvocation_context_advisory,
    run_session_budget_cli,
    should_run_stop_cold_audit,
)
from rule0._guard_friction import main as _stats_main, record_hook_block, run_friction_report_cli
from rule0._guard_hooks import (
    check_cross_repo_gh_leak_guard,
    check_pr_integration_command_guard,
    classify_diff_guard_mode,
    classify_release_cmd,
)
from rule0._guard_spec_first import audit_spec_first_pr_backstop, resolve_spec_first_diff_base
from rule0._spec_brownfield import build_spec_first_unspecd_advice
from rule0.config import (
    ConfigError,
    DEFAULT_FORBIDDEN_RUNTIME_PREFIXES,
    DEFAULT_SKIP_DIRS,
    ProjectConfig,
    infer_friction_source,
    load_config,
    record_friction_event,
)

_WORKAROUND_AUTH_RE = re.compile(
    r"\b(?:do the workaround|use the hack|approved workaround)\b",
    re.IGNORECASE,
)


def _resolve_git_dir(repo_root: Path) -> Optional[Path]:
    git_entry = Path(repo_root) / ".git"
    if git_entry.is_dir():
        return git_entry
    if git_entry.is_file():
        lines = git_entry.read_text(encoding="utf-8", errors="replace").splitlines()
        if lines and lines[0].strip().lower().startswith("gitdir:"):
            raw_dir = lines[0].split(":", 1)[1].strip()
            cand = Path(raw_dir)
            if not cand.is_absolute():
                cand = (Path(repo_root) / cand).resolve()
            if cand.exists():
                return cand
    return None


def _is_link_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        st = os.lstat(path)
        attrs = getattr(st, "st_file_attributes", 0)
        return bool(attrs & 0x0400)
    except OSError:
        return False


def _walk_py_files(base_dir: Path, skip_dirs: Set[str]) -> List[Path]:
    root = Path(base_dir)
    if not root.is_dir():
        return []
    out: List[Path] = []
    for dirpath, dirs, files in os.walk(root, followlinks=False):
        cur_dir = Path(dirpath)
        dirs[:] = sorted(d for d in dirs if d not in skip_dirs and not _is_link_or_junction(cur_dir / d))
        for fname in sorted(files):
            if fname.endswith(".py"):
                fp = cur_dir / fname
                if not _is_link_or_junction(fp):
                    out.append(fp)
    return sorted(out)


def iter_agents_md_files(repo_root: Path, skip_dirs: Set[str]) -> List[Path]:
    """Return every `AGENTS.md` file under ``repo_root`` outside skipped directories."""
    root = Path(repo_root).resolve()
    out: List[Path] = []
    for dirpath, dirs, files in os.walk(root, followlinks=False):
        cur_dir = Path(dirpath)
        dirs[:] = sorted(d for d in dirs if d not in skip_dirs and not _is_link_or_junction(cur_dir / d))
        for fname in sorted(files):
            if fname == "AGENTS.md":
                out.append(cur_dir / fname)
    return sorted(out)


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


def find_dockerfiles(root: Path, skip_dirs: Optional[Set[str]] = None) -> List[str]:
    """Return sorted repo-relative paths of all `Dockerfile` / `Dockerfile.*` files (pruning `skip_dirs`)."""
    eff_skip = set(DEFAULT_SKIP_DIRS) if skip_dirs is None else set(skip_dirs)
    dockerfiles: List[str] = []
    for cur_root, dirs, files in os.walk(root):
        cur_dir = Path(cur_root)
        dirs[:] = sorted(d for d in dirs if d not in eff_skip and not _is_link_or_junction(cur_dir / d))
        for fname in sorted(files):
            if (fname == "Dockerfile" or fname.startswith("Dockerfile.")) and not fname.endswith(".dockerignore"):
                dockerfiles.append((cur_dir / fname).relative_to(root).as_posix())
    return dockerfiles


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


_AST_CACHE_VERSION = 6


def _guard_cache_key(cfg: ProjectConfig) -> str:
    h = hashlib.sha256()
    h.update(Path(__file__).read_bytes())
    ast_mod_path = Path(__file__).with_name("_guard_ast.py")
    if ast_mod_path.is_file():
        h.update(ast_mod_path.read_bytes())
    cfg_mod_path = Path(__file__).with_name("config.py")
    if cfg_mod_path.is_file():
        h.update(cfg_mod_path.read_bytes())
    if cfg.config_path and cfg.config_path.is_file():
        h.update(cfg.config_path.read_bytes())
    return h.hexdigest()


def _resolve_ast_cache_path(repo_root: Path) -> Optional[Path]:
    git_dir = _resolve_git_dir(repo_root)
    if git_dir is not None:
        return git_dir / "rule0_ast_cache.json"
    return None


def resolve_plugin_cache_path(repo_root: Path, plugin_name: str) -> Optional[Path]:
    """Return a collision-free cache path under `<gitdir>` for an `extra_checks_module` plugin.

    Prevents repo-specific check plugins from clobbering `<gitdir>/rule0_ast_cache.json`
    (which is owned exclusively by `rule0/guard.py`).
    """
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(plugin_name or "").strip()).strip("._")
    if not safe:
        raise ValueError("plugin_name must contain at least one alphanumeric character")
    git_dir = _resolve_git_dir(repo_root)
    if git_dir is not None:
        return git_dir / f"rule0_plugin_{safe}_cache.json"
    return None


def _file_sig(path: Path) -> List[int]:
    st = path.stat()
    return [int(st.st_mtime_ns), int(st.st_size)]


def _load_ast_cache(cache_path: Optional[Path], cache_key: str) -> Tuple[Dict[str, Any], bool]:
    if cache_path is None or not cache_path.is_file():
        return {}, False
    try:
        doc = json.loads(cache_path.read_text(encoding="utf-8"))
        if (
            isinstance(doc, dict)
            and doc.get("version") == _AST_CACHE_VERSION
            and doc.get("cache_key") == cache_key
            and doc.get("python_version") == list(sys.version_info[:2])
            and isinstance(doc.get("files"), dict)
        ):
            return dict(doc["files"]), True
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"WARNING: ignoring unreadable/corrupt AST cache {cache_path}: {exc}\n")
        return {}, False
    return {}, False


def _save_ast_cache(cache_path: Optional[Path], cache_key: str, files_map: Dict[str, Any]) -> None:
    if cache_path is None:
        return
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = cache_path.with_name(f"{cache_path.name}.tmp.{os.getpid()}")
        payload = {
            "version": _AST_CACHE_VERSION,
            "python_version": list(sys.version_info[:2]),
            "cache_key": cache_key,
            "files": files_map,
        }
        tmp_path.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
        os.replace(tmp_path, cache_path)
    except OSError:
        pass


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


def _is_under_any_dir(fp: Path, repo_root: Path, dir_relpaths: Sequence[str]) -> bool:
    for raw in dir_relpaths:
        base = (repo_root / raw).resolve()
        if fp == base or fp.is_relative_to(base):
            return True
    return False


def _is_under_locked_clean_path(rel_posix: str, locked_prefixes: Sequence[str]) -> bool:
    norm = rel_posix.replace("\\", "/").lstrip("./")
    for raw in locked_prefixes:
        pref = raw.replace("\\", "/").strip().lstrip("./").rstrip("/")
        if not pref:
            continue
        if norm == pref or norm.startswith(pref + "/"):
            return True
    return False


def _collect_ast_category_findings(
    root: Path,
    cfg: ProjectConfig,
    *,
    use_cache: bool,
) -> Tuple[List[str], Dict[str, List[Tuple[str, str]]], List[str]]:
    r0 = cfg.rule0
    skip_dirs = set(r0.skip_dirs)
    syntax_violations: List[str] = []
    by_category: Dict[str, List[Tuple[str, str]]] = {
        "broad_except": [],
        "silent_swallower": [],
        "auto_default": [],
        "private_import": [],
        "hardcoded_path": [],
        "runtime_airgap": [],
        "subprocess_timeout": [],
    }

    cache_enabled = bool(use_cache and r0.use_ast_cache)
    cache_path = _resolve_ast_cache_path(root) if cache_enabled else None
    cache_key = _guard_cache_key(cfg) if cache_enabled else ""
    cached_files, cache_loaded = _load_ast_cache(cache_path, cache_key) if cache_enabled else ({}, False)
    next_cache: Dict[str, Any] = {}

    seen_files: Set[Path] = set()
    py_files: List[Path] = []
    for raw_dir in r0.scan_dirs:
        base = (root / raw_dir).resolve()
        if base.is_file() and base.suffix == ".py":
            if base not in seen_files:
                seen_files.add(base)
                py_files.append(base)
        elif base.is_dir():
            for fp in _walk_py_files(base, skip_dirs):
                if fp not in seen_files:
                    seen_files.add(fp)
                    py_files.append(fp)

    scanned_rels: List[str] = []
    for fp in sorted(py_files):
        rel = fp.relative_to(root).as_posix()
        scanned_rels.append(rel)
        in_strict_src = _is_under_any_dir(fp, root, r0.strict_src_dirs)
        sig = _file_sig(fp)
        cached = cached_files.get(rel)
        if cache_enabled and isinstance(cached, dict) and cached.get("sig") == sig and cached.get("strict") == in_strict_src:
            res = cached["res"]
        else:
            try:
                res = scan_python_file(fp, rel, in_strict_src=in_strict_src, cfg=cfg)
            except SyntaxError as exc:
                syntax_violations.append(f"[SyntaxError] {rel}:{exc.lineno}: {exc.msg}")
                continue
        next_cache[rel] = {"sig": sig, "strict": in_strict_src, "res": res}

        if r0.check_broad_except:
            for item in res["broad"]:
                by_category["broad_except"].append(
                    (
                        rel,
                        f"[BroadExcept] {item['file']}:{item['line']} unannotated `{item['handler']}` -> `{item['body_preview']}`",
                    )
                )
        if r0.check_data_swallowers:
            for item in res["data_swallow"]:
                by_category["silent_swallower"].append(
                    (
                        rel,
                        f"[SilentSwallower] {item['file']}:{item['line']} `{item['handler']}` -> `{item['body_preview']}`",
                    )
                )
        if r0.check_auto_defaults:
            for item in res["auto_defaults"]:
                by_category["auto_default"].append(
                    (
                        rel,
                        f"[AutoDefault] {item['file']}:{item['line']} `{item['func']}({item['param']}='auto')`",
                    )
                )
        if r0.check_private_imports:
            for item in res["priv_imports"]:
                by_category["private_import"].append(
                    (
                        rel,
                        f"[PrivateImport] {item['file']}:{item['line']} `from {item['module']} import {item['symbol']}`",
                    )
                )
        if r0.check_hardcoded_paths_in_src:
            for item in res["hardcoded_paths"]:
                by_category["hardcoded_path"].append(
                    (
                        rel,
                        f"[HardcodedPath] {item['file']}:{item['line']} literal `{item['literal']!r}`",
                    )
                )
        if r0.check_runtime_airgap:
            for item in res.get("runtime_airgap", ()):
                by_category["runtime_airgap"].append(
                    (
                        rel,
                        f"[RuntimeAirgap] {item['file']}:{item['line']} production code must not import dev-governance package (`{item['stmt']}`)",
                    )
                )
        if r0.check_subprocess_timeout:
            for item in res.get("subprocess_timeouts", ()):
                by_category["subprocess_timeout"].append(
                    (
                        rel,
                        f"[SubprocessNoTimeout] {item['file']}:{item['line']} `{item.get('call', 'subprocess.run')}()` must specify an explicit finite `timeout=`",
                    )
                )

    if cache_enabled and (not cache_loaded or next_cache != cached_files):
        _save_ast_cache(cache_path, cache_key, next_cache)

    return syntax_violations, by_category, scanned_rels


_AUX_SCAN_DIRS: frozenset[str] = frozenset({"tests", "test", "docs", "doc", "examples", "benchmarks"})
_BASELINE_INFRA_SKIP_DIRS: frozenset[str] = frozenset(
    {".git", "__pycache__", "node_modules", ".venv", "venv", ".local_env", ".pytest_cache", ".mypy_cache", ".next", "build", "dist"}
)
_NOQA_RE = re.compile(r"#\s*noqa\s*:", re.IGNORECASE)


def _count_py_files_in_dir(base_dir: Path) -> int:
    count = 0
    for dirpath, dirnames, filenames in os.walk(base_dir, followlinks=False):
        cur_dir = Path(dirpath)
        dirnames[:] = sorted(
            d for d in dirnames if d not in _BASELINE_INFRA_SKIP_DIRS and not _is_link_or_junction(cur_dir / d)
        )
        for fn in filenames:
            if fn.endswith(".py") and not _is_link_or_junction(cur_dir / fn):
                count += 1
    return count


def _collect_skipped_python_dirs(root: Path, scan_dirs: Sequence[str], skip_dirs: Set[str]) -> Dict[str, int]:
    """Return sorted ``{rel_dir: py_count}`` for skipped dirs under ``scan_dirs`` containing ``.py`` files."""
    if not skip_dirs:
        return {}
    counts: Dict[str, int] = {}
    seen_dirs: Set[Path] = set()
    for raw_dir in scan_dirs:
        base = (root / raw_dir).resolve()
        if not base.is_dir():
            continue
        if base.is_relative_to(root) and any(p in _BASELINE_INFRA_SKIP_DIRS for p in base.relative_to(root).parts):
            continue
        for dirpath, dirs, _files in os.walk(base, followlinks=False):
            cur_dir = Path(dirpath)
            kept: List[str] = []
            for d in sorted(dirs):
                if d in _BASELINE_INFRA_SKIP_DIRS:
                    continue
                sub = cur_dir / d
                if _is_link_or_junction(sub):
                    continue
                if d in skip_dirs:
                    resolved = sub.resolve()
                    if resolved not in seen_dirs:
                        seen_dirs.add(resolved)
                        py_count = _count_py_files_in_dir(sub)
                        if py_count > 0:
                            try:
                                rel = resolved.relative_to(root).as_posix()
                            except ValueError:
                                rel = str(resolved)
                            counts[rel] = py_count
                else:
                    kept.append(d)
            dirs[:] = kept
    return dict(sorted(counts.items()))


def _dir_contains_python_file(base_dir: Path, skip_dirs: Set[str]) -> bool:
    for dirpath, dirnames, filenames in os.walk(base_dir, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if d not in skip_dirs and not (Path(dirpath) / d).is_symlink()
        )
        for fn in filenames:
            if fn.endswith(".py") and not (Path(dirpath) / fn).is_symlink():
                return True
    return False


def _discover_unscanned_python_dirs(root: Path, skip_dirs: Set[str]) -> List[str]:
    """Discover top-level Python source roots when configured ``scan_dirs`` matched 0 files."""
    eff_skip = skip_dirs | _BASELINE_INFRA_SKIP_DIRS
    found: List[str] = []
    has_root_py = False
    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        name = entry.name
        if name.startswith(".") or name in eff_skip or entry.is_symlink():
            continue
        if entry.is_file() and name.endswith(".py"):
            has_root_py = True
        elif entry.is_dir() and _dir_contains_python_file(entry, eff_skip):
            found.append(name)
    if has_root_py:
        found.insert(0, ".")
    non_aux = [d for d in found if d not in _AUX_SCAN_DIRS]
    return non_aux if non_aux else found


def build_brownfield_baseline_report(
    repo_root: Path,
    *,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Read-only brownfield onboarding baseline: counts, clean modules, and suggested one-way ratchet config."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    r0 = cfg.rule0
    if sys.version_info[:2] < r0.min_python_version:
        raise RuntimeError(
            f"rule0 guard requires Python >= {r0.min_python_version[0]}.{r0.min_python_version[1]} "
            f"(configured in rule0.min_python_version); running {sys.version_info[0]}.{sys.version_info[1]}."
        )

    syntax_violations, by_category, scanned_rels = _collect_ast_category_findings(root, cfg, use_cache=False)
    counts_by_category = {cat: len(items) for cat, items in by_category.items()}

    dirty_files: Dict[str, Dict[str, int]] = {}
    flagged_lines_by_file: Dict[str, Set[int]] = {}
    for cat, items in by_category.items():
        for rel, msg in items:
            dirty_files.setdefault(rel, {})
            dirty_files[rel][cat] = dirty_files[rel].get(cat, 0) + 1
            prefix = f"] {rel}:"
            idx = msg.find(prefix)
            if idx != -1:
                line_token = msg[idx + len(prefix) :].split(" ", 1)[0]
                if line_token.isdigit():
                    flagged_lines_by_file.setdefault(rel, set()).add(int(line_token))

    noqa_flagged_lines: List[str] = []
    for rel, line_nos in sorted(flagged_lines_by_file.items()):
        fp = (root / rel).resolve()
        try:
            src_lines = fp.read_text(encoding="utf-8-sig", errors="replace").splitlines()
        except OSError:
            continue
        for ln in sorted(line_nos):
            if 1 <= ln <= len(src_lines) and _NOQA_RE.search(src_lines[ln - 1]):
                noqa_flagged_lines.append(f"{rel}:{ln}")

    clean_files = [rel for rel in scanned_rels if rel not in dirty_files]
    skipped_dirs = _collect_skipped_python_dirs(root, r0.scan_dirs, set(r0.skip_dirs))

    # Identify clean parent directories (at depth <= 2) whose scanned files all have 0 violations
    dir_files: Dict[str, List[str]] = {}
    for rel in scanned_rels:
        parts = rel.split("/")
        if len(parts) >= 3:
            key = "/".join(parts[:2])
        elif len(parts) == 2:
            key = parts[0]
        else:
            key = rel
        dir_files.setdefault(key, []).append(rel)
    suggested_locked_clean = sorted(
        key for key, flist in dir_files.items() if all(f not in dirty_files for f in flist)
    )

    suggested_caps = {cat: cnt for cat, cnt in counts_by_category.items() if cnt > 0}
    tighten_opportunities = {
        cat: {"configured_cap": cap, "actual_count": counts_by_category.get(cat, 0)}
        for cat, cap in r0.ratchet_caps.items()
        if counts_by_category.get(cat, 0) < cap
    }

    warnings: List[str] = []
    suggested_scan_dirs: List[str] = []
    if not scanned_rels:
        suggested_scan_dirs = _discover_unscanned_python_dirs(root, set(r0.skip_dirs))
        if suggested_scan_dirs:
            warnings.append(
                f"0 Python files scanned under configured rule0.scan_dirs={list(r0.scan_dirs)}, "
                f"but Python files exist under {suggested_scan_dirs}. "
                "Configure `rule0.scan_dirs` and `rule0.strict_src_dirs` in `.agents/rule0.json`."
            )

    migration_hints: List[str] = []
    if noqa_flagged_lines:
        sample = ", ".join(noqa_flagged_lines[:5])
        if len(noqa_flagged_lines) > 5:
            sample += f" (+{len(noqa_flagged_lines) - 5} more)"
        migration_hints.append(
            f"{len(noqa_flagged_lines)} flagged line(s) already carry `# noqa:` ({sample}); "
            "Rule 0 does NOT waive `# noqa:` — fix the issue or annotate intentional exceptions with `# rule0-ok: <reason>`."
        )

    probes_path = (root / r0.domain_probes_doc).resolve()
    return {
        "repo_root": str(root),
        "configured_scan_dirs": list(r0.scan_dirs),
        "suggested_scan_dirs": suggested_scan_dirs,
        "skipped_dirs": skipped_dirs,
        "warnings": warnings,
        "migration_hints": migration_hints,
        "noqa_flagged_lines": noqa_flagged_lines,
        "total_files_scanned": len(scanned_rels),
        "clean_file_count": len(clean_files),
        "dirty_file_count": len(dirty_files),
        "syntax_errors": syntax_violations,
        "counts_by_category": counts_by_category,
        "violations_by_file": dict(sorted(dirty_files.items())),
        "suggested_locked_clean_paths": suggested_locked_clean,
        "suggested_ratchet_caps": suggested_caps,
        "configured_ratchet_caps": dict(r0.ratchet_caps),
        "tighten_opportunities": tighten_opportunities,
        "domain_probes_doc": r0.domain_probes_doc,
        "domain_probes_exists": probes_path.is_file(),
    }


_POLYGLOT_SOURCE_EXTS: Tuple[str, ...] = (".ts", ".tsx", ".go", ".rs", ".java", ".kt")
_AGENTS_MD_ADVISE_BYTES = 8000
_AGENTS_MD_ADVISE_FENCES = 3


def _find_polyglot_extensions(root: Path, cfg: ProjectConfig) -> List[str]:
    skip_dirs = set(cfg.rule0.skip_dirs)
    found: Set[str] = set()
    wanted = set(_POLYGLOT_SOURCE_EXTS)
    search_dirs: List[str] = []
    for raw in (*cfg.rule0.scan_dirs, *cfg.rule0.strict_src_dirs):
        if raw not in search_dirs:
            search_dirs.append(raw)
    for raw_dir in search_dirs:
        base = (root / raw_dir).resolve()
        if not base.exists():
            continue
        if base.is_file():
            ext = base.suffix.lower()
            if ext in wanted:
                found.add(ext)
            continue
        for dirpath, dirs, files in os.walk(base, followlinks=False):
            cur_dir = Path(dirpath)
            dirs[:] = sorted(d for d in dirs if d not in skip_dirs and not _is_link_or_junction(cur_dir / d))
            for fname in sorted(files):
                ext = Path(fname).suffix.lower()
                if ext in wanted:
                    found.add(ext)
                    if found == wanted:
                        return sorted(found)
    return sorted(found)


def build_adoption_advice(
    repo_root: Path,
    *,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Read-only, non-intrusive advisor surfacing newly applicable `rule0` capabilities."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    r0 = cfg.rule0
    skip_dirs = set(r0.skip_dirs)
    recommendations: List[Dict[str, Any]] = []

    # 1. Container air-gap check
    if not r0.check_dockerignore_airgap:
        dockerfiles = find_dockerfiles(root, skip_dirs=skip_dirs)
        if dockerfiles:
            sample = ", ".join(dockerfiles[:3])
            recommendations.append(
                {
                    "id": "dockerignore_airgap",
                    "level": 1,
                    "reason": f"Dockerfile(s) ({sample}) detected while rule0.check_dockerignore_airgap is false.",
                    "suggestion": "Set `rule0.check_dockerignore_airgap: true` and exclude `.rule0`, `.agents`, and `docs/agents` in `.dockerignore`.",
                }
            )

    # 2. Zero-file cold-scan & brownfield ratchet tightening opportunities
    baseline = build_brownfield_baseline_report(root, config=cfg)
    if baseline.get("total_files_scanned", 0) == 0 and baseline.get("suggested_scan_dirs"):
        sug_dirs = baseline["suggested_scan_dirs"]
        recommendations.append(
            {
                "id": "configure_scan_dirs",
                "level": 1,
                "reason": (
                    f"0 Python files scanned under rule0.scan_dirs={baseline['configured_scan_dirs']}, "
                    f"but Python files exist under {sug_dirs}."
                ),
                "suggestion": f"Set `rule0.scan_dirs` and `rule0.strict_src_dirs` in `.agents/rule0.json` to {sug_dirs}.",
                "suggested_scan_dirs": sug_dirs,
            }
        )
    if r0.ratchet_caps:
        tighten = baseline.get("tighten_opportunities") or {}
        if tighten:
            recommendations.append(
                {
                    "id": "ratchet_tighten",
                    "level": 1,
                    "reason": f"Existing ratchet_caps can be tightened: {tighten}",
                    "suggestion": "Lower `rule0.ratchet_caps` to actual counts (and delete keys that reached 0).",
                    "tighten_opportunities": tighten,
                }
            )

    # 3. Thin-Router AGENTS.md bloat check (soft warning below 24KB hard cap)
    bloated_agents: List[Dict[str, Any]] = []
    for am in iter_agents_md_files(root, skip_dirs):
        raw_text = am.read_text(encoding="utf-8", errors="replace")
        size_bytes = len(raw_text.encode("utf-8"))
        fence_count = sum(1 for ln in raw_text.splitlines() if ln.strip().startswith("```")) // 2
        if size_bytes > _AGENTS_MD_ADVISE_BYTES or fence_count >= _AGENTS_MD_ADVISE_FENCES:
            bloated_agents.append(
                {
                    "file": am.relative_to(root).as_posix(),
                    "bytes": size_bytes,
                    "fenced_blocks": fence_count,
                }
            )
    if bloated_agents:
        recommendations.append(
            {
                "id": "agents_md_bloat",
                "level": 1,
                "reason": f"Large or playbook-heavy AGENTS.md file(s) detected: {bloated_agents}",
                "suggestion": "Adopt the Thin-Router pattern (`examples/agents-md/minimal-root-AGENTS.md`): keep 1-line stop-rules and `<trigger> -> <pointer>` rows, moving inline playbooks into `docs/agents/` or `.rule0/`.",
                "files": bloated_agents,
            }
        )

    # 4. Polyglot extensibility
    polyglot_exts = _find_polyglot_extensions(root, cfg)
    if polyglot_exts and cfg.spec.source_extensions == (".py",) and not r0.extra_check_commands:
        recommendations.append(
            {
                "id": "polyglot_extensibility",
                "level": 1,
                "reason": f"Non-Python source file(s) detected ({polyglot_exts}) with default Python-only settings.",
                "suggestion": "Wire native linters via `rule0.extra_check_commands` (e.g. `[\"npx\", \"tsc\", \"--noEmit\"]`, `[\"golangci-lint\", \"run\"]`, `[\"cargo\", \"clippy\"]`) and optionally set `spec.source_extensions`.",
                "extensions": polyglot_exts,
            }
        )

    # 5. SDID module coverage drift gate
    spec_dir = (root / cfg.spec.spec_dir).resolve()
    graph_path = spec_dir / "architecture" / "system_graph.json"
    if graph_path.is_file() and not cfg.spec.enforce_module_coverage:
        try:
            graph_doc = json.loads(graph_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            graph_doc = {}
            recommendations.append(
                {
                    "id": "sdid_system_graph_corrupt",
                    "level": 2,
                    "reason": f"Failed parsing {graph_path.relative_to(root).as_posix()}: {exc}",
                    "suggestion": "Run `rule0/spec.py --check` to diagnose and fix the corrupt system_graph.json.",
                }
            )
        nodes = graph_doc.get("nodes") if isinstance(graph_doc, dict) else ()
        has_globs = any(isinstance(n, dict) and bool(n.get("module_globs")) for n in (nodes or ()))
        if has_globs:
            recommendations.append(
                {
                    "id": "sdid_module_coverage",
                    "level": 2,
                    "reason": "system_graph.json declares `module_globs` while `spec.enforce_module_coverage` is false.",
                    "suggestion": "Enable `spec.enforce_module_coverage: true` (and optionally `spec.require_spec_touch_on_new_module: true`) to prevent unmapped module drift.",
                }
            )

    # 6. SDID ledger verification wiring & leaf-doc bloat nudge
    ledger_path = (root / cfg.ledger.default_ledger_relpath).resolve()
    if spec_dir.is_dir() and ledger_path.is_file() and not cfg.spec.ledger_paths:
        recommendations.append(
            {
                "id": "sdid_ledger_verify",
                "level": 2,
                "reason": f"Both `{cfg.spec.spec_dir}/` and `{cfg.ledger.default_ledger_relpath}` exist, but `spec.ledger_paths` is empty.",
                "suggestion": "Configure `spec.ledger_paths` so `rule0/spec.py --verify-ledger` validates ADR evidence references automatically.",
            }
        )
    leaf_bloat_rec = advise_leaf_spec_doc_bloat(root, cfg)
    if leaf_bloat_rec is not None:
        recommendations.append(leaf_bloat_rec)
    unspecd_rec = build_spec_first_unspecd_advice(root, cfg)
    if unspecd_rec is not None:
        recommendations.append(unspecd_rec)

    # 7. Suspicious metric jump advisory (possible split leakage)
    discovered_ledgers = _discover_ledger_files(root, cfg)
    if discovered_ledgers:
        from rule0.ledger import detect_suspicious_metric_jumps

        jump_msgs: List[str] = []
        for lp in discovered_ledgers:
            try:
                jump_msgs.extend(
                    detect_suspicious_metric_jumps(lp, jump_threshold_pp=cfg.ledger.jump_warning_pp)
                )
            except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
                recommendations.append(
                    {
                        "id": "ledger_corrupt",
                        "level": 2,
                        "reason": f"Failed reading ledger {lp.relative_to(root).as_posix()}: {exc}",
                        "suggestion": "Run `rule0/ledger.py --ledger <path> --verify` to diagnose corrupt ledger rows.",
                    }
                )
        if jump_msgs:
            suffix = f" (+{len(jump_msgs) - 1} more)" if len(jump_msgs) > 1 else ""
            recommendations.append(
                {
                    "id": "ledger_metric_jump",
                    "level": 2,
                    "reason": f"{jump_msgs[0]}{suffix}",
                    "advisories": jump_msgs,
                    "suggestion": "Run `rule0-split-audit` against train/eval manifests and lock `train_groups` on promoted checkpoints.",
                }
            )
        if cfg.ledger.default_markdown_relpath and not (root / cfg.ledger.default_markdown_relpath).is_file():
            recommendations.append(
                {
                    "id": "ledger_markdown_summary",
                    "level": 2,
                    "reason": (
                        f"Experiment ledger(s) found but configured summary `{cfg.ledger.default_markdown_relpath}` is missing."
                    ),
                    "suggestion": (
                        f"Render a deterministic summary with `rule0-ledger --ledger <path> --render-markdown {cfg.ledger.default_markdown_relpath}`."
                    ),
                }
            )

    # 8. Unit-test timing bloat & inefficiency audit
    if cfg.test_audit.max_total_seconds is None and cfg.test_audit.max_test_seconds is None:
        test_file_count = 0
        for rel_td in cfg.test_audit.test_dirs:
            td_path = (root / rel_td).resolve()
            if not td_path.is_dir():
                continue
            for cur_root, dirs, files in os.walk(td_path):
                cur_dir = Path(cur_root)
                dirs[:] = sorted(d for d in dirs if d not in skip_dirs and not _is_link_or_junction(cur_dir / d))
                for fname in files:
                    if fname.startswith("test_") or fname.endswith(("_test.py", ".test.ts", ".test.tsx", ".spec.ts", ".spec.tsx", "_test.go")):
                        test_file_count += 1
        if test_file_count >= 5:
            recommendations.append(
                {
                    "id": "test_timing_audit",
                    "level": 1,
                    "reason": f"{test_file_count} test files detected without configured `test_audit` timing budgets.",
                    "suggestion": "Add `test_audit` (`max_total_seconds`, `max_test_seconds`, or `baseline_path`) to `.agents/rule0.json` and run `rule0-test-audit` (`--run-unittest` or polyglot `--junit-xml`) with `--check-static` in CI.",
                }
            )

    return {
        "repo_root": str(root),
        "recommendation_count": len(recommendations),
        "recommendations": recommendations,
    }


def _discover_ledger_files(root: Path, cfg: ProjectConfig) -> List[Path]:
    found: List[Path] = []
    seen: Set[Path] = set()
    root_res = root.resolve()

    def _add_if_inside(cand: Path) -> None:
        resolved = cand.resolve()
        try:
            resolved.relative_to(root_res)
        except ValueError:
            return
        if resolved.is_file() and resolved not in seen:
            seen.add(resolved)
            found.append(resolved)

    for pattern in cfg.spec.ledger_paths:
        if Path(pattern).is_absolute():
            for match_str in sorted(glob.glob(pattern, recursive=True)):
                _add_if_inside(Path(match_str))
        else:
            for match in sorted(root_res.glob(pattern)):
                _add_if_inside(match)
    if cfg.ledger.default_ledger_relpath:
        _add_if_inside(root_res / cfg.ledger.default_ledger_relpath)
    return found


def audit_repo_rule0_invariants(
    repo_root: Path,
    *,
    config: Optional[ProjectConfig] = None,
    use_cache: bool = True,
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
    skip_dirs = set(r0.skip_dirs)
    violations: List[str] = []

    if r0.check_dockerignore_airgap:
        violations.extend(_check_dockerignore_airgap(root, r0.forbidden_runtime_prefixes, skip_dirs=skip_dirs))

    for am in iter_agents_md_files(root, skip_dirs):
        sz = am.stat().st_size
        if sz >= r0.agents_md_max_bytes:
            violations.append(
                f"[L4 AGENTS Budget] {am.relative_to(root).as_posix()} is {sz} bytes (>= {r0.agents_md_max_bytes})"
            )

    for req_rel in r0.required_governance_files:
        if not (root / req_rel).is_file():
            violations.append(f"[GovernanceMissing] Required governance file missing: {req_rel}")

    syntax_violations, by_category, scanned_rels = _collect_ast_category_findings(root, cfg, use_cache=use_cache)
    violations.extend(syntax_violations)

    if r0.max_module_lines is not None:
        for rel in scanned_rels:
            fp = (root / rel).resolve()
            if not fp.is_file() or not _is_under_any_dir(fp, root, r0.strict_src_dirs):
                continue
            mod_lines = fp.read_text(encoding="utf-8-sig", errors="replace").splitlines()
            if len(mod_lines) > r0.max_module_lines and not any(RULE0_OK_RE.search(ln) for ln in mod_lines[:5]):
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

    if cfg.spec.enforce_graph_imports:
        from rule0.spec import audit_spec_graph_imports

        violations.extend(audit_spec_graph_imports(root, config=cfg))

    if cfg.spec.enforce_module_coverage:
        from rule0.spec import audit_spec_module_coverage

        violations.extend(audit_spec_module_coverage(root, config=cfg))

    if cfg.spec.enforce_polyglot_roots:
        from rule0.spec import audit_unmapped_source_roots

        violations.extend(audit_unmapped_source_roots(root, config=cfg))

    ledger_files = _discover_ledger_files(root, cfg)
    if ledger_files:
        from rule0.ledger import (
            LOCKED_CHECKPOINTS_FILENAME,
            audit_ledger_env_provenance,
            audit_ledger_prf1,
            audit_ledger_split_provenance,
            verify_locked_checkpoints,
        )

        env_vault = os.environ.get(cfg.ledger.vault_root_env_var, "").strip()
        for lp in ledger_files:
            try:
                if cfg.ledger.require_split_audit_for_promoted:
                    violations.extend(
                        audit_ledger_split_provenance(
                            lp,
                            legacy_run_ids=cfg.ledger.split_audit_legacy_run_ids,
                            required_phases=cfg.ledger.split_audit_required_phases,
                            exempt_phases=cfg.ledger.split_audit_exempt_phases,
                            required_run_kinds=cfg.ledger.split_audit_required_run_kinds,
                            exempt_run_kinds=cfg.ledger.split_audit_exempt_run_kinds,
                        )
                    )
                violations.extend(
                    audit_ledger_env_provenance(
                        lp,
                        require_env_provenance_for_promoted=cfg.ledger.require_env_provenance_for_promoted,
                        forbid_dirty_tree_for_promoted=cfg.ledger.forbid_dirty_tree_for_promoted,
                    )
                )
                if cfg.ledger.check_prf1_consistency:
                    violations.extend(audit_ledger_prf1(lp))
                if (lp.parent / LOCKED_CHECKPOINTS_FILENAME).is_file():
                    lock_res = verify_locked_checkpoints(
                        lp.parent,
                        vault_root=Path(env_vault) if env_vault else (lp.parent / ".vault_unset"),
                        ledger_filename=lp.name,
                        require_vault_files=bool(env_vault),
                    )
                    for issue in lock_res.get("issues", ()):
                        violations.append(f"[LockedCheckpointIntegrity] {issue}")
            except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
                violations.append(
                    f"[LedgerAuditFailClosed] Failed auditing ledger {lp.relative_to(root).as_posix()}: {exc}"
                )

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

    return violations


def _resolve_diff_base_ref(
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
    return None


def _collect_diff_added_python_lines(
    root: Path,
    base_ref: Optional[str] = None,
    *,
    resolved_base: Optional[str] = None,
    staged: bool = False,
) -> Dict[str, Set[int]]:
    if staged:
        diff_cmd = ["git", "-C", str(root), "-c", "core.quotepath=false", "diff", "--cached", "--unified=0", "--", "*.py"]
        diff_label = "staged index"
    else:
        eff_base = resolved_base if resolved_base is not None else _resolve_diff_base_ref(root, base_ref=base_ref)
        if eff_base is None:
            return {}
        diff_cmd = ["git", "-C", str(root), "-c", "core.quotepath=false", "diff", "--unified=0", eff_base, "--", "*.py"]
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
        df = subprocess.run(
            ["git", "-C", str(resolved), "-c", "core.quotepath=false", "diff", "HEAD", "--", *existing_watches],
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


def _audit_diff_new_module_spec_touch(
    root: Path,
    cfg: ProjectConfig,
    *,
    eff_base: Optional[str],
    staged: bool = False,
) -> List[str]:
    """Fail closed when a diff adds a new `strict_src_dirs` module without updating `spec/`."""
    from rule0.spec import SpecGuardError, match_module_glob, resolve_inside_root

    try:
        spec_path = resolve_inside_root(cfg.spec.spec_dir, root, field="spec_dir", source="diff_spec_touch")
    except SpecGuardError as exc:
        return [f"[Diff SpecDrift] {exc}"]
    spec_rel = spec_path.relative_to(root).as_posix()
    spec_pathspecs = [spec_rel]
    custom_haz_rel: Optional[str] = None
    if cfg.spec.hazards_dir is not None:
        try:
            haz_path = resolve_inside_root(cfg.spec.hazards_dir, root, field="hazards_dir", source="diff_spec_touch")
        except SpecGuardError as exc:
            return [f"[Diff SpecDrift] {exc}"]
        custom_haz_rel = haz_path.relative_to(root).as_posix()
        if custom_haz_rel not in spec_pathspecs:
            spec_pathspecs.append(custom_haz_rel)
    pending_rel: Optional[str] = None
    if cfg.spec.pending_dir and cfg.spec.pending_dir.strip():
        try:
            pend_path = resolve_inside_root(cfg.spec.pending_dir, root, field="pending_dir", source="diff_spec_touch")
        except SpecGuardError as exc:
            return [f"[Diff SpecDrift] {exc}"]
        pending_rel = pend_path.relative_to(root).as_posix()
        if pending_rel not in spec_pathspecs and not pending_rel.startswith(f"{spec_rel}/"):
            spec_pathspecs.append(pending_rel)

    if staged or eff_base is None:
        added_cmd = ["git", "-C", str(root), "-c", "core.quotepath=false", "diff", "--cached", "--name-only", "--diff-filter=A"]
    else:
        added_cmd = ["git", "-C", str(root), "-c", "core.quotepath=false", "diff", "--name-only", "--diff-filter=A", eff_base]
    added_proc = subprocess.run(
        added_cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=30.0,
    )
    if added_proc.returncode != 0:
        raise RuntimeError(f"git diff (added files) failed: {added_proc.stderr.strip()}")

    untracked_lines: Sequence[str] = ()
    if not staged:
        untracked_proc = subprocess.run(
            ["git", "-C", str(root), "-c", "core.quotepath=false", "ls-files", "--others", "--exclude-standard"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15.0,
        )
        if untracked_proc.returncode != 0:
            raise RuntimeError(f"git ls-files (untracked files) failed: {untracked_proc.stderr.strip()}")
        untracked_lines = untracked_proc.stdout.splitlines()

    skip_dirs = set(cfg.rule0.skip_dirs)
    ignore_globs = cfg.spec.module_coverage_ignore_globs
    source_exts = {ext.lower() for ext in cfg.spec.source_extensions}
    new_strict_modules: Set[str] = set()
    for raw_line in (*added_proc.stdout.splitlines(), *untracked_lines):
        rel = raw_line.strip().replace("\\", "/")
        if not rel:
            continue
        if any(part in skip_dirs for part in Path(rel).parts):
            continue
        fp = (root / rel).resolve()
        if not fp.is_file() or fp.suffix.lower() not in source_exts:
            continue
        if not _is_under_any_dir(fp, root, cfg.rule0.strict_src_dirs):
            continue
        try:
            canon_rel = fp.relative_to(root).as_posix()
        except ValueError:
            continue
        if any(match_module_glob(canon_rel, pat) for pat in ignore_globs):
            continue
        new_strict_modules.add(canon_rel)

    new_strict_modules = filter_unmapped_new_strict_modules(
        root, new_strict_modules, f"{spec_rel}/architecture/system_graph.json",
        eff_base=eff_base, staged=staged, unique_ownership=cfg.spec.enforce_unique_module_ownership,
    )
    if not new_strict_modules:
        return []

    if staged or eff_base is None:
        spec_cmd = [
            "git",
            "-C",
            str(root),
            "-c",
            "core.quotepath=false",
            "diff",
            "--cached",
            "--name-only",
            "--diff-filter=ACMR",
            "--",
            *spec_pathspecs,
        ]
    else:
        spec_cmd = [
            "git",
            "-C",
            str(root),
            "-c",
            "core.quotepath=false",
            "diff",
            "--name-only",
            "--diff-filter=ACMR",
            eff_base,
            "--",
            *spec_pathspecs,
        ]
    spec_proc = subprocess.run(
        spec_cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=30.0,
    )
    if spec_proc.returncode != 0:
        raise RuntimeError(f"git diff (spec files) failed: {spec_proc.stderr.strip()}")

    spec_untracked_lines: Sequence[str] = ()
    if not staged:
        spec_untracked_proc = subprocess.run(
            [
                "git",
                "-C",
                str(root),
                "-c",
                "core.quotepath=false",
                "ls-files",
                "--others",
                "--exclude-standard",
                "--",
                *spec_pathspecs,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15.0,
        )
        if spec_untracked_proc.returncode != 0:
            raise RuntimeError(f"git ls-files (untracked spec files) failed: {spec_untracked_proc.stderr.strip()}")
        spec_untracked_lines = spec_untracked_proc.stdout.splitlines()

    spec_touched = {
        ln.strip().replace("\\", "/").lstrip("./")
        for ln in (*spec_proc.stdout.splitlines(), *spec_untracked_lines)
        if ln.strip()
    }
    graph_rel = f"{spec_rel}/architecture/system_graph.json"
    has_graph_touch = graph_rel in spec_touched
    layer_prefixes_list = [
        f"{spec_rel}/capabilities/",
        f"{spec_rel}/contracts/",
        f"{spec_rel}/decisions/",
        f"{spec_rel}/schemas/",
        f"{spec_rel}/hazards/",
    ]
    if custom_haz_rel is not None:
        haz_pref = custom_haz_rel.rstrip("/") + "/"
        if haz_pref not in layer_prefixes_list:
            layer_prefixes_list.append(haz_pref)
    if pending_rel is not None:
        pend_pref = pending_rel.rstrip("/") + "/"
        if pend_pref not in layer_prefixes_list:
            layer_prefixes_list.append(pend_pref)
    layer_prefixes = tuple(layer_prefixes_list)
    has_layer_touch = any(p.startswith(layer_prefixes) for p in spec_touched)
    if has_graph_touch and has_layer_touch:
        return []

    mods_str = ", ".join(sorted(new_strict_modules))
    layers_desc = (
        f"{spec_rel}/capabilities/, {spec_rel}/contracts/, "
        f"{spec_rel}/decisions/, {spec_rel}/schemas/, "
        + (
            f"{spec_rel}/hazards/, or {pending_rel.rstrip('/')}/"
            if pending_rel is not None
            else f"or {spec_rel}/hazards/"
        )
    )
    if not has_graph_touch and not has_layer_touch:
        return [
            f"[Diff SpecDrift] New strict_src module(s) added ({mods_str}) without updating "
            f"{graph_rel} AND at least one of {layers_desc}"
        ]
    if not has_graph_touch:
        return [f"[Diff SpecDrift] New strict_src module(s) added ({mods_str}) without updating {graph_rel}"]
    return [
        f"[Diff SpecDrift] New strict_src module(s) added ({mods_str}) without updating "
        f"at least one of {layers_desc}"
    ]


def audit_diff_rule0_invariants(
    repo_root: Path,
    *,
    base_ref: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
    staged: bool = False,
    pr_body: Optional[str] = None,
    use_cache: bool = True,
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
    if staged:
        eff_base = None
        added_map = _collect_diff_added_python_lines(root, staged=True)
        untracked: Set[str] = set()
    else:
        eff_base = _resolve_diff_base_ref(root, base_ref=base_ref, default_branch=cfg.worktree.default_branch)
        added_map = _collect_diff_added_python_lines(root, base_ref=base_ref, resolved_base=eff_base)
        untracked_globs: List[str] = []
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
    touched_files = sorted(set(added_map.keys()) | untracked)

    violations: List[str] = []
    for rel in touched_files:
        fp = (root / rel).resolve()
        if fp.suffix != ".py":
            continue
        if not staged and not fp.is_file():
            continue
        if not _is_under_any_dir(fp, root, r0.scan_dirs):
            continue
        in_strict_src = _is_under_any_dir(fp, root, r0.strict_src_dirs)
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
                if _is_touched(int(item["line"])):
                    violations.append(
                        f"[Diff InlineVocab] {rel}:{item['line']} `{item['target']}` has {item['count']} inline strings"
                    )
        if r0.check_subprocess_timeout:
            for item in res.get("subprocess_timeouts", ()):
                if _is_touched(int(item["line"])):
                    violations.append(
                        f"[Diff SubprocessNoTimeout] {rel}:{item['line']} `{item.get('call', 'subprocess.run')}()` must specify an explicit finite `timeout=`"
                    )

    if cfg.spec.require_spec_touch_on_new_module:
        violations.extend(_audit_diff_new_module_spec_touch(root, cfg, eff_base=eff_base, staged=staged))

    if cfg.spec.workflow_mode == "spec_first" and not staged:
        from rule0.spec import audit_spec_first_diff

        sf_base = resolve_spec_first_diff_base(root, cfg, base_ref=base_ref, resolved_base=eff_base)
        seen_sf = set(violations)
        for sv in (
            *audit_spec_first_diff(root, base_ref=sf_base, config=cfg, use_cache=use_cache),
            *audit_spec_first_pr_backstop(
                root, base_ref=base_ref, resolved_base=sf_base, config=cfg, pr_body=pr_body, use_cache=use_cache
            ),
        ):
            if sv not in seen_sf:
                seen_sf.add(sv)
                violations.append(sv)

    if r0.extra_checks_module:
        try:
            plugin = _load_extra_checks_plugin(root, r0.extra_checks_module)
            diff_fn = getattr(plugin, "audit_diff", None)
            if callable(diff_fn):
                violations.extend(str(x) for x in diff_fn(root, touched_files, added_map, cfg))
        except (OSError, ImportError, ConfigError, ValueError, RuntimeError) as exc:
            violations.append(f"[ExtraDiffChecksFailClosed] Failed running {r0.extra_checks_module}: {exc}")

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
        files = [cand] if cand.is_file() else _walk_py_files(cand, skip_dirs)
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
        files = [cand] if cand.is_file() else _walk_py_files(cand, skip_dirs)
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
        if int(payload.get("invocationNum", 0) or 0) == 0:
            try:
                base_sha = compute_code_diff_sha256(root, config=cfg)
                save_turn_baseline(root, artifact_dir, conv_id, base_sha)
            except RuntimeError:
                pass
            return evaluate_preinvocation_context_advisory(payload, repo_root=root, config=cfg)
        return {}

    if event_name == "PreToolUse":
        tool_call = payload.get("toolCall") or {}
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

        pre_edit_violation = evaluate_pre_edit_context_gate(
            payload,
            repo_root=root,
            hook_root=hook_root,
            config=hook_cfg,
            cmd_worktree=cmd_worktree,
        )
        if pre_edit_violation:
            return {"decision": "deny", "reason": record_hook_block(hook_root, source="pre_tool_use", reason=pre_edit_violation, config=hook_cfg)}

        if is_mutating_release:
            audit_cfg = cfg if audit_root == root else load_config(audit_root)
            block_cfg = _resolve_hook_target_config(audit_root, root, cfg, audit_cfg)
            violations = audit_repo_rule0_invariants(
                audit_root, config=audit_cfg, use_cache=not force_full_sweep
            )
            if violations:
                reason = "[Rule 0 AST Gate] Fix structural Rule 0 violations before commit/push/merge:\n- " + "\n- ".join(violations[:10])
                return {"decision": "deny", "reason": record_hook_block(audit_root, source="pre_tool_use", reason=reason, config=block_cfg, violations=violations)}
            diff_mode = classify_diff_guard_mode(cmd_line, cmd_worktree)
            if diff_mode is not None:
                try:
                    diff_violations = audit_diff_rule0_invariants(
                        audit_root, config=audit_cfg, staged=(diff_mode == "staged"), use_cache=not force_full_sweep
                    )
                except RuntimeError as exc:
                    return {"decision": "deny", "reason": record_hook_block(audit_root, source="pre_tool_use", reason=f"[Rule 0 Diff Fail-Closed] {exc}", config=block_cfg)}
                if diff_violations:
                    reason = "[Rule 0 Diff AST Gate] Fix diff-introduced Rule 0 violations:\n- " + "\n- ".join(diff_violations[:10])
                    return {"decision": "deny", "reason": record_hook_block(audit_root, source="pre_tool_use", reason=reason, config=block_cfg, violations=diff_violations)}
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
        if violations:
            reason = "[Rule 0 AST Gate] Fix structural Rule 0 violations before ending turn:\n- " + "\n- ".join(violations[:10])
            return {"decision": "continue", "reason": record_hook_block(root, source="stop", reason=reason, config=cfg, violations=violations)}

        last_user = str(payload.get("lastUserInput") or "")
        if _WORKAROUND_AUTH_RE.search(last_user):
            return {"decision": "stop"}

        try:
            diff_violations = audit_diff_rule0_invariants(root, config=cfg)
        except RuntimeError as exc:
            return {"decision": "continue", "reason": record_hook_block(root, source="stop", reason=f"[Rule 0 Diff Fail-Closed] {exc}", config=cfg)}
        if diff_violations:
            reason = "[Rule 0 Diff AST Gate] Fix diff-introduced Rule 0 violations before ending turn:\n- " + "\n- ".join(diff_violations[:10])
            return {"decision": "continue", "reason": record_hook_block(root, source="stop", reason=reason, config=cfg, violations=diff_violations)}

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
                p.write_text(diff_sha, encoding="utf-8")
            except OSError:
                pass
        return {
            "decision": "continue",
            "reason": (
                "[Rule 0 Cold Diff Audit] Watched files changed during this turn. Run the `rule0-diff-audit` "
                "cold-context diff review against `standards/RULE0.md`, execute `FIX_NOW` findings cleanly, "
                "and log `LOG_ISSUE` tickets for out-of-scope harms. (Single-bounce nudge: the current diff "
                "SHA has been recorded for this turn; further edits will re-trigger this prompt, and Git "
                "hooks / CI enforce the final gate.)"
            ),
        }

    return {}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="rule0 AST/Diff Guard & Lifecycle Hook")
    parser.add_argument("--check", action="store_true", help="Run structural Rule 0 checks (non-zero on violations)")
    parser.add_argument("--check-diff", action="store_true", help="Run diff-level Rule 0 AST guard")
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

    cli_mode = any(
        [
            args.check,
            args.check_diff,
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

    if args.check:
        drift_warning = check_materialized_asset_version_drift(root)
        if drift_warning:
            print(f"WARNING: {drift_warning}", file=sys.stderr)
        violations = audit_repo_rule0_invariants(root, config=cfg, use_cache=not args.no_cache)
        record_friction_event(root, source=infer_friction_source(), tool="guard", outcome="fail" if violations else "pass", messages=violations, config=cfg)
        if violations:
            for v in violations:
                print(f"VIOLATION: {v}")
            exit_code = 1
        else:
            print(f"OK: 0 Rule 0 structural violations in {root}")

    if args.check_diff:
        if args.staged and args.base_ref:
            print("ERROR: --staged and --base-ref are mutually exclusive.", file=sys.stderr)
            return 2
        diff_violations = audit_diff_rule0_invariants(
            root, base_ref=args.base_ref, config=cfg, staged=args.staged, pr_body=args.pr_body, use_cache=not args.no_cache
        )
        record_friction_event(root, source=infer_friction_source(), tool="guard", outcome="fail" if diff_violations else "pass", messages=diff_violations, config=cfg)
        if diff_violations:
            for v in diff_violations:
                print(f"DIFF VIOLATION: {v}")
            exit_code = 1
        else:
            print(f"OK: 0 Rule 0 diff violations in {root}")

    if args.stamp_diff:
        sha = compute_code_diff_sha256(root, config=cfg)
        for sp in resolve_stamp_paths(root, args.artifact_dir):
            sp.parent.mkdir(parents=True, exist_ok=True)
            tmp_sp = sp.with_name(f"{sp.name}.tmp.{os.getpid()}")
            tmp_sp.write_text(sha, encoding="utf-8")
            os.replace(tmp_sp, sp)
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
        advice = build_adoption_advice(root, config=cfg)
        if args.json:
            print(json.dumps(advice, indent=2))
        elif not advice["recommendations"]:
            print(f"OK: 0 adoption recommendations in {root}")
        else:
            print(f"Adoption recommendations ({advice['recommendation_count']}) for {root}:")
            for rec in advice["recommendations"]:
                print(f"  - [Level {rec['level']} / {rec['id']}] {rec['reason']} -> {rec['suggestion']}")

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
