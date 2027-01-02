"""AST cache, file walking, brownfield baseline report, and `--advise` probes for `rule0.guard`.

Pure Python standard library; depends only on `rule0.config`, `rule0.plugins`, and `rule0._guard_ast`.
"""

from __future__ import annotations

import ast
import hashlib
from importlib import metadata as importlib_metadata
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tokenize
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from rule0._guard_assets import audit_workflow_version_pin_drift
from rule0._guard_ast import (
    ABS_PATH_RE,
    BARE_RULE0_OK_RE,
    COMBINED_BARE_RULE0_OK_RE,
    COMBINED_LINTER_RULE0_OK_RE,
    DIRECTIVE_RULE0_OK_RE,
    format_function_complexity_violation,
    format_signal_handler_exception_violation,
    scan_python_file,
    scan_signal_handler_base_exceptions,
)
from rule0._guard_java import collect_java_category_findings, is_java_guard_enabled, is_java_test_file
from rule0.config import DEFAULT_SKIP_DIRS, VALID_RATCHET_CATEGORIES, ProjectConfig, load_config
from rule0.plugins import PluginLoadError, run_plugin_advise

_AST_CACHE_VERSION = 9
_AUX_SCAN_DIRS: frozenset[str] = frozenset({"tests", "test", "docs", "doc", "examples", "benchmarks"})
_BASELINE_INFRA_SKIP_DIRS: frozenset[str] = frozenset(
    {".git", "__pycache__", "node_modules", ".venv", "venv", ".local_env", ".pytest_cache", ".mypy_cache", ".next", "build", "dist"}
)
_NOQA_RE = re.compile(r"#\s*noqa\s*:", re.IGNORECASE)
_ISSUE_REF_RE = re.compile(r"(?<![A-Za-z0-9_])#(\d+)\b")
_SEMVER_RE = re.compile(r"\bv?(\d+)\.(\d+)\.(\d+)\b")
_PKG_VERSION_MENTION_RE = re.compile(
    r"\b(rule0-sdid|rule0)\b(?:\s*(?:==|>=|<=|@|:)?\s*|\s+)v?(\d+\.\d+\.\d+)\b",
    re.IGNORECASE,
)
_MAX_TRACKER_ISSUE_LOOKUPS = 25
_POLYGLOT_SOURCE_EXTS: Tuple[str, ...] = (".ts", ".tsx", ".go", ".rs", ".java", ".kt")
_AGENTS_MD_ADVISE_BYTES = 8000
_AGENTS_MD_ADVISE_FENCES = 3
_ABS_PATH_SCRUB_RE = re.compile(
    rf"{ABS_PATH_RE.pattern}[^\s'\"]*|"
    r"https?://[^:@/\s]+:[^@/\s]+@[^\s'\"]*|"
    r"(?<![A-Za-z0-9_])[A-Za-z]:/[^\s'\"]*|"
    r"\\\\[^\s'\"]+\\[^\s'\"]*|"
    r"(?:/opt/|/var/|/srv/|/etc/|/Volumes/|/mnt/|/root/)[^\s'\"]*",
    re.IGNORECASE,
)
_CORE_DEFAULT_ON_GUARDS: Tuple[str, ...] = (
    "check_broad_except",
    "check_data_swallowers",
    "check_auto_defaults",
    "check_private_imports",
    "check_hardcoded_paths_in_src",
    "check_runtime_airgap",
    "enforce_pr_integration_guard",
    "enforce_cross_repo_leak_guard",
    "enforce_public_issue_author_guard",
    "enforce_public_pr_author_guard",
)


def resolve_git_dir(repo_root: Path) -> Optional[Path]:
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


def is_link_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        st = os.lstat(path)
        attrs = getattr(st, "st_file_attributes", 0)
        return bool(attrs & 0x0400)
    except OSError:
        return False


def walk_py_files(base_dir: Path, skip_dirs: Set[str]) -> List[Path]:
    root = Path(base_dir)
    if not root.is_dir():
        return []
    out: List[Path] = []
    for dirpath, dirs, files in os.walk(root, followlinks=False):
        cur_dir = Path(dirpath)
        dirs[:] = sorted(d for d in dirs if d not in skip_dirs and not is_link_or_junction(cur_dir / d))
        for fname in sorted(files):
            if fname.endswith(".py"):
                fp = cur_dir / fname
                if not is_link_or_junction(fp):
                    out.append(fp)
    return sorted(out)


def iter_agents_md_files(repo_root: Path, skip_dirs: Set[str]) -> List[Path]:
    """Return every `AGENTS.md` file under ``repo_root`` outside skipped directories."""
    root = Path(repo_root).resolve()
    out: List[Path] = []
    for dirpath, dirs, files in os.walk(root, followlinks=False):
        cur_dir = Path(dirpath)
        dirs[:] = sorted(d for d in dirs if d not in skip_dirs and not is_link_or_junction(cur_dir / d))
        for fname in sorted(files):
            if fname == "AGENTS.md":
                fp = cur_dir / fname
                if not is_link_or_junction(fp):
                    out.append(fp)
    return sorted(out)


def find_dockerfiles(root: Path, skip_dirs: Optional[Set[str]] = None) -> List[str]:
    """Return sorted repo-relative paths of all `Dockerfile` / `Dockerfile.*` files (pruning `skip_dirs`)."""
    eff_skip = set(DEFAULT_SKIP_DIRS) if skip_dirs is None else set(skip_dirs)
    dockerfiles: List[str] = []
    for cur_root, dirs, files in os.walk(root, followlinks=False):
        cur_dir = Path(cur_root)
        dirs[:] = sorted(d for d in dirs if d not in eff_skip and not is_link_or_junction(cur_dir / d))
        for fname in sorted(files):
            if (fname == "Dockerfile" or fname.startswith("Dockerfile.")) and not fname.endswith(".dockerignore"):
                fp = cur_dir / fname
                if not is_link_or_junction(fp):
                    dockerfiles.append(fp.relative_to(root).as_posix())
    return dockerfiles


def _guard_cache_key(cfg: ProjectConfig) -> str:
    h = hashlib.sha256()
    h.update(Path(__file__).read_bytes())
    guard_mod_path = Path(__file__).with_name("guard.py")
    if guard_mod_path.is_file():
        h.update(guard_mod_path.read_bytes())
    ast_mod_path = Path(__file__).with_name("_guard_ast.py")
    if ast_mod_path.is_file():
        h.update(ast_mod_path.read_bytes())
    java_mod_path = Path(__file__).with_name("_guard_java.py")
    if java_mod_path.is_file():
        h.update(java_mod_path.read_bytes())
    cfg_mod_path = Path(__file__).with_name("config.py")
    if cfg_mod_path.is_file():
        h.update(cfg_mod_path.read_bytes())
    if cfg.config_path and cfg.config_path.is_file():
        h.update(cfg.config_path.read_bytes())
    r0 = cfg.rule0
    complexity_sig = json.dumps(
        [
            r0.max_function_lines,
            r0.max_cyclomatic_complexity,
            list(r0.guard_module_globs),
            r0.guard_max_function_lines,
            r0.guard_max_cyclomatic_complexity,
            bool(r0.check_unsafe_path_strip),
            bool(r0.check_signal_handler_base_exception),
        ],
        separators=(",", ":"),
    ).encode("utf-8")
    h.update(complexity_sig)
    return h.hexdigest()


def _resolve_ast_cache_path(repo_root: Path) -> Optional[Path]:
    git_dir = resolve_git_dir(repo_root)
    if git_dir is not None:
        return git_dir / "rule0_ast_cache.json"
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


def is_under_any_dir(fp: Path, repo_root: Path, dir_relpaths: Sequence[str]) -> bool:
    for raw in dir_relpaths:
        base = (repo_root / raw).resolve()
        if fp == base or fp.is_relative_to(base):
            return True
    return False


def collect_ast_category_findings(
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
        "unsafe_path_strip": [],
        "signal_handler_base_exception": [],
        "function_complexity": [],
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
            for fp in walk_py_files(base, skip_dirs):
                if fp not in seen_files:
                    seen_files.add(fp)
                    py_files.append(fp)

    scanned_rels: List[str] = []
    for fp in sorted(py_files):
        rel = fp.relative_to(root).as_posix()
        scanned_rels.append(rel)
        in_strict_src = is_under_any_dir(fp, root, r0.strict_src_dirs)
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
        if r0.check_unsafe_path_strip:
            for item in res.get("unsafe_path_strips", ()):
                method_name = item.get("method", "lstrip")
                by_category["unsafe_path_strip"].append(
                    (
                        rel,
                        f"[UnsafePathLstrip] {item['file']}:{item['line']} `.{method_name}({item['chars']!r})` strips character sets and corrupts dot-directories; use `.removeprefix('./')` or `PurePosixPath`",
                    )
                )
        if r0.check_signal_handler_base_exception:
            for item in res.get("signal_handler_exceptions", ()):
                by_category["signal_handler_base_exception"].append(
                    (rel, format_signal_handler_exception_violation(item, prefix="[SignalHandlerException]"))
                )
        for item in res.get("function_complexity", ()):
            by_category["function_complexity"].append(
                (rel, format_function_complexity_violation(item, prefix="[FunctionComplexity]"))
            )

    if cache_enabled and (not cache_loaded or next_cache != cached_files):
        _save_ast_cache(cache_path, cache_key, next_cache)

    if is_java_guard_enabled(cfg):
        java_by_cat, java_scanned_rels = collect_java_category_findings(root, cfg)
        for cat, items in java_by_cat.items():
            if cat in by_category:
                by_category[cat].extend(items)
        scanned_rels.extend(java_scanned_rels)

    return syntax_violations, by_category, scanned_rels


def _count_py_files_in_dir(base_dir: Path) -> int:
    count = 0
    for dirpath, dirnames, filenames in os.walk(base_dir, followlinks=False):
        cur_dir = Path(dirpath)
        dirnames[:] = sorted(
            d for d in dirnames if d not in _BASELINE_INFRA_SKIP_DIRS and not is_link_or_junction(cur_dir / d)
        )
        for fn in filenames:
            if fn.endswith(".py") and not is_link_or_junction(cur_dir / fn):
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
                if is_link_or_junction(sub):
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
        cur_dir = Path(dirpath)
        dirnames[:] = sorted(
            d for d in dirnames if d not in skip_dirs and not is_link_or_junction(cur_dir / d)
        )
        for fn in filenames:
            if fn.endswith(".py") and not is_link_or_junction(cur_dir / fn):
                return True
    return False


def _discover_unscanned_python_dirs(root: Path, skip_dirs: Set[str]) -> List[str]:
    """Discover top-level Python source roots when configured ``scan_dirs`` matched 0 files."""
    eff_skip = skip_dirs | _BASELINE_INFRA_SKIP_DIRS
    found: List[str] = []
    has_root_py = False
    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        name = entry.name
        if name.startswith(".") or name in eff_skip or is_link_or_junction(entry):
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

    syntax_violations, by_category, scanned_rels = collect_ast_category_findings(root, cfg, use_cache=False)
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

    suggested_caps = {
        cat: cnt for cat, cnt in counts_by_category.items() if cnt > 0 and cat in VALID_RATCHET_CATEGORIES
    }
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
            dirs[:] = sorted(d for d in dirs if d not in skip_dirs and not is_link_or_junction(cur_dir / d))
            for fname in sorted(files):
                ext = Path(fname).suffix.lower()
                if ext in wanted:
                    found.add(ext)
                    if found == wanted:
                        return sorted(found)
    return sorted(found)


def _normalize_exemption_reason(raw_reason: str) -> str:
    """Normalize a `# rule0-ok:` reason for metadata-only grouping without leaking paths."""
    scrubbed = _ABS_PATH_SCRUB_RE.sub("<path>", raw_reason.strip())
    collapsed = re.sub(r"\s+", " ", scrubbed.lower()).rstrip(".,;:")
    if len(collapsed) > 120:
        collapsed = collapsed[:117].rstrip() + "..."
    return collapsed


def _extract_file_rule0_ok_reasons(source: str) -> Tuple[List[str], int]:
    """Extract normalized `# rule0-ok: <reason>` directive comments and bare count, validating syntax."""
    ast.parse(source)
    reasons: List[str] = []
    bare_count = 0
    try:
        tokens = tokenize.generate_tokens(io.StringIO(source).readline)
        for tok_type, tok_str, _, _, _ in tokens:
            if tok_type != tokenize.COMMENT:
                continue
            raw = tok_str.strip()
            m = DIRECTIVE_RULE0_OK_RE.match(raw) or COMBINED_LINTER_RULE0_OK_RE.match(raw)
            if m:
                norm = _normalize_exemption_reason(m.group(1))
                if norm:
                    reasons.append(norm)
                continue
            if BARE_RULE0_OK_RE.match(raw) or COMBINED_BARE_RULE0_OK_RE.match(raw):
                bare_count += 1
    except (tokenize.TokenError, IndentationError) as exc:
        raise SyntaxError(str(exc)) from exc
    return reasons, bare_count


def _is_rule0_self_package(root: Path, cfg: ProjectConfig) -> bool:
    """Return True structurally when `strict_src_dirs` points at the `rule0` package itself."""
    for rel_dir in cfg.rule0.strict_src_dirs:
        candidate = (root / rel_dir).resolve()
        if (candidate / "guard.py").is_file() and (candidate / "config.py").is_file() and (candidate / "cli.py").is_file():
            return True
    return False


def _extract_issue_numbers(text: str) -> List[int]:
    """Return sorted unique positive integer issue numbers cited as `#<N>` in ``text``."""
    nums: Set[int] = set()
    for m in _ISSUE_REF_RE.finditer(text):
        val = int(m.group(1))
        if val > 0:
            nums.add(val)
    return sorted(nums)


def _parse_semver_tuple(raw: str) -> Optional[Tuple[int, int, int]]:
    m = _SEMVER_RE.search(str(raw or ""))
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _run_gh_json(
    root: Path,
    argv: Sequence[str],
    *,
    github_repo: str = "",
) -> Tuple[Optional[Any], bool, Optional[str]]:
    """Run read-only `gh <argv>` inside ``root``; returns ``(parsed_json, gh_available, error_reason)``."""
    cmd = ["gh", *argv]
    if github_repo and "--repo" not in argv and "-R" not in argv:
        cmd.extend(["--repo", github_repo])
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=10.0,
        )
    except FileNotFoundError:
        return None, False, "gh_not_installed"
    except subprocess.TimeoutExpired:
        return None, True, "gh_timeout"
    except OSError as exc:
        return None, False, f"gh_os_error: {exc}"
    if proc.returncode != 0:
        err_txt = (proc.stderr or "").strip()
        err_low = err_txt.lower()
        if any(tok in err_low for tok in ("auth", "login", "token", "network", "could not resolve", "not a git repository")):
            return None, True, f"gh_unavailable: {err_txt[:120]}"
        return None, True, f"gh_nonzero: {err_txt[:120]}" if err_txt else "gh_nonzero"
    if not proc.stdout.strip():
        return None, True, None
    try:
        return json.loads(proc.stdout), True, None
    except json.JSONDecodeError as exc:
        sys.stderr.write(f"WARNING: ignoring malformed JSON from `gh {' '.join(argv[:2])}`: {exc}\n")
        return None, True, f"gh_malformed_json: {exc}"


def _resolve_package_versions_for_tracker(root: Path) -> Dict[str, Tuple[int, int, int]]:
    """Resolve current installed/materialized SemVer tuples independently for `rule0` and `rule0-sdid`."""
    versions: Dict[str, Tuple[int, int, int]] = {}
    version_file = root / ".agents" / "rule0" / "VERSION"
    if version_file.is_file() and not is_link_or_junction(version_file):
        try:
            parsed = _parse_semver_tuple(version_file.read_text(encoding="utf-8").strip())
            if parsed is not None:
                versions["rule0"] = parsed
        except OSError:
            pass
    if "rule0" not in versions:
        sub_init = root / ".rule0" / "rule0" / "__init__.py"
        if sub_init.is_file() and not is_link_or_junction(sub_init):
            try:
                parsed = _parse_semver_tuple(sub_init.read_text(encoding="utf-8", errors="replace"))
                if parsed is not None:
                    versions["rule0"] = parsed
            except OSError:
                pass
    try:
        sdid_ver = importlib_metadata.version("rule0-sdid")
        parsed_sdid = _parse_semver_tuple(sdid_ver)
        if parsed_sdid is not None:
            versions["rule0-sdid"] = parsed_sdid
    except importlib_metadata.PackageNotFoundError:
        pass
    return versions


def _run_optional_tracker_checks(
    root: Path,
    clustered_exemptions: Sequence[Mapping[str, Any]],
    *,
    github_repo: str = "",
) -> Dict[str, Any]:
    """Strictly opt-in read-only `gh` cross-checks for closed-issue exemption orphans & stale blocked issues."""
    gh_available = True
    warnings: List[str] = []
    issue_states: Dict[int, Dict[str, Any]] = {}
    unique_nums: List[int] = []
    seen_nums: Set[int] = set()
    for cluster in clustered_exemptions:
        for num in cluster.get("referenced_issues") or ():
            if isinstance(num, int) and num > 0 and num not in seen_nums:
                seen_nums.add(num)
                unique_nums.append(num)
                if len(unique_nums) >= _MAX_TRACKER_ISSUE_LOOKUPS:
                    break
        if len(unique_nums) >= _MAX_TRACKER_ISSUE_LOOKUPS:
            break

    abort_remaining_gh = False
    for num in unique_nums:
        data, avail, err = _run_gh_json(
            root,
            ["issue", "view", str(num), "--json", "number,state,title"],
            github_repo=github_repo,
        )
        if not avail:
            gh_available = False
            if err:
                warnings.append(err)
            abort_remaining_gh = True
            break
        if err and (err == "gh_timeout" or err.startswith("gh_unavailable:")):
            warnings.append(err)
            abort_remaining_gh = True
            break
        if isinstance(data, Mapping):
            issue_states[num] = {
                "number": int(data.get("number") or num),
                "state": str(data.get("state") or "").upper(),
                "title": str(data.get("title") or "").strip(),
            }

    orphaned_clusters: List[Dict[str, Any]] = []
    if issue_states:
        for cluster in clustered_exemptions:
            closed_refs = [
                issue_states[num]
                for num in (cluster.get("referenced_issues") or ())
                if num in issue_states and issue_states[num].get("state") == "CLOSED"
            ]
            if closed_refs:
                orphaned_clusters.append(
                    {
                        "reason": cluster["reason"],
                        "occurrence_count": int(cluster["occurrence_count"]),
                        "file_count": int(cluster["file_count"]),
                        "files": list(cluster.get("files") or ()),
                        "closed_issues": closed_refs,
                    }
                )

    stale_blocked: List[Dict[str, Any]] = []
    pkg_versions = _resolve_package_versions_for_tracker(root)
    if gh_available and not abort_remaining_gh and pkg_versions:
        blocked_raw, avail, err = _run_gh_json(
            root,
            ["issue", "list", "--state", "open", "--label", "blocked", "--limit", "50", "--json", "number,title,body,labels"],
            github_repo=github_repo,
        )
        if not avail:
            gh_available = False
            if err:
                warnings.append(err)
        elif err and (err == "gh_timeout" or err.startswith("gh_unavailable:")):
            warnings.append(err)
        elif isinstance(blocked_raw, list):
            for item in blocked_raw:
                if not isinstance(item, Mapping):
                    continue
                title = str(item.get("title") or "").strip()
                body = str(item.get("body") or "")
                haystack = f"{title}\n{body}"
                cited_by_pkg: Dict[str, List[Tuple[int, int, int]]] = {}
                for m in _PKG_VERSION_MENTION_RE.finditer(haystack):
                    pkg_name = m.group(1).lower()
                    parsed_v = _parse_semver_tuple(m.group(2))
                    if parsed_v is not None:
                        cited_by_pkg.setdefault(pkg_name, []).append(parsed_v)
                for pkg_name, cited_list in sorted(cited_by_pkg.items()):
                    current_ver_tuple = pkg_versions.get(pkg_name)
                    if current_ver_tuple is None:
                        continue
                    highest_cited = max(cited_list)
                    if highest_cited < current_ver_tuple:
                        stale_blocked.append(
                            {
                                "number": int(item.get("number") or 0),
                                "title": title,
                                "package": pkg_name,
                                "cited_version": ".".join(str(x) for x in highest_cited),
                                "current_version": ".".join(str(x) for x in current_ver_tuple),
                            }
                        )
                        break

    return {
        "enabled": True,
        "gh_available": gh_available,
        "checked_issue_count": len(issue_states),
        "warnings": warnings,
        "orphaned_closed_issue_clusters": orphaned_clusters,
        "stale_blocked_issues": stale_blocked,
    }


def build_process_drift_inventory(
    repo_root: Path,
    *,
    config: Optional[ProjectConfig] = None,
    cluster_min_files: int = 3,
    baseline: Optional[Mapping[str, Any]] = None,
    include_files: bool = False,
) -> Dict[str, Any]:
    """Build a strictly metadata-only Exemption & Config Drift Inventory (`DEC-023`)."""
    if isinstance(cluster_min_files, bool) or cluster_min_files < 1:
        raise ValueError(f"cluster_min_files must be >= 1, got {cluster_min_files!r}")

    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    r0 = cfg.rule0
    skip_dirs = set(r0.skip_dirs)

    candidate_files: Dict[Path, Path] = {}
    for rel_dir in (*r0.scan_dirs, *r0.strict_src_dirs, *cfg.test_audit.test_dirs):
        raw_target = root / rel_dir
        if is_link_or_junction(raw_target):
            continue
        target = raw_target.resolve()
        if not target.is_relative_to(root):
            continue
        if target.is_file() and target.suffix == ".py":
            candidate_files[target] = target
        elif target.is_dir():
            for fp in walk_py_files(target, skip_dirs):
                resolved_fp = fp.resolve()
                if resolved_fp.is_relative_to(root):
                    candidate_files[resolved_fp] = fp

    reason_occurrences: Dict[str, int] = {}
    reason_files: Dict[str, Set[Path]] = {}
    total_rule0_ok_count = 0
    bare_rule0_ok_count = 0
    parse_error_types: Set[str] = set()
    parse_error_count = 0

    for resolved_fp in sorted(candidate_files):
        try:
            source = resolved_fp.read_text(encoding="utf-8-sig")
            reasons, bare = _extract_file_rule0_ok_reasons(source)
        except (OSError, UnicodeDecodeError, SyntaxError) as exc:
            parse_error_count += 1
            parse_error_types.add(type(exc).__name__)
            continue
        bare_rule0_ok_count += bare
        for norm in reasons:
            total_rule0_ok_count += 1
            reason_occurrences[norm] = reason_occurrences.get(norm, 0) + 1
            reason_files.setdefault(norm, set()).add(resolved_fp)

    exemption_clusters = []
    for reason, occ in reason_occurrences.items():
        entry: Dict[str, Any] = {
            "reason": reason,
            "occurrence_count": occ,
            "file_count": len(reason_files[reason]),
            "referenced_issues": _extract_issue_numbers(reason),
        }
        if include_files:
            entry["files"] = sorted(fp.relative_to(root).as_posix() for fp in reason_files[reason])
        exemption_clusters.append(entry)
    exemption_clusters.sort(
        key=lambda item: (-int(item["file_count"]), -int(item["occurrence_count"]), str(item["reason"]))
    )
    clustered_exemptions = [
        item for item in exemption_clusters if int(item["file_count"]) >= cluster_min_files
    ]

    disabled_core_guards = sorted(
        name for name in _CORE_DEFAULT_ON_GUARDS if getattr(r0, name, True) is False
    )
    is_self_pkg = _is_rule0_self_package(root, cfg)
    actionable_disabled_core_guards = [
        name for name in disabled_core_guards if not (is_self_pkg and name == "check_runtime_airgap")
    ]

    zero_ratchet_caps = sorted(
        cat for cat, cap in r0.ratchet_caps.items() if int(cap) == 0
    )
    tighten_ratchet_caps = dict((baseline or {}).get("tighten_opportunities") or {})

    config_present = cfg.config_path is not None
    suggested_dirs = list((baseline or {}).get("suggested_scan_dirs") or ())
    if not baseline and not config_present:
        suggested_dirs = _discover_unscanned_python_dirs(root, skip_dirs)
    has_spec_dir = (root / cfg.spec.spec_dir).is_dir()
    has_existing_scan = any((root / rel_dir).exists() for rel_dir in (*r0.scan_dirs, *r0.strict_src_dirs))
    config_wiring_missing = (not config_present) and (bool(suggested_dirs) or has_spec_dir or has_existing_scan)

    return {
        "metadata_only": not include_files,
        "ok": parse_error_count == 0,
        "files_scanned": len(candidate_files),
        "total_rule0_ok_count": total_rule0_ok_count,
        "bare_rule0_ok_count": bare_rule0_ok_count,
        "distinct_reason_count": len(exemption_clusters),
        "cluster_min_files": int(cluster_min_files),
        "exemption_clusters": exemption_clusters,
        "clustered_exemptions": clustered_exemptions,
        "disabled_core_guards": disabled_core_guards,
        "actionable_disabled_core_guards": actionable_disabled_core_guards,
        "zero_ratchet_caps": zero_ratchet_caps,
        "tighten_ratchet_caps": tighten_ratchet_caps,
        "config_present": config_present,
        "config_wiring_missing": config_wiring_missing,
        "parse_error_count": parse_error_count,
        "parse_error_types": sorted(parse_error_types),
    }


_ADVICE_PRIORITY_TABLE: Dict[str, Tuple[int, str]] = {
    "exemption_inventory_parse_error": (10, "high"),
    "rule0_plugin_load_error": (11, "high"),
    "missing_rule0_config": (12, "high"),
    "configure_scan_dirs": (13, "high"),
    "disabled_core_guard": (14, "high"),
    "bare_rule0_ok_exemption": (15, "high"),
    "workflow_version_pin_drift": (16, "high"),
    "dockerignore_airgap": (16, "high"),
    "agents_md_bloat": (20, "high"),
    "sdid_spec_index_bloat": (21, "high"),
    "sdid_leaf_doc_bloat": (22, "high"),
    "pre_merge_cold_audit": (24, "high"),
    "ratchet_tighten": (25, "high"),
    "stagnant_ratchet_cap": (26, "high"),
    "orphaned_closed_issue_exemptions": (27, "high"),
    "sdid_backfill_gap": (28, "medium"),
    "test_timing_audit": (30, "medium"),
    "stale_blocked_governance_issues": (31, "medium"),
    "test_audit_mutation_workers": (32, "medium"),
    "sdid_ml_unmined_fp_gap": (33, "medium"),
    "sdid_module_coverage": (33, "medium"),
    "sdid_numeric_ratchet_burndown": (34, "medium"),
    "sdid_unspecd_graph_nodes": (34, "medium"),
    "sdid_ledger_verify": (35, "medium"),
    "sdid_eval_missing_warmstart_or_selection_gate": (36, "medium"),
    "unsafe_path_strip_guard": (36, "medium"),
    "signal_handler_base_exception_guard": (36, "medium"),
    "sdid_unmapped_sibling_modules": (37, "low"),
    "polyglot_extensibility": (38, "medium"),
    "clustered_exemption_harvest": (39, "medium"),
    "sdid_prose_code_ref_hygiene": (40, "low"),
    "ledger_markdown_summary": (42, "low"),
    "poweruser_config_migration": (45, "low"),
}
_VALID_ADVICE_PRIORITIES: frozenset[str] = frozenset({"high", "medium", "low"})
_ACTIONABLE_FOLLOWUP_IDS: frozenset[str] = frozenset(
    {
        "exemption_inventory_parse_error",
        "rule0_plugin_load_error",
        "bare_rule0_ok_exemption",
        "workflow_version_pin_drift",
        "agents_md_bloat",
        "sdid_spec_index_bloat",
        "sdid_leaf_doc_bloat",
        "ratchet_tighten",
        "stagnant_ratchet_cap",
        "orphaned_closed_issue_exemptions",
        "stale_blocked_governance_issues",
        "clustered_exemption_harvest",
        "sdid_numeric_ratchet_burndown",
        "sdid_unmapped_sibling_modules",
        "sdid_backfill_gap",
        "sdid_prose_code_ref_hygiene",
        "sdid_ml_unmined_fp_gap",
        "sdid_hill_climb_ready_to_promote",
        "sdid_hill_climb_capacity_wall",
        "sdid_unspecd_graph_nodes",
        "sdid_system_graph_corrupt",
        "ledger_corrupt",
        "ledger_metric_jump",
        "ledger_markdown_summary",
        "poweruser_config_migration",
    }
)


def _normalize_advice_priority(rec: Dict[str, Any]) -> Dict[str, Any]:
    """Ensure every recommendation carries deterministic `priority`, `priority_rank`, and `category` metadata."""
    out = dict(rec)
    raw_rank = out.get("priority_rank")
    raw_prio = out.get("priority")
    has_valid_rank = isinstance(raw_rank, int) and not isinstance(raw_rank, bool) and raw_rank >= 1
    has_valid_prio = isinstance(raw_prio, str) and raw_prio in _VALID_ADVICE_PRIORITIES
    rec_id = str(out.get("id") or "")
    if not (has_valid_rank and has_valid_prio):
        if rec_id in _ADVICE_PRIORITY_TABLE:
            def_rank, def_prio = _ADVICE_PRIORITY_TABLE[rec_id]
        else:
            lvl = out.get("level")
            if isinstance(lvl, int) and not isinstance(lvl, bool) and lvl >= 3:
                def_rank, def_prio = (44, "low")
            elif isinstance(lvl, int) and not isinstance(lvl, bool) and lvl == 2:
                def_rank, def_prio = (37, "medium")
            else:
                def_rank, def_prio = (35, "medium")
        if not has_valid_rank:
            out["priority_rank"] = def_rank
        if not has_valid_prio:
            out["priority"] = def_prio
    if out.get("category") not in ("config_opt_in", "actionable_followup"):
        out["category"] = "actionable_followup" if rec_id in _ACTIONABLE_FOLLOWUP_IDS else "config_opt_in"
    return out


def _count_unsafe_path_strip_calls(root: Path, cfg: ProjectConfig) -> int:
    """Count `.lstrip`/`.strip` calls with `.` and `/` or `\\` across scanned Python files."""
    skip_dirs = set(cfg.rule0.skip_dirs)
    seen: Set[Path] = set()
    hits = 0
    for rel_dir in cfg.rule0.scan_dirs:
        base = (root / rel_dir).resolve()
        if not base.is_dir() or not base.is_relative_to(root):
            continue
        for fp in walk_py_files(base, skip_dirs):
            rfp = fp.resolve()
            if rfp in seen or not rfp.is_relative_to(root):
                continue
            seen.add(rfp)
            try:
                source = rfp.read_text(encoding="utf-8-sig")
                tree = ast.parse(source, filename=str(rfp))
            except (OSError, UnicodeDecodeError, SyntaxError):
                continue
            lines = source.splitlines()
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr in ("lstrip", "strip")
                    and len(node.args) == 1
                    and not node.keywords
                    and isinstance(node.args[0], ast.Constant)
                    and isinstance(node.args[0].value, str)
                    and "." in node.args[0].value
                    and ("/" in node.args[0].value or "\\" in node.args[0].value)
                ):
                    ln = lines[node.lineno - 1] if 0 < node.lineno <= len(lines) else ""
                    if not (DIRECTIVE_RULE0_OK_RE.search(ln) or COMBINED_LINTER_RULE0_OK_RE.search(ln)):
                        hits += 1
    return hits


def _count_signal_handler_exception_calls(root: Path, cfg: ProjectConfig) -> int:
    """Count `signal.signal(...)` handlers raising `Exception` subclasses across scanned Python files."""
    skip_dirs = set(cfg.rule0.skip_dirs)
    seen: Set[Path] = set()
    hits = 0
    for rel_dir in cfg.rule0.scan_dirs:
        raw_base = root / rel_dir
        if is_link_or_junction(raw_base):
            continue
        base = raw_base.resolve()
        if not base.is_relative_to(root):
            continue
        candidates: List[Path] = []
        if base.is_file() and base.suffix == ".py":
            candidates = [base]
        elif base.is_dir():
            candidates = walk_py_files(base, skip_dirs)
        for fp in candidates:
            rfp = fp.resolve()
            if rfp in seen or not rfp.is_relative_to(root):
                continue
            seen.add(rfp)
            try:
                source = rfp.read_text(encoding="utf-8-sig")
                tree = ast.parse(source, filename=str(rfp))
            except (OSError, UnicodeDecodeError, SyntaxError):
                continue
            rel_posix = rfp.relative_to(root).as_posix()
            hits += len(scan_signal_handler_base_exceptions(tree, lines=source.splitlines(), rel_posix=rel_posix))
    return hits


def _has_review_pack_workflow(root: Path) -> bool:
    wf_dir = root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return False
    for fp in sorted(wf_dir.iterdir()):
        if not fp.is_file() or fp.suffix.lower() not in (".yml", ".yaml"):
            continue
        if is_link_or_junction(fp):
            continue
        try:
            text = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if "review-pack" in text or "review_pack" in text:
            return True
    return False


def _collect_legacy_poweruser_top_level_keys(cfg: ProjectConfig) -> List[str]:
    """Return sorted `<section>.<key>` entries for legacy top-level Level-3 keys present in the manifest."""
    if cfg.config_path is None or not cfg.config_path.is_file():
        return []
    raw_doc = json.loads(cfg.config_path.read_text(encoding="utf-8"))
    if not isinstance(raw_doc, dict):
        return []
    found: List[str] = []
    for sec_name, sec_obj in (("queue", cfg.queue), ("train", cfg.train), ("worktree", cfg.worktree)):
        raw_sec = raw_doc.get(sec_name)
        if not isinstance(raw_sec, dict) or not sec_obj.extra:
            continue
        for key in sorted(sec_obj.extra):
            if key in raw_sec:
                found.append(f"{sec_name}.{key}")
    return found


_HOOK_PY_SCRIPT_RE = re.compile(r'["\']?([^\s"\']+\.py)["\']?')
_HOOK_FORKED_EVENTS: frozenset[str] = frozenset({"PreToolUse", "Stop"})


def _audit_custom_hook_wrapper_divergence(root: Path) -> List[Dict[str, Any]]:
    """Detect repo-local Python hook wrappers in `.agents/hooks.json` that fork PreToolUse/Stop logic."""
    hooks_path = root / ".agents" / "hooks.json"
    if not hooks_path.is_file():
        return []
    try:
        doc = json.loads(hooks_path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):  # rule0-ok: read-only advisor skips unreadable/malformed hooks.json
        return []
    if not isinstance(doc, Mapping):
        return []

    candidate_scripts: Set[Path] = set()
    for _group_name, group_val in doc.items():
        if not isinstance(group_val, Mapping):
            continue
        for ev_name in _HOOK_FORKED_EVENTS:
            entries = group_val.get(ev_name)
            if not isinstance(entries, list):
                continue
            for entry in entries:
                hook_objs = entry.get("hooks", [entry]) if isinstance(entry, Mapping) else []
                if not isinstance(hook_objs, list):
                    continue
                for hook_obj in hook_objs:
                    if not isinstance(hook_obj, Mapping):
                        continue
                    cmd = str(hook_obj.get("command") or "")
                    for raw_script in _HOOK_PY_SCRIPT_RE.findall(cmd):
                        clean = raw_script.replace("\\", "/")
                        if clean.endswith(("rule0/guard.py", "poweruser/subagent_hook.py")):
                            continue
                        for base in (hooks_path.parent, root):
                            cand = (base / clean).resolve()
                            if cand.is_file() and cand.is_relative_to(root):
                                candidate_scripts.add(cand)
                                break

    findings: List[Dict[str, Any]] = []
    for script_path in sorted(candidate_scripts):
        try:
            tree = ast.parse(script_path.read_text(encoding="utf-8-sig", errors="replace"), filename=str(script_path))
        except (OSError, SyntaxError):
            continue
        forked_events: Set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == "handle_hook_payload":
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Constant) and isinstance(sub.value, str) and sub.value in _HOOK_FORKED_EVENTS:
                        forked_events.add(sub.value)
        if forked_events:
            findings.append(
                {
                    "script": script_path.relative_to(root).as_posix(),
                    "forked_events": sorted(forked_events),
                }
            )
    return findings


def build_adoption_advice(
    repo_root: Path,
    *,
    config: Optional[ProjectConfig] = None,
    check_tracker: bool = False,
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

    # 1b. Workflow-vs-pyproject.toml version-pin drift (`#336`)
    workflow_pin_drifts = audit_workflow_version_pin_drift(root)
    if workflow_pin_drifts:
        sample = "; ".join(
            f"{d['file']}:L{d['line']} ({d['package']} {d['kind']}={d['actual_ref']!r} != {d['expected_ref']!r})"
            if d.get("actual_ref") and d.get("expected_ref")
            else str(d.get("message") or d.get("file"))
            for d in workflow_pin_drifts[:3]
        )
        suffix = f" (+{len(workflow_pin_drifts) - 3} more)" if len(workflow_pin_drifts) > 3 else ""
        recommendations.append(
            {
                "id": "workflow_version_pin_drift",
                "level": 1,
                "priority": "high",
                "priority_rank": 16,
                "category": "actionable_followup",
                "reason": (
                    f"{len(workflow_pin_drifts)} workflow version-pin mismatch(es) between `pyproject.toml` "
                    f"and `.github/workflows/rule0-*.yml`: {sample}{suffix}."
                ),
                "suggestion": (
                    "Sync `rule0_ref` / `poweruser_ref` defaults and shell fallbacks in "
                    "`.github/workflows/rule0-*.yml` with `pyproject.toml` (or pin a commit SHA / "
                    "annotate `# rule0-version-exempt`), and optionally set `rule0.check_workflow_version_pins: true`."
                ),
                "drifts": workflow_pin_drifts,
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
        java_hint = (
            " For Java projects, you can also enable pure-stdlib `rule0.check_java_guard: true`."
            if ".java" in polyglot_exts and not r0.check_java_guard
            else ""
        )
        recommendations.append(
            {
                "id": "polyglot_extensibility",
                "level": 1,
                "reason": f"Non-Python source file(s) detected ({polyglot_exts}) with default Python-only settings.",
                "suggestion": (
                    "Wire native linters via `rule0.extra_check_commands` "
                    "(e.g. `[\"npx\", \"tsc\", \"--noEmit\"]`, `[\"golangci-lint\", \"run\"]`, `[\"cargo\", \"clippy\"]`) "
                    f"and optionally set `spec.source_extensions`.{java_hint}"
                ),
                "extensions": polyglot_exts,
            }
        )

    # 5-7. Plugin-supplied advisories (e.g., SDID & experiment ledger via Rule0Plugin.on_advise)
    try:
        recommendations.extend(run_plugin_advise(root, cfg))
    except PluginLoadError as exc:
        recommendations.append(
            {
                "id": "rule0_plugin_load_error",
                "level": 1,
                "reason": str(exc),
                "suggestion": "Fix the configured Rule 0 plugin entry point or rule0.plugin_modules path.",
            }
        )

    # 8. Unit-test timing bloat, inefficiency & diff micro-mutation worker parallelism
    test_file_count = 0
    java_test_file_count = 0
    seen_test_files: Set[Path] = set()
    test_scan_dirs: List[str] = list(cfg.test_audit.test_dirs)
    for java_td in ("src/test/java", "src/test"):
        if (root / java_td).is_dir() and java_td not in test_scan_dirs:
            test_scan_dirs.append(java_td)
    for rel_td in test_scan_dirs:
        td_path = (root / rel_td).resolve()
        if not td_path.is_dir() or not td_path.is_relative_to(root):
            continue
        for cur_root, dirs, files in os.walk(td_path, followlinks=False):
            cur_dir = Path(cur_root)
            dirs[:] = sorted(d for d in dirs if d not in skip_dirs and not is_link_or_junction(cur_dir / d))
            for fname in sorted(files):
                fp = (cur_dir / fname).resolve()
                if fp in seen_test_files or is_link_or_junction(cur_dir / fname):
                    continue
                is_java_test = is_java_test_file(fname)
                is_other_test = fname.startswith("test_") or fname.endswith(
                    ("_test.py", ".test.ts", ".test.tsx", ".spec.ts", ".spec.tsx", "_test.go")
                )
                if is_java_test or is_other_test:
                    seen_test_files.add(fp)
                    test_file_count += 1
                    if is_java_test:
                        java_test_file_count += 1
    if cfg.test_audit.max_total_seconds is None and cfg.test_audit.max_test_seconds is None:
        if test_file_count >= 5:
            if java_test_file_count > 0:
                junit_hints: List[str] = []
                has_gradle = (root / "build.gradle").is_file() or (root / "build.gradle.kts").is_file()
                has_maven = (root / "pom.xml").is_file()
                if has_gradle or not has_maven:
                    junit_hints.append("build/test-results/test/TEST-*.xml")
                if has_maven or not has_gradle:
                    junit_hints.append("target/surefire-reports/TEST-*.xml")
                recommendations.append(
                    {
                        "id": "test_timing_audit",
                        "level": 1,
                        "reason": (
                            f"{test_file_count} test files detected ({java_test_file_count} Java/JUnit) "
                            "without configured `test_audit` timing budgets."
                        ),
                        "suggestion": (
                            "Add `test_audit` (`max_total_seconds`, `max_test_seconds`, `junit_xml_paths`, or `baseline_path`) "
                            "to `.agents/rule0.json` and run `rule0 test-audit --junit-xml` "
                            "(Gradle: `build/test-results/test/TEST-*.xml`, Maven: `target/surefire-reports/TEST-*.xml`) in CI."
                        ),
                        "java_test_file_count": java_test_file_count,
                        "junit_xml_hints": junit_hints,
                    }
                )
            else:
                recommendations.append(
                    {
                        "id": "test_timing_audit",
                        "level": 1,
                        "reason": f"{test_file_count} test files detected without configured `test_audit` timing budgets.",
                        "suggestion": "Add `test_audit` (`max_total_seconds`, `max_test_seconds`, or `baseline_path`) to `.agents/rule0.json` and run `rule0-test-audit` (`--run-unittest` or polyglot `--junit-xml`) with `--check-static` in CI.",
                    }
                )
    non_java_test_file_count = test_file_count - java_test_file_count
    is_java_only_tests = java_test_file_count > 0 and non_java_test_file_count == 0
    if cfg.test_audit.mutation_workers == 1 and not is_java_only_tests and (
        non_java_test_file_count >= 5
        or cfg.test_audit.max_total_seconds is not None
        or cfg.test_audit.max_test_seconds is not None
    ):
        recommendations.append(
            {
                "id": "test_audit_mutation_workers",
                "level": 1,
                "reason": (
                    f"Diff micro-mutation testing is configured for serial execution (`test_audit.mutation_workers=1`, "
                    f"{non_java_test_file_count} test file(s) discovered)."
                ),
                "suggestion": "Set `test_audit.mutation_workers: 4` in `.agents/rule0.json` (or pass `--mutation-workers 4`) to parallelize diff micro-mutation checks.",
            }
        )

    # 8b. Opt-in 0-token UnsafePathLstrip AST guard
    if not r0.check_unsafe_path_strip:
        unsafe_strip_hits = _count_unsafe_path_strip_calls(root, cfg)
        if unsafe_strip_hits > 0:
            recommendations.append(
                {
                    "id": "unsafe_path_strip_guard",
                    "level": 1,
                    "priority": "high",
                    "priority_rank": 17,
                    "reason": (
                        f"{unsafe_strip_hits} unsafe `.lstrip`/`.strip` path call(s) detected while "
                        "`rule0.check_unsafe_path_strip` is false."
                    ),
                    "suggestion": "Replace `.lstrip('./')`/`.strip('./')` with `.removeprefix('./')` (or `PurePosixPath`) and set `rule0.check_unsafe_path_strip: true`.",
                    "hit_count": unsafe_strip_hits,
                }
            )
        elif int(baseline.get("total_files_scanned", 0)) >= 5:
            recommendations.append(
                {
                    "id": "unsafe_path_strip_guard",
                    "level": 1,
                    "priority": "medium",
                    "priority_rank": 36,
                    "reason": "0 unsafe `.lstrip`/`.strip` path calls detected while `rule0.check_unsafe_path_strip` is false.",
                    "suggestion": "Set `rule0.check_unsafe_path_strip: true` in `.agents/rule0.json` to prevent dot-directory corruption with zero existing debt.",
                    "hit_count": 0,
                }
            )

    # 8b2. Opt-in 0-token SignalHandlerException AST guard
    if not r0.check_signal_handler_base_exception:
        sig_exc_hits = _count_signal_handler_exception_calls(root, cfg)
        if sig_exc_hits > 0:
            recommendations.append(
                {
                    "id": "signal_handler_base_exception_guard",
                    "level": 1,
                    "priority": "high",
                    "priority_rank": 17,
                    "reason": (
                        f"{sig_exc_hits} `signal.signal(...)` handler(s) raise an `Exception` subclass "
                        "(catchable by `except Exception:`) while `rule0.check_signal_handler_base_exception` is false."
                    ),
                    "suggestion": (
                        "Inherit signal-raised exceptions from `BaseException` instead of `Exception` and set "
                        "`rule0.check_signal_handler_base_exception: true` in `.agents/rule0.json`."
                    ),
                    "hit_count": sig_exc_hits,
                }
            )
        elif int(baseline.get("total_files_scanned", 0)) >= 5:
            recommendations.append(
                {
                    "id": "signal_handler_base_exception_guard",
                    "level": 1,
                    "priority": "medium",
                    "priority_rank": 36,
                    "reason": (
                        "0 unsafe signal-handler `Exception` raises detected while "
                        "`rule0.check_signal_handler_base_exception` is false."
                    ),
                    "suggestion": (
                        "Set `rule0.check_signal_handler_base_exception: true` in `.agents/rule0.json` to prevent "
                        "SIGTERM/SIGALRM handlers from being swallowed by `except Exception:` with zero existing debt."
                    ),
                    "hit_count": 0,
                }
            )

    # 8c. Opt-in risk-triggered Pre-Merge Diff-Scoped Cold Audit (`#289`)
    if r0.cold_audit_policy == "off" and (
        (root / r0.domain_probes_doc).is_file()
        or _has_review_pack_workflow(root)
        or int(baseline.get("total_files_scanned", 0)) >= 10
    ):
        recommendations.append(
            {
                "id": "pre_merge_cold_audit",
                "level": 2,
                "reason": "Risk-triggered pre-merge Diff-Scoped Cold Audit (`rule0.cold_audit_policy`) is 'off'.",
                "suggestion": "Set `rule0.cold_audit_policy: \"advise\"` (or `\"enforce\"` with `rule0.cold_audit_min_prod_loc` / `rule0.cold_audit_trigger_globs`) to catch high-risk PR defects before merge.",
            }
        )

    # 8d. Legacy top-level Level-3 queue/train/worktree migration under `plugins.poweruser` (`#286`)
    legacy_pu_keys = _collect_legacy_poweruser_top_level_keys(cfg)
    if legacy_pu_keys:
        preview = ", ".join(legacy_pu_keys[:5])
        suffix = f" (+{len(legacy_pu_keys) - 5} more)" if len(legacy_pu_keys) > 5 else ""
        recommendations.append(
            {
                "id": "poweruser_config_migration",
                "level": 3,
                "reason": f"Legacy top-level Level-3 config key(s) present: {preview}{suffix}.",
                "suggestion": "Migrate Level-3 `queue`/`train`/`worktree` keys under `plugins.poweruser.{queue,train,worktree}` in `.agents/rule0.json`.",
                "legacy_keys": legacy_pu_keys,
            }
        )

    # 9. Process drift & exemption harvest inventory (DEC-023, metadata-only)
    drift_with_files = build_process_drift_inventory(root, config=cfg, baseline=baseline, include_files=True)
    clusters_with_files = list(drift_with_files["clustered_exemptions"])
    drift = dict(drift_with_files)
    drift["metadata_only"] = True
    drift["exemption_clusters"] = [
        {k: v for k, v in item.items() if k != "files"} for item in drift_with_files["exemption_clusters"]
    ]
    drift["clustered_exemptions"] = [
        {k: v for k, v in item.items() if k != "files"} for item in drift_with_files["clustered_exemptions"]
    ]
    if drift["parse_error_count"] > 0:
        recommendations.append(
            {
                "id": "exemption_inventory_parse_error",
                "level": 1,
                "reason": (
                    f"{drift['parse_error_count']} Python file(s) failed to parse during exemption harvest "
                    f"({drift['parse_error_types']})."
                ),
                "suggestion": "Fix syntax or encoding errors before trusting exemption harvest counts.",
                "parse_error_count": drift["parse_error_count"],
            }
        )
    if drift["config_wiring_missing"]:
        recommendations.append(
            {
                "id": "missing_rule0_config",
                "level": 1,
                "reason": "No `.agents/rule0.json` (or `.rule0.json`) manifest found in a governed repository.",
                "suggestion": "Run `rule0 init --repo-root . --level 1` (or commit `.agents/rule0.json`) so guardrails and CI settings are explicit.",
            }
        )
    if drift["actionable_disabled_core_guards"]:
        disabled = drift["actionable_disabled_core_guards"]
        recommendations.append(
            {
                "id": "disabled_core_guard",
                "level": 1,
                "reason": f"Core default-on Rule 0 guard(s) disabled in config: {disabled}.",
                "suggestion": "Re-enable disabled core guards (`true`) or replace broad config disablement with narrow `# rule0-ok: <reason>` boundaries.",
                "disabled_core_guards": disabled,
            }
        )
    if drift["zero_ratchet_caps"]:
        zero_caps = drift["zero_ratchet_caps"]
        recommendations.append(
            {
                "id": "stagnant_ratchet_cap",
                "level": 1,
                "reason": f"Zeroed `rule0.ratchet_caps` key(s) still present: {zero_caps}.",
                "suggestion": "Delete keys that reached `0` from `rule0.ratchet_caps` (per `RULE0.md` §5.4).",
                "zero_ratchet_caps": zero_caps,
            }
        )
    if clusters_with_files:
        cluster_parts: List[str] = []
        for cl in clusters_with_files:
            ref_str = (
                f", issues: {', '.join(f'#{n}' for n in cl['referenced_issues'])}"
                if cl.get("referenced_issues")
                else ""
            )
            cluster_parts.append(
                f"{cl['reason']!r} ({cl['occurrence_count']} occs, {cl['file_count']} files{ref_str})"
            )
        recommendations.append(
            {
                "id": "clustered_exemption_harvest",
                "level": 2,
                "reason": (
                    f"{len(clusters_with_files)} `# rule0-ok:` reason cluster(s) span >= {drift['cluster_min_files']} files: "
                    + "; ".join(cluster_parts)
                    + "."
                ),
                "suggestion": "Review clustered exemptions via `skills/process-drift-audit/SKILL.md` for burn-down issues, false positives, or missing first-class config seams.",
                "clustered_exemptions": clusters_with_files,
            }
        )

    tracker_check: Optional[Dict[str, Any]] = None
    if check_tracker:
        tracker_check = _run_optional_tracker_checks(root, clusters_with_files, github_repo=cfg.github_repo)
        orphans = tracker_check["orphaned_closed_issue_clusters"]
        if orphans:
            orphan_parts: List[str] = []
            for o in orphans:
                closed_str = ", ".join(f"#{ci['number']}" for ci in o["closed_issues"])
                orphan_parts.append(f"{o['reason']!r} ({o['file_count']} files, closed: {closed_str})")
            recommendations.append(
                {
                    "id": "orphaned_closed_issue_exemptions",
                    "level": 2,
                    "reason": (
                        f"{len(orphans)} clustered `# rule0-ok:` exemption group(s) reference CLOSED tracking issue(s): "
                        + "; ".join(orphan_parts)
                        + "."
                    ),
                    "suggestion": "Open a dedicated burn-down issue (after checking for an existing open issue) or retire the obsolete `# rule0-ok:` exemptions.",
                    "orphaned_closed_issue_clusters": orphans,
                }
            )
        stale_blocked = tracker_check["stale_blocked_issues"]
        if stale_blocked:
            sb_parts = [
                f"#{sb['number']} (cited v{sb['cited_version']} < current v{sb['current_version']})"
                for sb in stale_blocked
            ]
            recommendations.append(
                {
                    "id": "stale_blocked_governance_issues",
                    "level": 2,
                    "reason": (
                        f"{len(stale_blocked)} open `blocked` governance issue(s) reference an older `rule0`/`rule0-sdid` version: "
                        + ", ".join(sb_parts)
                        + "."
                    ),
                    "suggestion": "Review these `blocked` issues for unblocking or closure now that the repository has upgraded.",
                    "stale_blocked_issues": stale_blocked,
                }
            )
    if drift["bare_rule0_ok_count"] > 0:
        recommendations.append(
            {
                "id": "bare_rule0_ok_exemption",
                "level": 1,
                "reason": f"{drift['bare_rule0_ok_count']} bare `# rule0-ok` comment(s) missing `: <reason>`.",
                "suggestion": "Annotate every intentional exemption with `# rule0-ok: <reason>` or remove unused markers.",
                "bare_rule0_ok_count": drift["bare_rule0_ok_count"],
            }
        )

    hook_divergences = _audit_custom_hook_wrapper_divergence(root)
    if hook_divergences:
        desc = ", ".join(
            f"{d['script']} ({'/'.join(d['forked_events'])})" for d in hook_divergences
        )
        recommendations.append(
            {
                "id": "custom_hook_wrapper_divergence",
                "level": 2,
                "priority": "medium",
                "reason": (
                    f"Repo-local hook wrapper(s) re-implement `handle_hook_payload` lifecycle events instead of "
                    f"delegating directly to `rule0.guard.handle_hook_payload`: {desc}."
                ),
                "suggestion": (
                    "Move repo-specific hook logic into a `Rule0Plugin` (`rule0.plugin_modules`) and delegate "
                    "`PreToolUse`/`Stop` to `rule0.guard.handle_hook_payload`, or persist intentional acceptance "
                    "in `.agents/rule0.json` via `rule0.accepted_advice.custom_hook_wrapper_divergence: \"<reason>\"`."
                ),
                "divergent_hooks": hook_divergences,
            }
        )

    normalized_recs = [_normalize_advice_priority(rec) for rec in recommendations]
    normalized_recs.sort(
        key=lambda rec: (
            int(rec["priority_rank"]),
            int(rec.get("level", 2)),
            str(rec.get("id", "")),
        )
    )

    accepted_map = r0.accepted_advice
    active_recs: List[Dict[str, Any]] = []
    accepted_recs: List[Dict[str, Any]] = []
    for rec in normalized_recs:
        rec_id = str(rec.get("id") or "")
        if rec_id in accepted_map:
            accepted_recs.append({**rec, "accepted_reason": accepted_map[rec_id]})
        else:
            active_recs.append(rec)

    out_payload: Dict[str, Any] = {
        "repo_root": str(root),
        "recommendation_count": len(active_recs),
        "recommendations": active_recs,
        "accepted_recommendation_count": len(accepted_recs),
        "accepted_recommendations": accepted_recs,
        "process_drift": drift,
    }
    if tracker_check is not None:
        out_payload["tracker_check"] = tracker_check
    return out_payload
