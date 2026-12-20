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
    _THIS_ROOT = str(Path(__file__).resolve().parent.parent)
    if _THIS_ROOT not in sys.path:
        sys.path.insert(0, _THIS_ROOT)

from rule0.config import ConfigError, DEFAULT_FORBIDDEN_RUNTIME_PREFIXES, ProjectConfig, load_config

_RULE0_OK_RE = re.compile(r"#\s*rule0-ok\s*:\s*\S+", re.IGNORECASE)
_ABS_PATH_RE = re.compile(r"(?i)(?:(?<![A-Za-z0-9_])[A-Z]:\\|/Users/|/home/)")  # rule0-ok: rule0 absolute-path detector regex
_FILE_MUTATING_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "write_file",
        "edit_file",
        "write_to_file",
        "replace_file_content",
        "multi_replace_file_content",
    }
)
_SHELL_TOOL_NAMES: frozenset[str] = frozenset({"run_command", "bash", "shell"})
_MUTATING_TOOL_NAMES: frozenset[str] = _FILE_MUTATING_TOOL_NAMES | _SHELL_TOOL_NAMES

_DEFAULT_MUTATING_RELEASE_CMD_RE = re.compile(
    r"\bgit\s+(?:commit|push|merge)\b|\bgh\s+pr\s+(?:merge|create)\b|\bgit\s+rebase\b[^\n;|&]*\bmain\b",
    re.IGNORECASE,
)
_DEFAULT_DIFF_GUARD_CMD_RE = re.compile(
    r"\bgit\s+(?:commit|push|merge)\b|\bgh\s+pr\s+(?:merge|create)\b",
    re.IGNORECASE,
)
_WORKAROUND_AUTH_RE = re.compile(
    r"\b(?:do the workaround|use the hack|approved workaround)\b",
    re.IGNORECASE,
)
_VOCAB_WORD_RE = re.compile(r"^[A-Za-z][A-Za-z0-9 '&-]{1,40}$")
_CONSOLIDATION_BRANCH_RE = re.compile(r"(?:^|/)(?:integrate|batch|consolidate|dependabot)", re.IGNORECASE)

_GH_PR_MERGE_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "-R",
        "--repo",
        "-t",
        "--subject",
        "-b",
        "--body",
        "-F",
        "--body-file",
        "-A",
        "--author-email",
        "--match-head-commit",
    }
)
_GH_PR_CLOSE_VALUE_FLAGS: frozenset[str] = frozenset({"-R", "--repo", "-c", "--comment"})
_GIT_GLOBAL_VALUE_FLAGS: frozenset[str] = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace"})
_GIT_MERGE_VALUE_FLAGS: frozenset[str] = frozenset(
    {"-m", "-F", "--file", "-s", "--strategy", "-X", "--strategy-option", "-S"}
)
_SHELL_LEADING_KEYWORDS: frozenset[str] = frozenset({"do", "then", "else", "elif", "command", "env"})
_CHECKOUT_PATHSPEC_FLAGS: frozenset[str] = frozenset({"-p", "--patch", "--ours", "--theirs", "-m", "--merge"})
_WIN_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:[/\\]")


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


def _has_rule0_ok(lines: Sequence[str], lineno: int, extra_linenos: Sequence[int] = ()) -> bool:
    check_nums: Set[int] = {lineno, lineno - 1}
    check_nums.update(extra_linenos)
    for ln in check_nums:
        if 1 <= ln <= len(lines) and _RULE0_OK_RE.search(lines[ln - 1]):
            return True
    return False


def _except_type_names(handler: ast.ExceptHandler) -> Set[str]:
    names: Set[str] = set()
    if handler.type is None:
        return names

    def _collect(expr: ast.AST) -> None:
        if isinstance(expr, ast.Name):
            names.add(expr.id)
        elif isinstance(expr, ast.Attribute):
            parts: List[str] = [expr.attr]
            cur = expr.value
            while isinstance(cur, ast.Attribute):
                parts.append(cur.attr)
                cur = cur.value
            if isinstance(cur, ast.Name):
                parts.append(cur.id)
            names.add(".".join(reversed(parts)))
        elif isinstance(expr, ast.Tuple):
            for elt in expr.elts:
                _collect(elt)

    _collect(handler.type)
    return names


def _is_broad_exception_handler(handler: ast.ExceptHandler) -> bool:
    if handler.type is None:
        return True
    names = _except_type_names(handler)
    return bool(names & {"Exception", "BaseException"})


def _handler_raises_or_exits(handler: ast.ExceptHandler) -> bool:
    for node in ast.walk(ast.Module(body=handler.body, type_ignores=[])):
        if isinstance(node, ast.Raise):
            return True
        if isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Attribute) and fn.attr in {"exit", "_exit", "abort"}:
                return True
            if isinstance(fn, ast.Name) and fn.id in {"exit", "SystemExit"}:
                return True
    return False


def _handler_records_or_logs(handler: ast.ExceptHandler) -> bool:
    for node in ast.walk(ast.Module(body=handler.body, type_ignores=[])):
        if isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Attribute) and fn.attr in {
                "warning",
                "warn",
                "error",
                "exception",
                "critical",
                "debug",
                "info",
                "write",
                "append",
                "add",
                "send_error",
                "send_response",
                "send_json",
                "_send_json",
            }:
                return True
            if isinstance(fn, ast.Name) and fn.id in {"print", "warn"}:
                return True
        if isinstance(node, ast.AugAssign):
            return True
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                txt = ast.unparse(tgt) if hasattr(ast, "unparse") else ""
                if any(k in txt.lower() for k in ("err", "warn", "fail", "bad", "drop", "status", "ok")):
                    return True
    return False


def _body_preview(handler: ast.ExceptHandler, lines: Sequence[str]) -> str:
    if not handler.body:
        return ""
    ln = getattr(handler.body[0], "lineno", handler.lineno)
    if 1 <= ln <= len(lines):
        return lines[ln - 1].strip()[:120]
    return ""


def _handler_label(handler: ast.ExceptHandler) -> str:
    if handler.type is None:
        return "except:"
    names = sorted(_except_type_names(handler))
    return f"except ({', '.join(names)}):" if len(names) > 1 else f"except {names[0]}:"


def _extract_vocab_strings(expr: ast.AST) -> List[str]:
    if not isinstance(expr, (ast.Set, ast.List, ast.Tuple, ast.Dict)):
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Name)
            and expr.func.id in {"frozenset", "set", "tuple", "list"}
            and len(expr.args) == 1
        ):
            return _extract_vocab_strings(expr.args[0])
        return []
    elts = list(expr.keys) if isinstance(expr, ast.Dict) else list(expr.elts)
    words: List[str] = []
    for elt in elts:
        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
            val = elt.value.strip()
            if _VOCAB_WORD_RE.match(val):
                words.append(val)
    return words


def scan_python_file(
    py_path: Path,
    rel_posix: str,
    *,
    in_strict_src: bool,
    cfg: ProjectConfig,
) -> Dict[str, List[Dict[str, Any]]]:
    """Scan a single Python source file for Rule 0 AST findings."""
    text = py_path.read_text(encoding="utf-8-sig", errors="replace")
    lines = text.splitlines()
    tree = ast.parse(text, filename=rel_posix)

    r0 = cfg.rule0
    auto_params = set(r0.auto_param_names)
    data_excs = set(r0.data_corruption_exceptions)
    broad: List[Dict[str, Any]] = []
    data_swallow: List[Dict[str, Any]] = []
    auto_defaults: List[Dict[str, Any]] = []
    priv_imports: List[Dict[str, Any]] = []
    hardcoded_paths: List[Dict[str, Any]] = []
    runtime_airgap: List[Dict[str, Any]] = []
    inline_vocabs: List[Dict[str, Any]] = []

    parent_map: Dict[ast.AST, ast.AST] = {}
    for pnode in ast.walk(tree):
        for child in ast.iter_child_nodes(pnode):
            parent_map[child] = pnode

    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            extra_lns = [getattr(stmt, "lineno", node.lineno) for stmt in node.body[:2]]
            if _has_rule0_ok(lines, node.lineno, extra_lns):
                continue
            raises_or_exits = _handler_raises_or_exits(node)
            if _is_broad_exception_handler(node) and not raises_or_exits:
                broad.append(
                    {
                        "file": rel_posix,
                        "line": node.lineno,
                        "handler": _handler_label(node),
                        "body_preview": _body_preview(node, lines),
                    }
                )
            exc_names = _except_type_names(node)
            if (exc_names & data_excs) and not raises_or_exits and not _handler_records_or_logs(node):
                data_swallow.append(
                    {
                        "file": rel_posix,
                        "line": node.lineno,
                        "handler": _handler_label(node),
                        "body_preview": _body_preview(node, lines),
                    }
                )

        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            pos_args = list(node.args.posonlyargs) + list(node.args.args)
            pos_defaults = list(node.args.defaults)
            offset = len(pos_args) - len(pos_defaults)
            for idx, default_expr in enumerate(pos_defaults):
                arg = pos_args[offset + idx]
                if (
                    arg.arg in auto_params
                    and isinstance(default_expr, ast.Constant)
                    and isinstance(default_expr.value, str)
                    and default_expr.value.strip().lower() == "auto"
                    and not _has_rule0_ok(lines, getattr(default_expr, "lineno", node.lineno), (node.lineno,))
                ):
                    auto_defaults.append(
                        {
                            "file": rel_posix,
                            "line": getattr(default_expr, "lineno", node.lineno),
                            "func": node.name,
                            "param": arg.arg,
                        }
                    )
            for kwarg, default_expr in zip(node.args.kwonlyargs, node.args.kw_defaults):
                if (
                    default_expr is not None
                    and kwarg.arg in auto_params
                    and isinstance(default_expr, ast.Constant)
                    and isinstance(default_expr.value, str)
                    and default_expr.value.strip().lower() == "auto"
                    and not _has_rule0_ok(lines, getattr(default_expr, "lineno", node.lineno), (node.lineno,))
                ):
                    auto_defaults.append(
                        {
                            "file": rel_posix,
                            "line": getattr(default_expr, "lineno", node.lineno),
                            "func": node.name,
                            "param": kwarg.arg,
                        }
                    )

        elif isinstance(node, ast.Import):
            if in_strict_src and not _has_rule0_ok(lines, node.lineno):
                for alias in node.names:
                    if alias.name == "rule0" or alias.name.startswith("rule0."):
                        runtime_airgap.append({"file": rel_posix, "line": node.lineno, "stmt": f"import {alias.name}"})

        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            lvl = int(getattr(node, "level", 0) or 0)
            disp_mod = ("." * lvl + mod) if lvl > 0 else mod
            if in_strict_src and lvl == 0 and (mod == "rule0" or mod.startswith("rule0.")) and not _has_rule0_ok(lines, node.lineno):
                runtime_airgap.append({"file": rel_posix, "line": node.lineno, "stmt": f"from {mod} import ..."})
            if disp_mod and not _has_rule0_ok(lines, node.lineno):
                for alias in node.names:
                    sym = alias.name
                    if sym.startswith("_") and not (sym.startswith("__") and sym.endswith("__")):
                        priv_imports.append(
                            {
                                "file": rel_posix,
                                "line": node.lineno,
                                "module": disp_mod,
                                "symbol": sym,
                            }
                        )

        elif in_strict_src and isinstance(node, ast.Constant) and isinstance(node.value, str):
            parent = parent_map.get(node)
            if isinstance(parent, ast.Expr):
                continue
            if _ABS_PATH_RE.search(node.value) and not _has_rule0_ok(lines, node.lineno):
                hardcoded_paths.append(
                    {
                        "file": rel_posix,
                        "line": node.lineno,
                        "literal": node.value[:80],
                    }
                )

        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            val_expr = node.value
            if val_expr is not None and not _has_rule0_ok(lines, node.lineno):
                words = _extract_vocab_strings(val_expr)
                if len(words) >= r0.inline_vocab_min_items:
                    target_name = "<expr>"
                    if isinstance(node, ast.Assign) and node.targets and isinstance(node.targets[0], ast.Name):
                        target_name = node.targets[0].id
                    elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                        target_name = node.target.id
                    inline_vocabs.append(
                        {
                            "file": rel_posix,
                            "line": node.lineno,
                            "target": target_name,
                            "count": len(words),
                        }
                    )

    return {
        "broad": broad,
        "data_swallow": data_swallow,
        "auto_defaults": auto_defaults,
        "priv_imports": priv_imports,
        "hardcoded_paths": hardcoded_paths,
        "runtime_airgap": runtime_airgap,
        "inline_vocabs": inline_vocabs,
    }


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


def _check_dockerignore_airgap(root: Path, forbidden_prefixes: Sequence[str]) -> List[str]:
    if not (root / "Dockerfile").is_file():
        return []
    di_path = root / ".dockerignore"
    if not di_path.is_file():
        return ["[DockerignoreAirgap] Dockerfile present without .dockerignore excluding .rule0 and .agents"]
    entries = {
        ln.strip().rstrip("/")
        for ln in di_path.read_text(encoding="utf-8", errors="replace").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    }
    violations: List[str] = []
    for raw in forbidden_prefixes:
        bare = raw.rstrip("/")
        if bare not in entries and f"{bare}/**" not in entries:
            violations.append(f"[DockerignoreAirgap] .dockerignore is missing dev-governance exclusion {bare!r}")
    return violations


def _guard_cache_key(cfg: ProjectConfig) -> str:
    h = hashlib.sha256()
    h.update(Path(__file__).read_bytes())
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
            and doc.get("cache_key") == cache_key
            and doc.get("python_version") == list(sys.version_info[:2])
            and isinstance(doc.get("files"), dict)
        ):
            return dict(doc["files"]), True
    except (OSError, ValueError):
        return {}, False
    return {}, False


def _save_ast_cache(cache_path: Optional[Path], cache_key: str, files_map: Dict[str, Any]) -> None:
    if cache_path is None:
        return
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = cache_path.with_name(f"{cache_path.name}.tmp.{os.getpid()}")
        payload = {
            "version": 1,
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

    if cache_enabled and (not cache_loaded or next_cache != cached_files):
        _save_ast_cache(cache_path, cache_key, next_cache)

    return syntax_violations, by_category, scanned_rels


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
    for cat, items in by_category.items():
        for rel, _msg in items:
            dirty_files.setdefault(rel, {})
            dirty_files[rel][cat] = dirty_files[rel].get(cat, 0) + 1

    clean_files = [rel for rel in scanned_rels if rel not in dirty_files]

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

    probes_path = (root / r0.domain_probes_doc).resolve()
    return {
        "repo_root": str(root),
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
    if (root / "Dockerfile").is_file() and not r0.check_dockerignore_airgap:
        recommendations.append(
            {
                "id": "dockerignore_airgap",
                "level": 1,
                "reason": "Dockerfile detected while rule0.check_dockerignore_airgap is false.",
                "suggestion": "Set `rule0.check_dockerignore_airgap: true` and exclude `.rule0`, `.agents`, and `docs/agents` in `.dockerignore`.",
            }
        )

    # 2. Brownfield ratchet tightening opportunities
    if r0.ratchet_caps:
        baseline = build_brownfield_baseline_report(root, config=cfg)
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

    # 6. SDID ledger verification wiring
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
        violations.extend(_check_dockerignore_airgap(root, r0.forbidden_runtime_prefixes))

    for am in iter_agents_md_files(root, skip_dirs):
        sz = am.stat().st_size
        if sz >= r0.agents_md_max_bytes:
            violations.append(
                f"[L4 AGENTS Budget] {am.relative_to(root).as_posix()} is {sz} bytes (>= {r0.agents_md_max_bytes})"
            )

    for req_rel in r0.required_governance_files:
        if not (root / req_rel).is_file():
            violations.append(f"[GovernanceMissing] Required governance file missing: {req_rel}")

    syntax_violations, by_category, _scanned_rels = _collect_ast_category_findings(root, cfg, use_cache=use_cache)
    violations.extend(syntax_violations)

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

    if cfg.ledger.require_split_audit_for_promoted:
        from rule0.ledger import audit_ledger_prf1, audit_ledger_split_provenance

        for lp in _discover_ledger_files(root, cfg):
            try:
                violations.extend(
                    audit_ledger_split_provenance(
                        lp,
                        legacy_run_ids=cfg.ledger.split_audit_legacy_run_ids,
                    )
                )
                violations.extend(audit_ledger_prf1(lp))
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


def _resolve_diff_base_ref(root: Path, base_ref: Optional[str] = None) -> Optional[str]:
    if base_ref:
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--verify", base_ref],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Explicit --base-ref {base_ref!r} could not be resolved: {proc.stderr.strip()}")
        if base_ref != "HEAD":
            mb = subprocess.run(
                ["git", "-C", str(root), "merge-base", base_ref, "HEAD"],
                capture_output=True,
                text=True,
                check=False,
            )
            if mb.returncode == 0 and mb.stdout.strip():
                return mb.stdout.strip()
        return base_ref
    candidates: List[str] = []
    sym = subprocess.run(
        ["git", "-C", str(root), "symbolic-ref", "--short", "refs/remotes/origin/HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if sym.returncode == 0 and sym.stdout.strip():
        candidates.append(sym.stdout.strip())
    for fallback in ("origin/main", "origin/master", "main", "master", "HEAD"):
        if fallback not in candidates:
            candidates.append(fallback)
    for cand in candidates:
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--verify", cand],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            if cand != "HEAD":
                mb = subprocess.run(
                    ["git", "-C", str(root), "merge-base", cand, "HEAD"],
                    capture_output=True,
                    text=True,
                    check=False,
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
) -> Dict[str, Set[int]]:
    eff_base = resolved_base if resolved_base is not None else _resolve_diff_base_ref(root, base_ref=base_ref)
    if eff_base is None:
        return {}
    proc = subprocess.run(
        ["git", "-C", str(root), "diff", "--unified=0", eff_base, "--", "*.py"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git diff failed against {eff_base}: {proc.stderr.strip()}")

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
            ["git", "-C", str(resolved), "status", "--porcelain", "--", *existing_watches],
            capture_output=True,
            text=True,
            check=True,
        )
        df = subprocess.run(
            ["git", "-C", str(resolved), "diff", "HEAD", "--", *existing_watches],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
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
) -> List[str]:
    """Fail closed when a diff adds a new `strict_src_dirs` module without updating `spec/`."""
    from rule0.spec import SpecGuardError, match_module_glob, resolve_inside_root

    try:
        spec_path = resolve_inside_root(cfg.spec.spec_dir, root, field="spec_dir", source="diff_spec_touch")
    except SpecGuardError as exc:
        return [f"[Diff SpecDrift] {exc}"]
    spec_rel = spec_path.relative_to(root).as_posix()

    if eff_base is not None:
        added_cmd = ["git", "-C", str(root), "-c", "core.quotepath=false", "diff", "--name-only", "--diff-filter=A", eff_base]
    else:
        added_cmd = ["git", "-C", str(root), "-c", "core.quotepath=false", "diff", "--cached", "--name-only", "--diff-filter=A"]
    added_proc = subprocess.run(
        added_cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if added_proc.returncode != 0:
        raise RuntimeError(f"git diff (added files) failed: {added_proc.stderr.strip()}")

    untracked_proc = subprocess.run(
        ["git", "-C", str(root), "-c", "core.quotepath=false", "ls-files", "--others", "--exclude-standard"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if untracked_proc.returncode != 0:
        raise RuntimeError(f"git ls-files (untracked files) failed: {untracked_proc.stderr.strip()}")

    skip_dirs = set(cfg.rule0.skip_dirs)
    ignore_globs = cfg.spec.module_coverage_ignore_globs
    source_exts = {ext.lower() for ext in cfg.spec.source_extensions}
    new_strict_modules: Set[str] = set()
    for raw_line in (*added_proc.stdout.splitlines(), *untracked_proc.stdout.splitlines()):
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

    if not new_strict_modules:
        return []

    if eff_base is not None:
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
            spec_rel,
        ]
    else:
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
            spec_rel,
        ]
    spec_proc = subprocess.run(
        spec_cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if spec_proc.returncode != 0:
        raise RuntimeError(f"git diff (spec files) failed: {spec_proc.stderr.strip()}")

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
            spec_rel,
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if spec_untracked_proc.returncode != 0:
        raise RuntimeError(f"git ls-files (untracked spec files) failed: {spec_untracked_proc.stderr.strip()}")

    spec_touched = {
        ln.strip().replace("\\", "/").lstrip("./")
        for ln in (*spec_proc.stdout.splitlines(), *spec_untracked_proc.stdout.splitlines())
        if ln.strip()
    }
    graph_rel = f"{spec_rel}/architecture/system_graph.json"
    has_graph_touch = graph_rel in spec_touched
    layer_prefixes = (
        f"{spec_rel}/capabilities/",
        f"{spec_rel}/contracts/",
        f"{spec_rel}/decisions/",
        f"{spec_rel}/schemas/",
    )
    has_layer_touch = any(p.startswith(layer_prefixes) for p in spec_touched)
    if has_graph_touch and has_layer_touch:
        return []

    mods_str = ", ".join(sorted(new_strict_modules))
    layers_desc = (
        f"{spec_rel}/capabilities/, {spec_rel}/contracts/, "
        f"{spec_rel}/decisions/, or {spec_rel}/schemas/"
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
) -> List[str]:
    """Audit Python files touched in the active diff (or untracked under ``scan_dirs``)."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    r0 = cfg.rule0
    if sys.version_info[:2] < r0.min_python_version:
        raise RuntimeError(
            f"rule0 diff guard requires Python >= {r0.min_python_version[0]}.{r0.min_python_version[1]}; "
            f"running {sys.version_info[0]}.{sys.version_info[1]}."
        )
    eff_base = _resolve_diff_base_ref(root, base_ref=base_ref)
    added_map = _collect_diff_added_python_lines(root, base_ref=base_ref, resolved_base=eff_base)

    untracked_globs = [f"{d.rstrip('/')}/*.py" for d in r0.scan_dirs] + [
        f"{d.rstrip('/')}/**/*.py" for d in r0.scan_dirs
    ]
    st = subprocess.run(
        ["git", "-C", str(root), "ls-files", "--others", "--exclude-standard", "--", *untracked_globs],
        capture_output=True,
        text=True,
        check=False,
    )
    untracked = {ln.strip() for ln in st.stdout.splitlines() if ln.strip()}
    touched_files = sorted(set(added_map.keys()) | untracked)

    violations: List[str] = []
    for rel in touched_files:
        fp = (root / rel).resolve()
        if not fp.is_file() or fp.suffix != ".py":
            continue
        if not _is_under_any_dir(fp, root, r0.scan_dirs):
            continue
        in_strict_src = _is_under_any_dir(fp, root, r0.strict_src_dirs)
        added_lns = added_map.get(rel)
        try:
            res = scan_python_file(fp, rel, in_strict_src=in_strict_src, cfg=cfg)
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

    if cfg.spec.require_spec_touch_on_new_module:
        violations.extend(_audit_diff_new_module_spec_touch(root, cfg, eff_base=eff_base))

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
# Shell tokenizer + PR Integration Train / Dependabot Command Guard
# ---------------------------------------------------------------------------


def _tokenize_shell_segment(seg: str) -> List[str]:
    tokens: List[str] = []
    cur: List[str] = []
    has_tok = False
    in_single = False
    in_double = False
    i = 0
    m = len(seg)
    while i < m:
        ch = seg[i]
        if in_single:
            if ch == "'":
                in_single = False
            else:
                cur.append(ch)
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < m and seg[i + 1] == '"':
                cur.append('"')
                i += 2
                continue
            if ch == '"':
                in_double = False
                i += 1
                continue
            cur.append(ch)
            i += 1
            continue
        if ch.isspace():
            if has_tok:
                tokens.append("".join(cur))
                cur = []
                has_tok = False
            i += 1
            continue
        if ch == "'":
            in_single = True
            has_tok = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            has_tok = True
            i += 1
            continue
        if ch == "\\" and i + 1 < m and seg[i + 1] in ('"', "'", " "):
            cur.append(seg[i + 1])
            has_tok = True
            i += 2
            continue
        cur.append(ch)
        has_tok = True
        i += 1
    if has_tok:
        tokens.append("".join(cur))
    return tokens


def _split_shell_commands(cmd_line: str) -> List[List[str]]:
    segments: List[str] = []
    cur: List[str] = []
    in_single = False
    in_double = False
    i = 0
    m = len(cmd_line)
    while i < m:
        ch = cmd_line[i]
        if in_single:
            cur.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < m and cmd_line[i + 1] == '"':
                cur.append('\\"')
                i += 2
                continue
            cur.append(ch)
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "'":
            in_single = True
            cur.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            cur.append(ch)
            i += 1
            continue
        if ch in (";", "\n", "|"):
            segments.append("".join(cur))
            cur = []
            if ch == "|" and i + 1 < m and cmd_line[i + 1] == "|":
                i += 2
            else:
                i += 1
            continue
        if ch == "&" and i + 1 < m and cmd_line[i + 1] == "&":
            segments.append("".join(cur))
            cur = []
            i += 2
            continue
        cur.append(ch)
        i += 1
    if cur:
        segments.append("".join(cur))

    out: List[List[str]] = []
    for seg in segments:
        toks = _tokenize_shell_segment(seg)
        while toks and (toks[0] in _SHELL_LEADING_KEYWORDS or toks[0] == "&" or ("=" in toks[0] and not toks[0].startswith("-"))):
            toks = toks[1:]
        if toks:
            out.append(toks)
    return out


def _exe_stem(raw_token: str) -> str:
    cleaned = raw_token.strip().strip("\"'")
    base = re.split(r"[/\\]", cleaned)[-1].lower()
    return base[:-4] if base.endswith(".exe") else base


def _resolve_cmd_dir(base_dir: Path, raw_arg: str) -> Path:
    if _WIN_DRIVE_PREFIX_RE.match(raw_arg) or raw_arg.startswith(("/", "\\")):
        cand = Path(raw_arg)
    else:
        cand = base_dir / raw_arg
    return cand.resolve() if cand.exists() else Path(os.path.abspath(str(cand)))


def _extract_first_positional(args_seq: Sequence[str], value_flags: frozenset[str]) -> Optional[str]:
    i = 0
    while i < len(args_seq):
        tok = args_seq[i]
        if tok == "--":
            return args_seq[i + 1] if i + 1 < len(args_seq) else None
        if tok in value_flags:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return tok
    return None


def _resolve_git_branch(worktree_dir: Path) -> str:
    if not worktree_dir.exists():
        return ""
    proc = subprocess.run(
        ["git", "-C", str(worktree_dir), "rev-parse", "--abbrev-ref", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.stdout.strip() if proc.returncode == 0 else ""


def _branch_not_yet_landed_on_main(worktree_dir: Path, branch_name: str) -> bool:
    if not worktree_dir.exists():
        return True
    proc = subprocess.run(
        ["git", "-C", str(worktree_dir), "merge-base", "--is-ancestor", "HEAD", "origin/main"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0:
        return False
    return bool(branch_name)


def _parse_git_prefix(tokens: Sequence[str], base_dir: Path) -> Tuple[Path, Optional[str], Sequence[str]]:
    seg_dir = base_dir
    idx = 1
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "-C" and idx + 1 < len(tokens):
            seg_dir = _resolve_cmd_dir(seg_dir, tokens[idx + 1])
            idx += 2
            continue
        if tok in _GIT_GLOBAL_VALUE_FLAGS and idx + 1 < len(tokens):
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        break
    if idx >= len(tokens):
        return seg_dir, None, ()
    return seg_dir, tokens[idx], tokens[idx + 1 :]


def _is_ff_only_git_merge(sub_args: Sequence[str]) -> bool:
    has_ff_only = False
    i = 0
    while i < len(sub_args):
        arg = sub_args[i]
        if arg == "--":
            break
        if arg in _GIT_MERGE_VALUE_FLAGS:
            i += 2
            continue
        if arg == "--ff-only":
            has_ff_only = True
        elif arg in ("--no-ff", "--ff", "--squash") or arg.startswith("--squash="):
            return False
        i += 1
    return has_ff_only


def check_pr_integration_command_guard(
    cmd_line: str,
    worktree_dir: Path,
    *,
    enforce_pr_integration: bool = True,
    enforce_dependabot_gate: bool = True,
) -> Optional[str]:
    """Enforce mechanical `--no-ff` integration train & Dependabot-first PR close invariants."""
    if not enforce_pr_integration and not enforce_dependabot_gate:
        return None
    base_dir = Path(os.path.abspath(str(worktree_dir)))
    if base_dir.exists():
        base_dir = base_dir.resolve()
    inline_branches: Dict[Path, str] = {}
    created_inline: Set[Path] = set()

    for tokens in _split_shell_commands(cmd_line):
        exe = _exe_stem(tokens[0])
        if exe == "git":
            seg_dir, subcmd, sub_args = _parse_git_prefix(tokens, base_dir)
            if subcmd is None:
                continue
            if subcmd == "worktree" and sub_args and sub_args[0] == "add":
                wt_args = sub_args[1:]
                wt_branch: Optional[str] = None
                for j, arg in enumerate(wt_args):
                    if arg in ("-b", "-B") and j + 1 < len(wt_args):
                        wt_branch = wt_args[j + 1]
                        break
                wt_pos = _extract_first_positional(wt_args, frozenset({"-b", "-B"}))
                if wt_branch and wt_pos:
                    wt_dir = _resolve_cmd_dir(seg_dir, wt_pos)
                    inline_branches[wt_dir] = wt_branch
                    created_inline.add(wt_dir)
                continue
            if subcmd in ("checkout", "switch"):
                create_flags = ("-b", "-B") if subcmd == "checkout" else ("-c", "-C")
                target_br: Optional[str] = None
                for j, arg in enumerate(sub_args):
                    if arg in create_flags and j + 1 < len(sub_args):
                        target_br = sub_args[j + 1]
                        created_inline.add(seg_dir)
                        break
                if target_br is None:
                    if "--" in sub_args or any(a in _CHECKOUT_PATHSPEC_FLAGS for a in sub_args):
                        continue
                    target_br = _extract_first_positional(sub_args, frozenset())
                if target_br:
                    inline_branches[seg_dir] = target_br
                continue
            if enforce_pr_integration and subcmd == "merge" and any(
                a == "--squash" or a.startswith("--squash=") for a in sub_args
            ):
                eff_br = inline_branches.get(seg_dir) or _resolve_git_branch(seg_dir)
                if eff_br.startswith(("integrate/", "batch/")):
                    return (
                        f"[PR Integration Gate] Never run `git merge --squash` into `{eff_br}`: "
                        "squashing rewrites constituent PR commit SHAs so GitHub will not auto-mark "
                        "them as Merged. Use `git merge --no-ff` instead."
                    )
            continue

        if exe == "gh":
            gh_idx = 1
            while gh_idx < len(tokens):
                gtok = tokens[gh_idx]
                if gtok in ("-R", "--repo", "--hostname") and gh_idx + 1 < len(tokens):
                    gh_idx += 2
                    continue
                if gtok.startswith("-"):
                    gh_idx += 1
                    continue
                break
            if gh_idx + 1 >= len(tokens) or tokens[gh_idx] != "pr":
                continue
            pr_subcmd = tokens[gh_idx + 1]
            pr_args = tokens[gh_idx + 2 :]
            eff_br = inline_branches.get(base_dir) or _resolve_git_branch(base_dir)

            if enforce_pr_integration and pr_subcmd == "merge":
                has_squash = False
                k = 0
                while k < len(pr_args):
                    atok = pr_args[k]
                    if atok == "--":
                        break
                    if atok in _GH_PR_MERGE_VALUE_FLAGS:
                        k += 2
                        continue
                    if atok == "--squash" or atok.startswith("--squash="):
                        has_squash = True
                        break
                    if atok.startswith("-") and not atok.startswith("--") and "s" in atok[1:]:
                        has_squash = True
                        break
                    k += 1
                if has_squash:
                    pr_target = _extract_first_positional(pr_args, _GH_PR_MERGE_VALUE_FLAGS)
                    targets_train = (
                        pr_target is not None and pr_target.startswith(("integrate/", "batch/"))
                    ) or (pr_target is None and eff_br.startswith(("integrate/", "batch/")))
                    if targets_train:
                        label = pr_target or eff_br
                        return (
                            f"[PR Integration Gate] Never `--squash` integration train PR `{label}`. "
                            "Promote via `git push origin HEAD:main` or `gh pr merge --merge`."
                        )

            elif enforce_dependabot_gate and pr_subcmd == "close":
                close_target = _extract_first_positional(pr_args, _GH_PR_CLOSE_VALUE_FLAGS)
                if _CONSOLIDATION_BRANCH_RE.search(eff_br) and close_target != eff_br:
                    if base_dir in created_inline or _branch_not_yet_landed_on_main(base_dir, eff_br):
                        return (
                            f"[Dependabot Consolidation Gate] Do not run `gh pr close` while `{eff_br}` "
                            "has not yet landed on `origin/main`. Merge into `main` first so Dependabot "
                            "auto-closes superseded PRs without muting future version alerts."
                        )
    return None


def _is_git_repo_root(cand: Path) -> bool:
    return cand.is_dir() and ((cand / ".git").exists() or (cand / "AGENTS.md").is_file())


def classify_release_cmd(
    cmd_line: str,
    cmd_worktree: Path,
    fallback_root: Path,
    *,
    config: Optional[ProjectConfig] = None,
) -> Tuple[bool, bool, Path]:
    """Classify a shell command into ``(is_mutating_release, force_full_sweep, audit_root)``."""
    cfg = config if config is not None else load_config(fallback_root)
    is_mutating = bool(_DEFAULT_MUTATING_RELEASE_CMD_RE.search(cmd_line))
    force_full = False
    for pat in cfg.rule0.mutating_release_patterns:
        if re.search(pat, cmd_line, re.IGNORECASE):
            is_mutating = True
    for pat in cfg.rule0.full_sweep_patterns:
        if re.search(pat, cmd_line, re.IGNORECASE):
            is_mutating = True
            force_full = True

    audit_root = cmd_worktree if _is_git_repo_root(cmd_worktree) else fallback_root
    locked_root = False
    for tokens in _split_shell_commands(cmd_line):
        exe = _exe_stem(tokens[0])
        if exe == "git":
            seg_dir, subcmd, sub_args = _parse_git_prefix(tokens, cmd_worktree)
            is_ff_merge = subcmd == "merge" and _is_ff_only_git_merge(sub_args)
            if _is_git_repo_root(seg_dir) and not is_ff_merge and not locked_root:
                audit_root = seg_dir
            if subcmd == "commit":
                is_mutating = True
                if _is_git_repo_root(seg_dir):
                    audit_root = seg_dir
                    locked_root = True
            elif subcmd == "push":
                is_mutating = True
                force_full = True
                if _is_git_repo_root(seg_dir):
                    audit_root = seg_dir
                    locked_root = True
            elif subcmd == "merge":
                if not is_ff_merge:
                    is_mutating = True
                    force_full = True
                    if _is_git_repo_root(seg_dir):
                        audit_root = seg_dir
                        locked_root = True
            elif subcmd == "rebase" and any("main" in a for a in sub_args):
                is_mutating = True
                force_full = True
                if _is_git_repo_root(seg_dir):
                    audit_root = seg_dir
                    locked_root = True
        elif exe == "gh":
            if "pr" in tokens and "merge" in tokens:
                is_mutating = True
                force_full = True

    return is_mutating, force_full, audit_root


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


def _resolve_stamp_paths(repo_root: Path, artifact_dir: Optional[str]) -> List[Path]:
    paths: List[Path] = []
    if artifact_dir and str(artifact_dir).strip():
        base = Path(str(artifact_dir).strip())
        base.mkdir(parents=True, exist_ok=True)
        paths.append(base / "rule0_audited_diff.sha256")
    git_dir = _resolve_git_dir(repo_root)
    if git_dir is not None:
        paths.append(git_dir / "rule0_audited_diff.sha256")
    elif not paths:
        paths.append(Path(repo_root) / ".rule0_audited_diff.sha256")
    return paths


def _resolve_baseline_state_path(repo_root: Path, artifact_dir: Optional[str]) -> Path:
    if artifact_dir and str(artifact_dir).strip():
        scratch = Path(str(artifact_dir).strip()) / "scratch"
        scratch.mkdir(parents=True, exist_ok=True)
        return scratch / "rule0_turn_baseline.json"
    git_dir = _resolve_git_dir(repo_root)
    if git_dir is not None:
        return git_dir / "rule0_turn_baseline.json"
    return Path(repo_root) / ".rule0_turn_baseline.json"


def _save_turn_baseline(
    repo_root: Path,
    artifact_dir: Optional[str],
    conversation_id: str,
    diff_sha: str,
) -> None:
    path = _resolve_baseline_state_path(repo_root, artifact_dir)
    key = conversation_id or "default"
    try:
        doc: Dict[str, Any] = {}
        if path.is_file():
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                doc = loaded
        doc[key] = {"diff_sha": diff_sha}
        tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}")
        tmp.write_text(json.dumps(doc, separators=(",", ":")), encoding="utf-8")
        os.replace(tmp, path)
    except (OSError, ValueError):
        pass


def _load_turn_baseline(
    repo_root: Path,
    artifact_dir: Optional[str],
    conversation_id: str,
) -> Optional[str]:
    path = _resolve_baseline_state_path(repo_root, artifact_dir)
    if not path.is_file():
        return None
    key = conversation_id or "default"
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        entry = doc.get(key) if isinstance(doc, dict) else None
        if isinstance(entry, dict) and isinstance(entry.get("diff_sha"), str):
            return entry["diff_sha"]
    except (OSError, ValueError):
        return None
    return None


def _transcript_is_read_only(transcript_path: Optional[str]) -> bool:
    """Return True when a JSONL transcript exists and executed zero mutating tool calls."""
    if not transcript_path or not str(transcript_path).strip():
        return False
    p = Path(str(transcript_path).strip())
    if not p.is_file():
        return False
    try:
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return False
    if not lines:
        return True
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            if any(f'"{t}"' in line for t in _MUTATING_TOOL_NAMES):
                return False
            continue
        if isinstance(obj, dict):
            tool_calls = obj.get("tool_calls") or obj.get("toolCalls") or []
            if isinstance(tool_calls, list):
                for tc in tool_calls:
                    if not isinstance(tc, dict):
                        continue
                    tc_name = tc.get("name") or (tc.get("function") or {}).get("name")
                    if str(tc_name or "").strip() in _MUTATING_TOOL_NAMES:
                        return False
    return True


def handle_hook_payload(
    payload: Mapping[str, Any],
    *,
    repo_root: Optional[Path] = None,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Handle `PreInvocation`, `PreToolUse`, and `Stop` lifecycle hook JSON payloads."""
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
                _save_turn_baseline(root, artifact_dir, conv_id, base_sha)
            except RuntimeError:
                pass
        return {}

    if event_name == "PreToolUse":
        tool_call = payload.get("toolCall") or {}
        args = tool_call.get("args") or {}
        cmd_line = str(args.get("CommandLine") or args.get("commandLine") or "")
        raw_cmd_cwd = str(args.get("Cwd") or args.get("cwd") or payload.get("cwd") or "").strip()
        cmd_worktree = Path(raw_cmd_cwd).resolve() if raw_cmd_cwd and Path(raw_cmd_cwd).exists() else root

        integration_violation = check_pr_integration_command_guard(
            cmd_line,
            cmd_worktree,
            enforce_pr_integration=cfg.rule0.enforce_pr_integration_guard,
            enforce_dependabot_gate=cfg.rule0.enforce_dependabot_gate,
        )
        if integration_violation:
            return {"decision": "deny", "reason": integration_violation}

        is_mutating_release, force_full_sweep, audit_root = classify_release_cmd(
            cmd_line, cmd_worktree, root, config=cfg
        )
        if is_mutating_release:
            audit_cfg = cfg if audit_root == root else load_config(audit_root)
            violations = audit_repo_rule0_invariants(
                audit_root, config=audit_cfg, use_cache=not force_full_sweep
            )
            if violations:
                return {
                    "decision": "deny",
                    "reason": "[Rule 0 AST Gate] Fix structural Rule 0 violations before commit/push/merge:\n- "
                    + "\n- ".join(violations[:10]),
                }
            if _DEFAULT_DIFF_GUARD_CMD_RE.search(cmd_line):
                try:
                    diff_violations = audit_diff_rule0_invariants(audit_root, config=audit_cfg)
                except RuntimeError as exc:
                    return {"decision": "deny", "reason": f"[Rule 0 Diff Fail-Closed] {exc}"}
                if diff_violations:
                    return {
                        "decision": "deny",
                        "reason": "[Rule 0 Diff AST Gate] Fix diff-introduced Rule 0 violations:\n- "
                        + "\n- ".join(diff_violations[:10]),
                    }
        return {"decision": "allow"}

    if event_name == "Stop":
        if not payload.get("fullyIdle", True):
            return {"decision": "stop"}
        if str(payload.get("terminationReason") or "") not in ("", "NO_TOOL_CALL"):
            return {"decision": "stop"}
        if _transcript_is_read_only(payload.get("transcriptPath")):
            return {"decision": "stop"}

        try:
            diff_sha = compute_code_diff_sha256(root, config=cfg)
        except RuntimeError as exc:
            return {"decision": "continue", "reason": f"[Rule 0 Diff Fail-Closed] {exc}"}
        if not diff_sha:
            return {"decision": "stop"}

        # Primary fix for read-only false positives: if PreInvocation captured a turn-start
        # baseline and watched files did not change during this turn, allow stopping cleanly.
        baseline_sha = _load_turn_baseline(root, artifact_dir, conv_id)
        if baseline_sha is not None and baseline_sha == diff_sha:
            return {"decision": "stop"}

        continuation_active = bool(payload.get("continuationActive", False))
        violations = audit_repo_rule0_invariants(root, config=cfg, use_cache=True)
        if violations and not continuation_active:
            return {
                "decision": "continue",
                "reason": "[Rule 0 AST Gate] Fix structural Rule 0 violations before ending turn:\n- "
                + "\n- ".join(violations[:10]),
            }

        last_user = str(payload.get("lastUserInput") or "")
        if _WORKAROUND_AUTH_RE.search(last_user) or continuation_active:
            return {"decision": "stop"}

        diff_violations = audit_diff_rule0_invariants(root, config=cfg)
        if diff_violations:
            return {
                "decision": "continue",
                "reason": "[Rule 0 Diff AST Gate] Fix diff-introduced Rule 0 violations before ending turn:\n- "
                + "\n- ".join(diff_violations[:10]),
            }

        stamp_paths = _resolve_stamp_paths(root, artifact_dir)
        if any(p.is_file() and p.read_text(encoding="utf-8").strip() == diff_sha for p in stamp_paths):
            return {"decision": "stop"}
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
                "log `LOG_ISSUE` tickets for out-of-scope harms, and re-stamp with `--stamp-diff`."
            ),
        }

    return {}


def main(argv: Optional[Sequence[str]] = None) -> int:
    if argv is None and sys.version_info < (3, 12):
        hook_py = Path(__file__).resolve().with_name("hook_python.py")
        spec = importlib.util.spec_from_file_location("rule0_hook_python", hook_py)
        if spec is None or spec.loader is None:
            raise ImportError(f"Unable to load {hook_py}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mod.ensure_hook_python_312(__file__)

    parser = argparse.ArgumentParser(description="rule0 AST/Diff Guard & Lifecycle Hook")
    parser.add_argument("--check", action="store_true", help="Run structural Rule 0 checks (non-zero on violations)")
    parser.add_argument("--check-diff", action="store_true", help="Run diff-level Rule 0 AST guard")
    parser.add_argument("--base-ref", type=str, default=None, help="Explicit git base ref for --check-diff")
    parser.add_argument("--no-cache", action="store_true", help="Bypass rule0_ast_cache.json for cold sweep")
    parser.add_argument("--stamp-diff", action="store_true", help="Stamp current diff SHA-256 as audited")
    parser.add_argument("--list-swallowers", nargs="+", default=None, metavar="PATH")
    parser.add_argument("--list-data-swallowers", nargs="+", default=None, metavar="PATH")
    parser.add_argument("--check-bundle", type=str, default=None, metavar="PATH", help="Fail-closed air-gap check on a deploy archive or directory")
    parser.add_argument("--baseline-report", action="store_true", help="Emit read-only brownfield onboarding baseline & suggested one-way ratchet config")
    parser.add_argument("--advise", action="store_true", help="Emit read-only, non-intrusive suggestions for newly applicable rule0 capabilities")
    parser.add_argument("--json", action="store_true", help="Emit JSON output for --list-* / --baseline-report / --advise commands")
    parser.add_argument("--fail-on-swallowers", action="store_true", help="Exit non-zero if --list-* finds items")
    parser.add_argument("--repo-root", type=str, default=None, help="Target repository root")
    parser.add_argument("--config", type=str, default=None, help="Explicit path to rule0.json")
    parser.add_argument("--artifact-dir", type=str, default=None, help="Artifact directory for stamp files")
    args = parser.parse_args(argv)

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
        ]
    )

    if not cli_mode:
        raw_stdin = sys.stdin.read()
        if not raw_stdin.strip():
            return 0
        payload = json.loads(raw_stdin)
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
        violations = audit_repo_rule0_invariants(root, config=cfg, use_cache=not args.no_cache)
        if violations:
            for v in violations:
                print(f"VIOLATION: {v}")
            exit_code = 1
        else:
            print(f"OK: 0 Rule 0 structural violations in {root}")

    if args.check_diff:
        diff_violations = audit_diff_rule0_invariants(root, base_ref=args.base_ref, config=cfg)
        if diff_violations:
            for v in diff_violations:
                print(f"DIFF VIOLATION: {v}")
            exit_code = 1
        else:
            print(f"OK: 0 Rule 0 diff violations in {root}")

    if args.stamp_diff:
        sha = compute_code_diff_sha256(root, config=cfg)
        for sp in _resolve_stamp_paths(root, args.artifact_dir):
            sp.write_text(sha, encoding="utf-8")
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

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
