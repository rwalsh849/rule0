"""Materialized asset drift, wildcard private-module diff, `--advise` leaf-doc bloat, and Claude Code hook protocol helpers."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from rule0 import __version__
from rule0._guard_hooks import extract_issue_create_targets
from rule0.config import (
    DEFAULT_MODULE_COVERAGE_IGNORE_GLOBS,
    DEFAULT_SPEC_SOURCE_EXTENSIONS,
    ProjectConfig,
    load_config,
)
from rule0.spec import (
    SpecGuardError,
    build_spec_context_from_validated,
    compute_spec_fingerprint,
    match_module_glob,
    resolve_inside_root,
    validate_spec,
)

ASSETS_RELDIR = ".agents/rule0"
VERSION_RELPATH = ".agents/rule0/VERSION"
MANIFEST_RELPATH = ".agents/rule0/MANIFEST.json"
DEFAULT_LEAF_SPEC_DOC_ADVISE_BYTES = 16384

_LEAF_SPEC_DOC_TARGETS: Tuple[Tuple[str, str], ...] = (
    ("capabilities", "CAP-"),
    ("decisions", "DEC-"),
    ("contracts", "CONTRACT-"),
)


def check_materialized_asset_version_drift(repo_root: Path) -> Optional[str]:
    """Return a clear advisory string when `.agents/rule0/` lags behind installed `rule0.__version__`.

    Returns ``None`` when the repository does not use materialized `.agents/rule0/` assets
    (for example `.rule0/` Git submodule consumers) or when the stamped version matches.
    """
    root = Path(repo_root).resolve()
    version_path = root / VERSION_RELPATH
    manifest_path = root / MANIFEST_RELPATH

    if version_path.is_file():
        try:
            stamped = version_path.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError) as exc:
            warn_msg = (
                f"[Rule0AssetVersionDrift] Failed reading {VERSION_RELPATH} ({exc}); "
                f"installed rule0 is {__version__}. Run 'rule0 sync --repo-root .' to refresh assets."
            )
            return warn_msg
        if not stamped:
            return (
                f"[Rule0AssetVersionDrift] {VERSION_RELPATH} is empty while installed rule0 is "
                f"{__version__}; run 'rule0 sync --repo-root .' to refresh materialized assets."
            )
        if stamped != __version__:
            return (
                f"[Rule0AssetVersionDrift] Materialized assets in {ASSETS_RELDIR}/ are stamped "
                f"{stamped} but installed rule0 is {__version__}; "
                "run 'rule0 sync --repo-root .' to refresh."
            )
        return None

    if manifest_path.is_file():
        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            warn_msg = (
                f"[Rule0AssetVersionDrift] {VERSION_RELPATH} is missing and {MANIFEST_RELPATH} is "
                f"unreadable ({exc}); run 'rule0 sync --repo-root .' to repair materialized assets."
            )
            return warn_msg
        m_ver = data.get("version") if isinstance(data, dict) else None
        if not isinstance(m_ver, str) or m_ver.strip() != __version__:
            return (
                f"[Rule0AssetVersionDrift] {VERSION_RELPATH} is missing and {MANIFEST_RELPATH} "
                f"version ({m_ver!r}) differs from installed rule0 ({__version__!r}); "
                "run 'rule0 sync --repo-root .' to refresh."
            )
    return None


def is_private_helper_module_relpath(rel_posix: str) -> bool:
    """Return True when ``rel_posix`` has a private ``_*`` basename (excluding dunder files like ``__init__.py``)."""
    name = Path(rel_posix.replace("\\", "/")).name
    if not name.startswith("_"):
        return False
    first_stem = name.split(".", 1)[0]
    if first_stem.startswith("__") and first_stem.endswith("__"):
        return False
    return True


def _extract_wildcard_node_globs(raw_text: str, source_label: str) -> Optional[List[Tuple[str, str]]]:
    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        sys.stderr.write(f"WARNING: corrupt {source_label} ({exc}); failing closed on new-module check\n")
        return None
    if not isinstance(payload, dict) or not isinstance(payload.get("nodes"), list):
        return None
    pairs: List[Tuple[str, str]] = []
    for idx, node in enumerate(payload["nodes"]):
        if not isinstance(node, dict):
            continue
        raw_id = node.get("id")
        nid = raw_id.strip() if isinstance(raw_id, str) and raw_id.strip() else f"idx:{idx}"
        globs = node.get("module_globs")
        if not isinstance(globs, list):
            continue
        for pat in globs:
            if isinstance(pat, str) and "*" in pat:
                pairs.append((nid, pat))
    return pairs


def _load_base_and_current_wildcard_globs(
    root: Path,
    graph_rel: str,
    *,
    eff_base: Optional[str],
    staged: bool,
) -> Tuple[Optional[List[Tuple[str, str]]], Optional[List[Tuple[str, str]]]]:
    base_ref_for_show = "HEAD" if staged else eff_base
    if not base_ref_for_show:
        return None, None
    try:
        base_proc = subprocess.run(
            ["git", "-C", str(root), "show", f"{base_ref_for_show}:{graph_rel}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15.0,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        sys.stderr.write(f"WARNING: git show {base_ref_for_show}:{graph_rel} failed ({exc})\n")
        return None, None
    if base_proc.returncode != 0:
        return None, None
    base_pairs = _extract_wildcard_node_globs(base_proc.stdout, f"{base_ref_for_show}:{graph_rel}")
    if not base_pairs:
        return None, None

    if staged:
        try:
            curr_proc = subprocess.run(
                ["git", "-C", str(root), "show", f":{graph_rel}"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=15.0,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            sys.stderr.write(f"WARNING: git show :{graph_rel} failed ({exc})\n")
            return None, None
        if curr_proc.returncode != 0:
            return None, None
        curr_raw = curr_proc.stdout
    else:
        try:
            graph_file = resolve_inside_root(graph_rel, root, field="system_graph", source="diff_spec_touch")
        except SpecGuardError as exc:
            sys.stderr.write(f"WARNING: invalid system_graph path ({exc})\n")
            return None, None
        if not graph_file.is_file():
            return None, None
        try:
            curr_raw = graph_file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            sys.stderr.write(f"WARNING: unreadable {graph_rel} ({exc})\n")
            return None, None

    curr_pairs = _extract_wildcard_node_globs(curr_raw, graph_rel)
    return base_pairs, curr_pairs


def _matches_wildcard_pairs(
    rel_posix: str,
    pairs: Sequence[Tuple[str, str]],
    *,
    unique_ownership: bool,
) -> bool:
    matched_nodes = {nid for nid, pat in pairs if match_module_glob(rel_posix, pat)}
    if unique_ownership:
        return len(matched_nodes) == 1
    return len(matched_nodes) >= 1


def filter_unmapped_new_strict_modules(
    root: Path,
    new_strict_modules: Set[str],
    graph_rel: str,
    *,
    eff_base: Optional[str],
    staged: bool = False,
    unique_ownership: bool = False,
) -> Set[str]:
    """Exempt newly added private ``_*`` helpers already matched by an existing wildcard ``module_globs`` entry."""
    if not any(is_private_helper_module_relpath(rel) for rel in new_strict_modules):
        return set(new_strict_modules)
    base_pairs, curr_pairs = _load_base_and_current_wildcard_globs(
        root, graph_rel, eff_base=eff_base, staged=staged
    )
    if not base_pairs or not curr_pairs:
        return set(new_strict_modules)
    remaining: Set[str] = set()
    for rel in new_strict_modules:
        if (
            is_private_helper_module_relpath(rel)
            and _matches_wildcard_pairs(rel, base_pairs, unique_ownership=unique_ownership)
            and _matches_wildcard_pairs(rel, curr_pairs, unique_ownership=unique_ownership)
        ):
            continue
        remaining.add(rel)
    return remaining


def advise_leaf_spec_doc_bloat(
    repo_root: Path,
    config: Optional[ProjectConfig] = None,
    *,
    threshold_bytes: int = DEFAULT_LEAF_SPEC_DOC_ADVISE_BYTES,
) -> Optional[Dict[str, Any]]:
    """Return a read-only `--advise` recommendation when any `CAP-*`/`DEC-*`/`CONTRACT-*` leaf doc exceeds ``threshold_bytes``."""
    if isinstance(threshold_bytes, bool) or not isinstance(threshold_bytes, int) or threshold_bytes <= 0:
        raise ValueError(f"threshold_bytes must be a positive integer, got {threshold_bytes!r}")

    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    spec_dir = resolve_inside_root(cfg.spec.spec_dir, root, field="spec_dir", source="advise_leaf_spec_doc_bloat")
    if not spec_dir.is_dir():
        return None

    skip_dirs = set(cfg.rule0.skip_dirs)
    bloated_docs: List[Dict[str, Any]] = []
    for subdir_name, prefix in _LEAF_SPEC_DOC_TARGETS:
        layer_dir = spec_dir / subdir_name
        if layer_dir.is_symlink() or not layer_dir.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(layer_dir, followlinks=False):
            cur_dir = Path(dirpath)
            dirnames[:] = sorted(
                d for d in dirnames if d not in skip_dirs and not (cur_dir / d).is_symlink()
            )
            for fname in sorted(filenames):
                if not (fname.startswith(prefix) and fname.endswith(".md")):
                    continue
                fp = cur_dir / fname
                if fp.is_symlink() or not fp.is_file():
                    continue
                resolved_fp = fp.resolve()
                try:
                    rel_posix = resolved_fp.relative_to(root).as_posix()
                except ValueError:
                    continue
                try:
                    size_bytes = int(resolved_fp.stat().st_size)
                except OSError as exc:
                    sys.stderr.write(f"WARNING: failed stat on {rel_posix}: {exc}\n")
                    continue
                if size_bytes > threshold_bytes:
                    bloated_docs.append({"file": rel_posix, "bytes": size_bytes})

    if not bloated_docs:
        return None

    bloated_docs.sort(key=lambda item: str(item["file"]))
    summary = ", ".join(f"{item['file']} ({item['bytes']} bytes)" for item in bloated_docs[:5])
    if len(bloated_docs) > 5:
        summary += f" (+{len(bloated_docs) - 5} more)"
    return {
        "id": "sdid_leaf_doc_bloat",
        "level": 2,
        "reason": f"Spec leaf doc(s) exceed {threshold_bytes} bytes ({summary}).",
        "suggestion": (
            "Keep leaf `CAP-*.md`, `DEC-*.md`, and `CONTRACT-*.md` docs focused by spinning "
            "detailed protocols, schemas, or payload tables into linked `CONTRACT-*` docs or "
            "`*.schema.json` pointers."
        ),
        "threshold_bytes": threshold_bytes,
        "files": bloated_docs,
    }


_CLAUDE_SHELL_TOOL_NAMES: frozenset[str] = frozenset({"bash", "shell", "run_command"})
_TRANSCRIPT_MUTATING_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "write_file",
        "edit_file",
        "write_to_file",
        "replace_file_content",
        "multi_replace_file_content",
        "write",
        "edit",
        "multiedit",
        "multi_edit",
        "notebookedit",
        "notebook_edit",
        "run_command",
        "bash",
        "shell",
        "task",
        "agent",
        "invoke_subagent",
    }
)


def _is_mutating_transcript_tool(raw_name: Any) -> bool:
    norm = str(raw_name or "").strip().lower()
    if not norm:
        return False
    return norm in _TRANSCRIPT_MUTATING_TOOL_NAMES or norm.startswith("mcp__")


def _extract_transcript_tool_names(obj: Mapping[str, Any]) -> List[str]:
    names: List[str] = []
    if obj.get("type") in ("tool_use", "server_tool_use") and isinstance(obj.get("name"), str):
        names.append(obj["name"])

    for container in (obj, obj.get("message") if isinstance(obj.get("message"), Mapping) else None):
        if container is None:
            continue
        tool_calls = container.get("tool_calls") or container.get("toolCalls")
        if isinstance(tool_calls, list):
            for tc in tool_calls:
                if not isinstance(tc, Mapping):
                    continue
                fn = tc.get("function")
                tc_name = tc.get("name") or (fn.get("name") if isinstance(fn, Mapping) else None)
                if isinstance(tc_name, str):
                    names.append(tc_name)
        content = container.get("content")
        if isinstance(content, list):
            for block in content:
                if not isinstance(block, Mapping):
                    continue
                if block.get("type") in ("tool_use", "server_tool_use") and isinstance(block.get("name"), str):
                    names.append(block["name"])
    return names


def transcript_is_read_only(transcript_path: Optional[str]) -> bool:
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
        except json.JSONDecodeError as exc:
            sys.stderr.write(f"WARNING: malformed transcript JSONL line in {p}: {exc}\n")
            return False
        if not isinstance(obj, Mapping):
            return False
        for tc_name in _extract_transcript_tool_names(obj):
            if _is_mutating_transcript_tool(tc_name):
                return False
    return True


def is_claude_hook_payload(payload: Any) -> bool:
    """Return True when `payload` uses Claude Code's snake_case stdin hook schema."""
    return isinstance(payload, Mapping) and "hookEventName" not in payload and "hook_event_name" in payload


def normalize_claude_hook_payload(payload: Mapping[str, Any]) -> Dict[str, Any]:
    """Translate a Claude Code snake_case stdin hook payload into `handle_hook_payload` canonical shape."""
    if not isinstance(payload, Mapping):
        raise ValueError(f"Claude hook payload must be a JSON object, got {type(payload).__name__}")

    raw_event = payload.get("hook_event_name")
    event_name = raw_event.strip() if isinstance(raw_event, str) else ""
    normalized: Dict[str, Any] = {
        "hookEventName": event_name,
        "continuationActive": payload.get("stop_hook_active") is True,
    }

    raw_cwd = payload.get("cwd")
    cwd_str = raw_cwd.strip() if isinstance(raw_cwd, str) else ""
    if cwd_str:
        normalized["cwd"] = cwd_str

    raw_session = payload.get("session_id")
    if isinstance(raw_session, str) and raw_session.strip():
        normalized["conversationId"] = raw_session.strip()

    raw_transcript = payload.get("transcript_path")
    if isinstance(raw_transcript, str) and raw_transcript.strip():
        normalized["transcriptPath"] = raw_transcript.strip()

    raw_tool_name = payload.get("tool_name")
    tool_name = raw_tool_name.strip() if isinstance(raw_tool_name, str) else ""
    tool_input = payload.get("tool_input")
    tool_args: Dict[str, Any] = {}
    if isinstance(tool_input, Mapping):
        if (not tool_name or tool_name.lower() in _CLAUDE_SHELL_TOOL_NAMES) and isinstance(
            tool_input.get("command"), str
        ):
            tool_args["CommandLine"] = tool_input["command"]
        for path_key in ("file_path", "path", "notebook_path"):
            raw_path = tool_input.get(path_key)
            if isinstance(raw_path, str) and raw_path.strip():
                tool_args.setdefault("Path", raw_path.strip())
                tool_args[path_key] = raw_path.strip()
        raw_edits = tool_input.get("edits")
        if isinstance(raw_edits, list):
            edit_paths = [
                str(ed["file_path"]).strip()
                for ed in raw_edits
                if isinstance(ed, Mapping) and isinstance(ed.get("file_path"), str) and str(ed["file_path"]).strip()
            ]
            if edit_paths:
                tool_args.setdefault("Path", edit_paths[0])
                tool_args["TargetFiles"] = edit_paths
        raw_input_cwd = tool_input.get("cwd")
        if isinstance(raw_input_cwd, str) and raw_input_cwd.strip():
            tool_args["Cwd"] = raw_input_cwd.strip()
    if "Cwd" not in tool_args and cwd_str:
        tool_args["Cwd"] = cwd_str
    if tool_name or tool_args:
        normalized["toolCall"] = {"name": tool_name, "args": tool_args}

    return normalized


def format_claude_hook_response(event_name: str, antigravity_result: Mapping[str, Any]) -> Dict[str, Any]:
    """Translate internal `handle_hook_payload` decision dict into Claude Code's stdout hook JSON schema."""
    if not isinstance(antigravity_result, Mapping):
        raise ValueError(f"Hook result must be a mapping, got {type(antigravity_result).__name__}")

    clean_event = event_name.strip()
    decision = str(antigravity_result.get("decision") or "").strip()

    if clean_event == "PreToolUse":
        if decision == "deny":
            reason = (
                str(antigravity_result.get("reason") or "").strip()
                or "[Rule 0 Guard] Command denied by Rule 0 PreToolUse gate."
            )
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason,
                }
            }
        if decision in ("", "allow"):
            return {}
        raise ValueError(f"Unexpected PreToolUse hook decision: {decision!r}")

    if clean_event == "Stop":
        if decision == "continue":
            reason = (
                str(antigravity_result.get("reason") or "").strip()
                or "[Rule 0 Guard] Fix Rule 0 violations before ending turn."
            )
            return {
                "decision": "block",
                "reason": reason,
            }
        if decision in ("", "stop"):
            return {}
        raise ValueError(f"Unexpected Stop hook decision: {decision!r}")

    return {}


def _resolve_worktree_git_dir(repo_root: Path) -> Optional[Path]:
    """Resolve worktree-local gitdir (for per-worktree diff stamps and turn baselines)."""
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


def resolve_stamp_paths(repo_root: Path, artifact_dir: Optional[str]) -> List[Path]:
    """Resolve diff-audit stamp file location(s) for ``repo_root`` and optional ``artifact_dir``."""
    paths: List[Path] = []
    if artifact_dir and str(artifact_dir).strip():
        base = Path(str(artifact_dir).strip())
        base.mkdir(parents=True, exist_ok=True)
        paths.append(base / "rule0_audited_diff.sha256")
    git_dir = _resolve_worktree_git_dir(repo_root)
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
    git_dir = _resolve_worktree_git_dir(repo_root)
    if git_dir is not None:
        return git_dir / "rule0_turn_baseline.json"
    return Path(repo_root) / ".rule0_turn_baseline.json"


def save_turn_baseline(
    repo_root: Path,
    artifact_dir: Optional[str],
    conversation_id: str,
    diff_sha: str,
) -> None:
    """Persist pre-turn diff SHA-256 baseline for ``conversation_id``."""
    path = _resolve_baseline_state_path(repo_root, artifact_dir)
    key = conversation_id or "default"
    doc: Dict[str, Any] = {}
    if path.is_file():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                doc = loaded
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            sys.stderr.write(f"WARNING: resetting corrupt turn baseline {path}: {exc}\n")
    doc[key] = {"diff_sha": diff_sha}
    try:
        tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}")
        tmp.write_text(json.dumps(doc, separators=(",", ":")), encoding="utf-8")
        os.replace(tmp, path)
    except OSError as exc:
        sys.stderr.write(f"WARNING: failed saving turn baseline {path}: {exc}\n")


def load_turn_baseline(
    repo_root: Path,
    artifact_dir: Optional[str],
    conversation_id: str,
) -> Optional[str]:
    """Load pre-turn diff SHA-256 baseline for ``conversation_id`` if present."""
    path = _resolve_baseline_state_path(repo_root, artifact_dir)
    if not path.is_file():
        return None
    key = conversation_id or "default"
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"WARNING: ignoring unreadable/corrupt turn baseline {path}: {exc}\n")
        return None
    entry = doc.get(key) if isinstance(doc, dict) else None
    if isinstance(entry, dict) and isinstance(entry.get("diff_sha"), str):
        return entry["diff_sha"]
    return None


_PRE_EDIT_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "edit_file",
        "write_file",
        "write_to_file",
        "replace_file_content",
        "multi_replace_file_content",
        "edit",
        "write",
        "multiedit",
        "multi_edit",
        "notebookedit",
        "notebook_edit",
    }
)
_PRE_EDIT_PATH_ARG_KEYS: Tuple[str, ...] = (
    "Path",
    "path",
    "TargetFile",
    "target_file",
    "TargetFilePath",
    "file_path",
    "notebook_path",
)


def is_pre_edit_context_enforced(config: ProjectConfig) -> bool:
    """Return True when `PreToolUse` `--context-for` enforcement is active for `config`."""
    explicit = config.spec.enforce_pre_edit_context
    if explicit is not None:
        return bool(explicit)
    return config.spec.workflow_mode == "spec_first"


def _is_symlink_or_junction_path(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return bool(getattr(st, "st_file_attributes", 0) & 0x0400)


def _resolve_common_git_dir_fs(repo_root: Path) -> Optional[Path]:
    root = Path(repo_root).resolve()
    git_dir = _resolve_worktree_git_dir(root)
    if git_dir is None:
        return None
    commondir_file = git_dir / "commondir"
    if commondir_file.is_file() and not _is_symlink_or_junction_path(commondir_file):
        try:
            raw_common = commondir_file.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            raw_common = ""
        if raw_common:
            cand = Path(raw_common)
            resolved = cand.resolve() if cand.is_absolute() else (git_dir / cand).resolve()
            if resolved.is_dir():
                return resolved
    return git_dir


def _resolve_session_context_receipt_path(
    repo_root: Path,
    artifact_dir: Optional[str],
    conversation_id: str,
) -> Path:
    digest = hashlib.sha256((str(conversation_id or "").strip() or "default").encode("utf-8", errors="surrogatepass")).hexdigest()[:16]
    if isinstance(artifact_dir, str) and artifact_dir.strip():
        raw_base = Path(artifact_dir.strip())
        if _is_symlink_or_junction_path(raw_base):
            raise ValueError(f"Refusing symlinked artifactDirectoryPath: {raw_base}")
        base_dir = raw_base.resolve()
        scratch_raw = base_dir / "scratch"
        if _is_symlink_or_junction_path(scratch_raw):
            raise ValueError(f"Refusing symlinked scratch directory: {scratch_raw}")
        scratch_raw.mkdir(parents=True, exist_ok=True)
        scratch_dir = scratch_raw.resolve()
        if not scratch_dir.is_relative_to(base_dir):
            raise ValueError(f"Receipt scratch directory escaped artifactDirectoryPath: {scratch_dir}")
        target = scratch_dir / "rule0_context_receipts.json"
        if _is_symlink_or_junction_path(target):
            raise ValueError(f"Refusing symlinked context receipt file: {target}")
        return target

    common_git = _resolve_common_git_dir_fs(repo_root)
    if common_git is not None:
        target = common_git / f"rule0_context_receipts_{digest}.json"
        if _is_symlink_or_junction_path(target):
            raise ValueError(f"Refusing symlinked context receipt file: {target}")
        return target

    target = Path(repo_root).resolve() / f".rule0_context_receipts_{digest}.json"
    if _is_symlink_or_junction_path(target):
        raise ValueError(f"Refusing symlinked context receipt file: {target}")
    return target


def _load_receipt_paths(receipt_path: Path, expected_fingerprint: str) -> Dict[str, str]:
    if not receipt_path.is_file() or _is_symlink_or_junction_path(receipt_path):
        return {}
    try:
        doc = json.loads(receipt_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"WARNING: ignoring corrupt context receipt {receipt_path}: {exc}\n")
        return {}
    if not isinstance(doc, Mapping) or doc.get("spec_fingerprint") != expected_fingerprint:
        return {}
    raw_paths = doc.get("paths")
    if not isinstance(raw_paths, Mapping):
        return {}
    return {
        str(k).strip().replace("\\", "/"): str(v)
        for k, v in raw_paths.items()
        if isinstance(k, str) and k.strip() and isinstance(v, str)
    }


def _save_receipt_paths(receipt_path: Path, fingerprint: str, paths_map: Mapping[str, str]) -> None:
    doc = {
        "schema_version": 1,
        "spec_fingerprint": fingerprint,
        "paths": dict(paths_map),
    }
    try:
        receipt_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = receipt_path.with_name(f"{receipt_path.name}.tmp.{os.getpid()}")
        tmp.write_text(json.dumps(doc, separators=(",", ":"), allow_nan=False), encoding="utf-8")
        os.replace(tmp, receipt_path)
    except OSError as exc:
        sys.stderr.write(f"WARNING: failed saving context receipt {receipt_path}: {exc}\n")


def _normalize_repo_target_rel(raw_target: str, base_dir: Path, root_res: Path) -> Optional[str]:
    cleaned = str(raw_target or "").strip().strip("`'\"")
    if not cleaned or "\x00" in cleaned:
        return None
    cand = Path(cleaned)
    try:
        if cand.is_absolute() or (len(cleaned) >= 2 and cleaned[1] == ":"):
            resolved = cand.resolve()
        else:
            resolved = (base_dir / cand).resolve()
        rel = resolved.relative_to(root_res).as_posix()
    except (OSError, ValueError):
        return None
    return rel


def _is_under_any_dir(rel_posix: str, prefixes: Sequence[str]) -> bool:
    for raw in prefixes:
        pref = str(raw or "").strip().replace("\\", "/").lstrip("./").rstrip("/")
        if not pref:
            continue
        if pref == "." or rel_posix == pref or rel_posix.startswith(pref + "/"):
            return True
    return False


def _load_system_graph_node_globs(
    root_res: Path,
    spec_rel: str,
) -> Optional[Tuple[List[Tuple[str, Tuple[str, ...]]], Optional[str]]]:
    graph_rel = f"{spec_rel}/architecture/system_graph.json"
    try:
        graph_file = resolve_inside_root(graph_rel, root_res, field="system_graph", source="PreEditContextGate")
    except SpecGuardError as exc:
        return None, str(exc)
    if not graph_file.is_file():
        return None, f"Missing {graph_rel}"
    try:
        payload = json.loads(graph_file.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        err_msg = f"Failed parsing {graph_rel}: {exc}"
        return None, err_msg
    if not isinstance(payload, Mapping) or not isinstance(payload.get("nodes"), list):
        return None, f"Invalid {graph_rel}: expected object with 'nodes' list"
    out: List[Tuple[str, Tuple[str, ...]]] = []
    for node in payload["nodes"]:
        if not isinstance(node, Mapping):
            continue
        nid = str(node.get("id") or "").strip()
        globs = tuple(str(g).strip() for g in (node.get("module_globs") or ()) if isinstance(g, str) and str(g).strip())
        if nid and globs:
            out.append((nid, globs))
    return out, None


def _is_target_in_pre_edit_scope(
    rel_posix: str,
    *,
    config: ProjectConfig,
    spec_rel: str,
    hazards_rel: str,
    pending_rel: str,
    node_globs: Sequence[Tuple[str, Tuple[str, ...]]],
) -> Tuple[bool, bool]:
    """Return ``(in_scope, matches_node_glob)`` excluding tests, docs, `spec/`, and ignored globs."""
    skip_dirs = set(config.rule0.skip_dirs)
    if any(part in skip_dirs for part in Path(rel_posix).parts):
        return False, False
    test_dirs = tuple(str(d).strip() for d in getattr(config.test_audit, "test_dirs", ("tests",)) if str(d).strip())
    if _is_under_any_dir(rel_posix, (spec_rel, hazards_rel, pending_rel, *test_dirs)):
        return False, False
    base_name = Path(rel_posix).name
    if base_name.startswith("test_") and base_name.endswith(".py"):
        return False, False
    raw_ignores = getattr(config.spec, "module_coverage_ignore_globs", DEFAULT_MODULE_COVERAGE_IGNORE_GLOBS) or ()
    if any(match_module_glob(rel_posix, str(pat).strip()) for pat in raw_ignores if str(pat).strip()):
        return False, False

    raw_exts = getattr(config.spec, "source_extensions", DEFAULT_SPEC_SOURCE_EXTENSIONS) or DEFAULT_SPEC_SOURCE_EXTENSIONS
    source_exts = {str(ext).strip().lower() for ext in raw_exts if str(ext).strip()}
    suffix = Path(rel_posix).suffix.lower()
    if suffix == ".md" and ".md" not in source_exts:
        return False, False

    matched_glob = any(
        match_module_glob(rel_posix, pat)
        for _nid, globs in node_globs
        for pat in globs
    )
    if matched_glob:
        return True, True

    strict_dirs = tuple(str(d).strip() for d in getattr(config.rule0, "strict_src_dirs", ()) if str(d).strip())
    if _is_under_any_dir(rel_posix, strict_dirs) and (not suffix or suffix in source_exts):
        return True, False
    return False, False


def _format_pre_edit_context_summary(ctx: Mapping[str, Any]) -> str:
    lines: List[str] = []
    nodes = [str(n.get("id") or "") for n in (ctx.get("nodes") or ()) if isinstance(n, Mapping) and n.get("id")]
    if nodes:
        lines.append(f"- Nodes: {', '.join(nodes)}")
    neighbors = ctx.get("neighbors") or {}
    fdeps = [
        str(d.get("id") or "")
        for d in (neighbors.get("forbidden_deps") or ())
        if isinstance(d, Mapping) and d.get("id")
    ]
    if fdeps:
        lines.append(f"- Forbidden Deps (Do Not Import): {', '.join(fdeps)}")
    caps = [str(c.get("id") or "") for c in (ctx.get("capabilities") or ()) if isinstance(c, Mapping) and c.get("id")]
    if caps:
        lines.append(f"- Capabilities: {', '.join(caps)}")
    decs = [d for d in (ctx.get("decisions") or ()) if isinstance(d, Mapping) and d.get("id")]
    if decs:
        lines.append(f"- Decisions: {', '.join(str(d['id']) for d in decs)}")
    contracts = [str(c) for c in (ctx.get("contracts") or ()) if str(c).strip()]
    if contracts:
        lines.append(f"- Contracts: {', '.join(contracts)}")
    hazards = [h for h in (ctx.get("hazards") or ()) if isinstance(h, Mapping) and h.get("id")]
    if hazards:
        lines.append(f"- Hazards: {', '.join(str(h['id']) for h in hazards)}")
    antis = [a for a in (ctx.get("anti_specs") or ()) if isinstance(a, Mapping)]
    if antis:
        lines.append("- Anti-Specs:")
        for a in antis[:6]:
            lines.append(f"  - {a.get('decision_id')}: {a.get('anti_spec')}")
        if len(antis) > 6:
            lines.append(f"  - ... (+{len(antis) - 6} more)")
    triggers: List[Tuple[str, str]] = []
    for d in decs:
        if str(d.get("status") or "") in ("superseded", "rejected"):
            continue
        for t in d.get("reopen_triggers") or ():
            if str(t).strip():
                triggers.append((str(d["id"]), str(t).strip()))
    for h in hazards:
        for t in h.get("reopen_triggers") or ():
            if str(t).strip():
                triggers.append((str(h["id"]), str(t).strip()))
    if triggers:
        lines.append("- Reopen Triggers:")
        for sid, trig in triggers[:6]:
            lines.append(f"  - {sid}: {trig}")
        if len(triggers) > 6:
            lines.append(f"  - ... (+{len(triggers) - 6} more)")
    pend = [p for p in (ctx.get("pending_decisions") or ()) if isinstance(p, Mapping)]
    if pend:
        lines.append(f"- Pending Decisions: {', '.join(str(p.get('decision_id') or '') for p in pend)}")
    return "\n".join(lines)


def evaluate_pre_edit_context_gate(
    payload: Mapping[str, Any],
    *,
    repo_root: Path,
    hook_root: Path,
    config: ProjectConfig,
    cmd_worktree: Path,
) -> Optional[str]:
    """Enforce session-cached `--context-for` surfacing before file edits or issue-create commands."""
    if not is_pre_edit_context_enforced(config):
        return None

    tool_call = payload.get("toolCall") if isinstance(payload.get("toolCall"), Mapping) else {}
    tool_name = str(tool_call.get("name") or "").strip()
    args = tool_call.get("args") if isinstance(tool_call.get("args"), Mapping) else {}
    cand_root = Path(hook_root).resolve()
    fallback_root = Path(repo_root).resolve()
    if (cand_root / ".git").exists() or (cand_root / ".agents" / "rule0.json").is_file() or (cand_root / ".rule0.json").is_file():
        root_res = cand_root
    else:
        root_res = fallback_root
    base_dir = Path(cmd_worktree).resolve() if cmd_worktree else root_res

    raw_targets: List[str] = []
    if tool_name.lower() in _PRE_EDIT_TOOL_NAMES:
        for key in _PRE_EDIT_PATH_ARG_KEYS:
            val = args.get(key)
            if isinstance(val, str) and val.strip() and val.strip() not in raw_targets:
                raw_targets.append(val.strip())
                break
        extra_paths = args.get("TargetFiles")
        if isinstance(extra_paths, list):
            for ep in extra_paths:
                if isinstance(ep, str) and ep.strip() and ep.strip() not in raw_targets:
                    raw_targets.append(ep.strip())
    else:
        cmd_line = str(args.get("CommandLine") or args.get("commandLine") or "")
        if cmd_line.strip() and (not tool_name or tool_name.lower() in _CLAUDE_SHELL_TOOL_NAMES):
            raw_targets.extend(
                extract_issue_create_targets(cmd_line, base_dir, config=config, source_root=root_res)
            )

    if not raw_targets:
        return None

    rel_targets: List[str] = []
    for raw_t in raw_targets:
        rel = _normalize_repo_target_rel(raw_t, base_dir, root_res)
        if rel and rel not in rel_targets:
            rel_targets.append(rel)
    if not rel_targets:
        return None

    spec_dir_val = str(getattr(config.spec, "spec_dir", "spec") or "spec")
    try:
        spec_path = resolve_inside_root(spec_dir_val, root_res, field="spec_dir", source="PreEditContextGate")
        spec_rel = spec_path.relative_to(root_res).as_posix()
        haz_val = getattr(config.spec, "hazards_dir", None)
        hazards_rel = (
            resolve_inside_root(haz_val, root_res, field="hazards_dir", source="PreEditContextGate")
            .relative_to(root_res)
            .as_posix()
            if haz_val
            else f"{spec_rel}/hazards"
        )
        pend_val = str(getattr(config.spec, "pending_dir", f"{spec_rel}/pending") or f"{spec_rel}/pending")
        pending_rel = resolve_inside_root(pend_val, root_res, field="pending_dir", source="PreEditContextGate").relative_to(root_res).as_posix()
    except SpecGuardError as exc:
        return f"[SpecPreEditContext] Invalid spec configuration: {exc}"

    graph_loaded = _load_system_graph_node_globs(root_res, spec_rel)
    node_globs, graph_err = graph_loaded if graph_loaded is not None else ([], "Invalid system_graph.json")
    if graph_err is not None or node_globs is None:
        in_scope_missing = [
            rel
            for rel in rel_targets
            if _is_target_in_pre_edit_scope(
                rel,
                config=config,
                spec_rel=spec_rel,
                hazards_rel=hazards_rel,
                pending_rel=pending_rel,
                node_globs=(),
            )[0]
        ]
        if in_scope_missing:
            return f"[SpecUnmappedTarget] {graph_err}; cannot resolve SDID context for {in_scope_missing}."
        return None

    scoped_targets: List[Tuple[str, bool]] = []
    for rel in rel_targets:
        in_scope, matched_glob = _is_target_in_pre_edit_scope(
            rel,
            config=config,
            spec_rel=spec_rel,
            hazards_rel=hazards_rel,
            pending_rel=pending_rel,
            node_globs=node_globs,
        )
        if in_scope:
            scoped_targets.append((rel, matched_glob))
    if not scoped_targets:
        return None

    conv_id = str(payload.get("conversationId") or "").strip()
    artifact_dir = payload.get("artifactDirectoryPath")
    try:
        receipt_path = _resolve_session_context_receipt_path(root_res, artifact_dir if isinstance(artifact_dir, str) else None, conv_id)
    except ValueError as exc:
        return f"[SpecPreEditContext] {exc}"

    fingerprint = compute_spec_fingerprint(root_res, spec_dir=spec_rel, hazards_dir=getattr(config.spec, "hazards_dir", None))
    session_receipts = _load_receipt_paths(receipt_path, fingerprint)
    cli_receipts: Dict[str, str] = {}
    common_git = _resolve_common_git_dir_fs(root_res)
    if common_git is not None:
        cli_receipts = _load_receipt_paths(common_git / "rule0_context_receipts_cli.json", fingerprint)

    uncached: List[Tuple[str, bool]] = [
        (rel, matched_glob)
        for rel, matched_glob in scoped_targets
        if session_receipts.get(rel) != fingerprint and cli_receipts.get(rel) != fingerprint
    ]
    if not uncached:
        return None

    unmapped = [rel for rel, matched_glob in uncached if not matched_glob]
    if unmapped:
        return (
            f"[SpecUnmappedTarget] Target(s) {', '.join(unmapped)} match 0 nodes in "
            f"{spec_rel}/architecture/system_graph.json. Map each production module in system_graph.json "
            "(and land its Stage-1 spec in spec_first mode) before editing."
        )

    mapped = [rel for rel, _matched_glob in uncached]
    validated = validate_spec(
        root_res,
        spec_dir=spec_rel,
        hazards_dir=getattr(config.spec, "hazards_dir", None),
        config=config,
    )
    if not validated.get("ok"):
        errs = "; ".join(str(e) for e in (validated.get("errors") or ())[:5])
        return f"[SpecPreEditContext] Spec validation failed before loading context for {', '.join(mapped)}: {errs}"

    ctx = build_spec_context_from_validated(root_res, mapped, validated, include_bodies=False)
    if not ctx.get("ok"):
        errs = "; ".join(str(e) for e in (ctx.get("errors") or ())[:5])
        return f"[SpecUnmappedTarget] Context lookup failed for {', '.join(mapped)}: {errs}"

    for rel in mapped:
        session_receipts[rel] = fingerprint
    _save_receipt_paths(receipt_path, fingerprint, session_receipts)

    summary = _format_pre_edit_context_summary(ctx)
    return (
        f"[SpecPreEditContext] Loaded SDID context for {', '.join(mapped)} "
        f"(session receipt recorded; review invariants and retry):\n{summary}"
    )

