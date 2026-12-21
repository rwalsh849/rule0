"""Materialized asset drift, wildcard private-module diff, `--advise` leaf-doc bloat, and Claude Code hook protocol helpers."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from rule0 import __version__
from rule0.config import ProjectConfig, load_config
from rule0.spec import SpecGuardError, match_module_glob, resolve_inside_root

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
