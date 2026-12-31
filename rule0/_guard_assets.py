"""Materialized asset drift, turn-baseline persistence, and Claude Code hook protocol helpers."""

from __future__ import annotations

import json
import os
from pathlib import Path, PurePosixPath
import re
import sys
import tomllib
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from rule0 import __version__
from rule0.config import ProjectConfig

ASSETS_RELDIR = ".agents/rule0"
VERSION_RELPATH = ".agents/rule0/VERSION"
MANIFEST_RELPATH = ".agents/rule0/MANIFEST.json"
ANTIGRAVITY_RULE_RELPATH = ".agents/rules/rule0.md"
ANTIGRAVITY_HOOKS_RELPATH = ".agents/hooks.json"
ANTIGRAVITY_SKILLS_RELPATH = ".agents/skills.json"
ANTIGRAVITY_RULE0_SKILLS_PATH = ".agents/rule0/skills"


def normalize_skills_json_path(raw_path: str) -> str:
    """Normalize a `.agents/skills.json` entry path for deduplication and matching."""
    cleaned = raw_path.strip().replace("\\", "/")
    if not cleaned:
        return ""
    if cleaned == "/":
        return "/"
    return PurePosixPath(cleaned).as_posix()


def _reject_nonfinite_json_constant(token: str) -> Any:
    raise json.JSONDecodeError(f"Invalid non-finite JSON constant: {token!r}", token, 0)


def parse_and_validate_antigravity_skills_json(
    skills_path: Path,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Read and validate `.agents/skills.json` fail-closed; returns `({}, None)` if absent."""
    if skills_path.is_symlink():
        return (
            None,
            f"Failed reading {ANTIGRAVITY_SKILLS_RELPATH}: refusing symlink; "
            "use a regular file with 'inherits' for shared skills configs.",
        )
    if not skills_path.exists():
        return {}, None
    try:
        raw_text = skills_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        err_msg = f"Failed reading {ANTIGRAVITY_SKILLS_RELPATH}: {exc}"
        return None, err_msg
    try:
        data = json.loads(raw_text, parse_constant=_reject_nonfinite_json_constant)
    except json.JSONDecodeError as exc:
        err_msg = f"Invalid JSON in {ANTIGRAVITY_SKILLS_RELPATH}: {exc}"
        return None, err_msg
    if not isinstance(data, dict):
        return None, f"{ANTIGRAVITY_SKILLS_RELPATH} must contain a JSON object."
    for field_name in ("entries", "inherits"):
        if field_name not in data:
            continue
        raw_list = data[field_name]
        if not isinstance(raw_list, list):
            return None, f"{ANTIGRAVITY_SKILLS_RELPATH} field '{field_name}' must be a JSON array."
        for idx, item in enumerate(raw_list):
            if not isinstance(item, dict):
                return (
                    None,
                    f"{ANTIGRAVITY_SKILLS_RELPATH} field '{field_name}[{idx}]' must be a JSON object.",
                )
            item_path = item.get("path")
            if not isinstance(item_path, str) or not item_path.strip():
                return (
                    None,
                    f"{ANTIGRAVITY_SKILLS_RELPATH} field '{field_name}[{idx}].path' must be a non-empty string.",
                )
            for opt_key in ("include_only", "exclude"):
                if opt_key not in item:
                    continue
                opt_val = item[opt_key]
                if not isinstance(opt_val, list) or any(not isinstance(v, str) for v in opt_val):
                    return (
                        None,
                        f"{ANTIGRAVITY_SKILLS_RELPATH} field '{field_name}[{idx}].{opt_key}' must be an array of strings.",
                    )
    return data, None


def _manifest_declares_antigravity(manifest_path: Path) -> bool:
    if not manifest_path.is_file():
        return False
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"WARNING: ignoring unreadable/corrupt {MANIFEST_RELPATH}: {exc}\n")
        return False
    if not isinstance(raw, dict):
        return False
    harnesses = raw.get("harnesses")
    return isinstance(harnesses, list) and "antigravity" in harnesses


def audit_antigravity_skills_json(
    repo_root: Path,
    *,
    required_paths: Sequence[str] = (ANTIGRAVITY_RULE0_SKILLS_PATH,),
) -> List[str]:
    """Fail closed when an Antigravity-enabled repo with materialized skills lacks valid `.agents/skills.json` wiring."""
    root = Path(repo_root).resolve()
    skills_dir = root / ANTIGRAVITY_RULE0_SKILLS_PATH
    if not skills_dir.is_dir():
        return []

    skills_path = root / ANTIGRAVITY_SKILLS_RELPATH
    manifest_path = root / MANIFEST_RELPATH
    manifest_has_antigravity = _manifest_declares_antigravity(manifest_path)
    antigravity_enabled = (
        manifest_has_antigravity
        or (root / ANTIGRAVITY_RULE_RELPATH).exists()
        or (root / ANTIGRAVITY_RULE_RELPATH).is_symlink()
        or (root / ANTIGRAVITY_HOOKS_RELPATH).exists()
        or (root / ANTIGRAVITY_HOOKS_RELPATH).is_symlink()
        or skills_path.exists()
        or skills_path.is_symlink()
    )
    if not antigravity_enabled:
        return []

    if manifest_has_antigravity:
        sync_cmd = "rule0 sync --repo-root ."
    elif manifest_path.is_file():
        sync_cmd = "rule0 sync --repo-root . --harness antigravity"
    else:
        sync_cmd = "rule0 sync --repo-root . --level 2 --harness antigravity"

    if not skills_path.exists() and not skills_path.is_symlink():
        return [
            f"[AntigravitySkillsConfig] Missing {ANTIGRAVITY_SKILLS_RELPATH} while Antigravity harness "
            f"and {ANTIGRAVITY_RULE0_SKILLS_PATH}/ are present; run '{sync_cmd}' to register "
            f"materialized Rule 0 skills."
        ]

    data, err = parse_and_validate_antigravity_skills_json(skills_path)
    if err is not None or data is None:
        return [
            f"[AntigravitySkillsConfig] {err} Fix {ANTIGRAVITY_SKILLS_RELPATH} "
            f"(then re-run '{sync_cmd}' if needed)."
        ]

    entries = data.get("entries", [])
    present_norm = {
        normalize_skills_json_path(entry["path"])
        for entry in entries
        if isinstance(entry, dict) and isinstance(entry.get("path"), str)
    }
    violations: List[str] = []
    for raw_req in required_paths:
        norm_req = normalize_skills_json_path(raw_req)
        if norm_req and norm_req not in present_norm:
            violations.append(
                f"[AntigravitySkillsConfig] {ANTIGRAVITY_SKILLS_RELPATH} is missing an 'entries' path for "
                f"'{norm_req}'; run '{sync_cmd}' to register materialized Rule 0 skills."
            )
    return violations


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


_CLAUDE_SHELL_TOOL_NAMES: frozenset[str] = frozenset({"bash", "shell", "run_command"})
READ_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "read",
        "read_file",
        "view_file",
        "grep",
        "grep_search",
        "glob",
        "find_by_name",
        "list_dir",
        "view_file_outline",
        "view_code_item",
    }
)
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
        for pat_key in ("pattern", "glob", "query"):
            raw_pat = tool_input.get(pat_key)
            if isinstance(raw_pat, str) and raw_pat.strip():
                tool_args[pat_key] = raw_pat.strip()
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
            raw_ctx = antigravity_result.get("additionalContext")
            if isinstance(raw_ctx, str) and raw_ctx.strip():
                return {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "allow",
                        "additionalContext": raw_ctx.strip(),
                    }
                }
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


def is_pre_edit_context_enforced(config: ProjectConfig, *, repo_root: Optional[Path] = None) -> bool:
    """Return True when `PreToolUse` `--context-for` enforcement is active for `config`.

    Defaults to active when `spec.workflow_mode == 'spec_first'` or when `repo_root` contains
    a repo-confined SDID `architecture/system_graph.json`, unless `spec.enforce_pre_edit_context`
    is set explicitly (`True`/`False`).
    """
    explicit = config.spec.enforce_pre_edit_context
    if explicit is not None:
        return bool(explicit)
    if config.spec.workflow_mode == "spec_first":
        return True
    if repo_root is not None:
        spec_rel = str(getattr(config.spec, "spec_dir", "spec") or "spec").strip() or "spec"
        spec_rel_path = Path(spec_rel)
        if spec_rel_path.is_absolute() or ".." in spec_rel_path.parts:
            return False
        root_res = Path(repo_root).resolve()
        spec_cand = root_res / spec_rel_path
        graph_cand = spec_cand / "architecture" / "system_graph.json"
        if spec_cand.is_symlink() or (spec_cand / "architecture").is_symlink() or graph_cand.is_symlink():
            return False
        try:
            graph_res = graph_cand.resolve()
        except OSError:
            return False
        if graph_res.is_relative_to(root_res) and graph_res.is_file():
            return True
    return False


_WORKFLOW_VERSION_EXEMPT_MARKER = "rule0-version-exempt"
_TRACKED_WORKFLOW_PACKAGES: frozenset[str] = frozenset({"rule0", "rule0-poweruser"})
_EXACT_PEP508_PIN_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*==\s*(\d+\.\d+\.\d+)\s*$"
)
_POETRY_EXACT_PIN_RE = re.compile(r"^\s*==\s*(\d+\.\d+\.\d+)\s*$")
_SHA_PIN_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
_YAML_REF_KEY_RE = re.compile(r"^(\s*)(rule0_ref|poweruser_ref)\s*:\s*(.*)$")
_YAML_DEFAULT_LINE_RE = re.compile(r"^\s*default\s*:\s*(.*)$")
_YAML_ENV_REF_RE = re.compile(r"^\s*(?:DEFAULT_)?(RULE0_REF|POWERUSER_REF)\s*:\s*(.*)$")
_EXPR_REF_FALLBACK_RE = re.compile(
    r"\$\{\{\s*inputs\.(rule0_ref|poweruser_ref)\s*\|\|\s*(['\"])([^'\"]+)\2\s*\}\}"
)
_YAML_USES_LINE_RE = re.compile(r"^\s*(?:-\s*)?uses\s*:\s*(.*)$")
_RULE0_USES_TARGET_RE = re.compile(
    r"^rwalsh849/(rule0-poweruser|rule0)(?:/[^@\s]+)?@([^\s#]+)$"
)
_SHELL_REF_FALLBACK_RE = re.compile(
    r"\$\{(?:DEFAULT_)?(RULE0_REF|POWERUSER_REF):-?([^}\r\n]+)\}"
)


def _normalize_pkg_name(raw_name: str) -> str:
    return re.sub(r"[-_.]+", "-", raw_name.strip()).lower()


def _record_pep508_pin(raw_item: Any, found: Dict[str, Set[str]]) -> None:
    if not isinstance(raw_item, str):
        return
    spec = raw_item.split(";", 1)[0].strip()
    if "@" in spec:
        return
    m = _EXACT_PEP508_PIN_RE.match(spec)
    if not m:
        return
    pkg = _normalize_pkg_name(m.group(1))
    if pkg in _TRACKED_WORKFLOW_PACKAGES:
        found.setdefault(pkg, set()).add(m.group(2))


def _record_poetry_deps(mapping: Any, found: Dict[str, Set[str]]) -> None:
    if not isinstance(mapping, Mapping):
        return
    for raw_pkg, raw_spec in mapping.items():
        if not isinstance(raw_pkg, str):
            continue
        pkg = _normalize_pkg_name(raw_pkg)
        if pkg not in _TRACKED_WORKFLOW_PACKAGES:
            continue
        ver_str: Optional[str] = None
        if isinstance(raw_spec, str):
            ver_str = raw_spec
        elif isinstance(raw_spec, Mapping) and isinstance(raw_spec.get("version"), str):
            ver_str = raw_spec["version"]
        if ver_str is None:
            continue
        m = _POETRY_EXACT_PIN_RE.match(ver_str)
        if m:
            found.setdefault(pkg, set()).add(m.group(1))


def _extract_pyproject_exact_pins(
    pyproject_path: Path,
) -> Tuple[Dict[str, str], List[Dict[str, Any]]]:
    """Extract exact `rule0==X.Y.Z` / `rule0-poweruser==X.Y.Z` pins from `pyproject.toml`."""
    if pyproject_path.is_symlink() or not pyproject_path.is_file():
        return {}, []
    try:
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        return {}, [
            {
                "file": "pyproject.toml",
                "line": 1,
                "package": "rule0",
                "kind": "pyproject_parse_error",
                "expected_version": "",
                "expected_ref": "",
                "actual_ref": "",
                "message": f"[WorkflowVersionPinDrift] Failed parsing pyproject.toml: {exc}",
            }
        ]
    if not isinstance(data, Mapping):
        return {}, []

    found: Dict[str, Set[str]] = {}
    project = data.get("project")
    if isinstance(project, Mapping):
        deps = project.get("dependencies")
        if isinstance(deps, list):
            for item in deps:
                _record_pep508_pin(item, found)
        opt_deps = project.get("optional-dependencies")
        if isinstance(opt_deps, Mapping):
            for items in opt_deps.values():
                if isinstance(items, list):
                    for item in items:
                        _record_pep508_pin(item, found)

    dep_groups = data.get("dependency-groups")
    if isinstance(dep_groups, Mapping):
        for items in dep_groups.values():
            if isinstance(items, list):
                for item in items:
                    _record_pep508_pin(item, found)

    tool = data.get("tool")
    poetry = tool.get("poetry") if isinstance(tool, Mapping) else None
    if isinstance(poetry, Mapping):
        _record_poetry_deps(poetry.get("dependencies"), found)
        _record_poetry_deps(poetry.get("dev-dependencies"), found)
        groups = poetry.get("group")
        if isinstance(groups, Mapping):
            for grp in groups.values():
                if isinstance(grp, Mapping):
                    _record_poetry_deps(grp.get("dependencies"), found)

    pins: Dict[str, str] = {}
    drifts: List[Dict[str, Any]] = []
    for pkg, versions in sorted(found.items()):
        if len(versions) == 1:
            pins[pkg] = next(iter(versions))
        elif len(versions) > 1:
            sorted_vers = sorted(versions)
            drifts.append(
                {
                    "file": "pyproject.toml",
                    "line": 1,
                    "package": pkg,
                    "kind": "pyproject_conflicting_pins",
                    "expected_version": sorted_vers[-1],
                    "expected_ref": f"v{sorted_vers[-1]}",
                    "actual_ref": ", ".join(sorted_vers),
                    "message": (
                        f"[WorkflowVersionPinDrift] pyproject.toml declares conflicting exact pins for "
                        f"{pkg}: {sorted_vers}"
                    ),
                }
            )
    return pins, drifts


def _strip_yaml_inline_comment(raw_rhs: str) -> str:
    s = raw_rhs.strip()
    if not s:
        return ""
    if s[0] in ("'", '"'):
        quote = s[0]
        i = 1
        while i < len(s):
            ch = s[i]
            if ch == "\\" and quote == '"' and i + 1 < len(s):
                i += 2
                continue
            if ch == quote:
                return s[: i + 1]
            i += 1
        return s
    for idx, ch in enumerate(s):
        if ch == "#" and (idx == 0 or s[idx - 1].isspace()):
            return s[:idx].strip()
    return s


def _parse_yaml_scalar(raw_rhs: str) -> Tuple[str, bool]:
    """Return ``(unquoted_value, has_explicit_token)`` for a single-line YAML value."""
    token = _strip_yaml_inline_comment(raw_rhs)
    if not token:
        return "", False
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ("'", '"'):
        return token[1:-1].strip(), True
    return token.strip(), True


def _check_workflow_ref_value(
    *,
    val: str,
    pkg: str,
    expected_ver: Optional[str],
    kind: str,
    rel: str,
    lineno: int,
    exempt: bool,
) -> Optional[Dict[str, Any]]:
    if exempt or not expected_ver or not val:
        return None
    if "${{" in val or val.startswith("$"):
        return None
    if _SHA_PIN_RE.fullmatch(val):
        return None
    expected_ref = f"v{expected_ver}"
    if val == expected_ref:
        return None
    return {
        "file": rel,
        "line": lineno,
        "package": pkg,
        "kind": kind,
        "expected_version": expected_ver,
        "expected_ref": expected_ref,
        "actual_ref": val,
        "message": (
            f"[WorkflowVersionPinDrift] {rel}:L{lineno} {pkg} {kind} is {val!r} "
            f"but pyproject.toml pins {pkg}=={expected_ver} "
            f"(update to {expected_ref!r}, pin a commit SHA, or annotate '# {_WORKFLOW_VERSION_EXEMPT_MARKER}')"
        ),
    }


def audit_workflow_version_pin_drift(repo_root: Path) -> List[Dict[str, Any]]:
    """Detect version-pin drift between exact `pyproject.toml` pins and `.github/workflows/rule0-*.yml`.

    Compares exact `rule0==<ver>` and `rule0-poweruser==<ver>` pins in `pyproject.toml`
    against `rule0_ref` / `poweruser_ref` input defaults, `DEFAULT_RULE0_REF` /
    `DEFAULT_POWERUSER_REF` env defaults, `${RULE0_REF:-...}` / `${POWERUSER_REF:-...}`
    shell fallbacks, inline `with:` refs, and `uses: rwalsh849/rule0*@<ref>` refs.
    Ignores commit-SHA pins (`[0-9a-fA-F]{7,40}`), dynamic expressions (`${{ ... }}`, `$VAR`),
    comment lines, and explicit `# rule0-version-exempt` lines.
    """
    root = Path(repo_root).resolve()
    wf_dir = root / ".github" / "workflows"
    if wf_dir.is_symlink() or not wf_dir.is_dir():
        return []

    wf_files: List[Path] = []
    for fp in sorted(wf_dir.iterdir(), key=lambda p: p.name):
        if fp.is_symlink() or not fp.is_file():
            continue
        if fp.name.startswith("rule0-") and fp.suffix.lower() in (".yml", ".yaml"):
            wf_files.append(fp)
    if not wf_files:
        return []

    pins, drifts = _extract_pyproject_exact_pins(root / "pyproject.toml")
    if not pins:
        return drifts

    for wf_path in wf_files:
        rel = wf_path.relative_to(root).as_posix()
        try:
            lines = wf_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            drifts.append(
                {
                    "file": rel,
                    "line": 1,
                    "package": "rule0",
                    "kind": "workflow_read_error",
                    "expected_version": "",
                    "expected_ref": "",
                    "actual_ref": "",
                    "message": f"[WorkflowVersionPinDrift] Failed reading {rel}: {exc}",
                }
            )
            continue

        active_input: Optional[Tuple[int, str, bool]] = None
        for lineno, line in enumerate(lines, start=1):
            stripped = line.lstrip(" ")
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(line) - len(stripped)
            line_exempt = _WORKFLOW_VERSION_EXEMPT_MARKER in line

            if active_input is not None:
                if indent <= active_input[0]:
                    active_input = None
                else:
                    m_def = _YAML_DEFAULT_LINE_RE.match(line)
                    if m_def:
                        val, _has_tok = _parse_yaml_scalar(m_def.group(1))
                        pkg = active_input[1]
                        hit = _check_workflow_ref_value(
                            val=val,
                            pkg=pkg,
                            expected_ver=pins.get(pkg),
                            kind="input_default",
                            rel=rel,
                            lineno=lineno,
                            exempt=line_exempt or active_input[2],
                        )
                        if hit is not None:
                            drifts.append(hit)
                        continue

            m_key = _YAML_REF_KEY_RE.match(line)
            if m_key:
                pkg = "rule0" if m_key.group(2) == "rule0_ref" else "rule0-poweruser"
                val, has_tok = _parse_yaml_scalar(m_key.group(3))
                if not has_tok:
                    active_input = (len(m_key.group(1)), pkg, line_exempt)
                else:
                    hit = _check_workflow_ref_value(
                        val=val,
                        pkg=pkg,
                        expected_ver=pins.get(pkg),
                        kind="with_input",
                        rel=rel,
                        lineno=lineno,
                        exempt=line_exempt,
                    )
                    if hit is not None:
                        drifts.append(hit)
                continue

            m_env = _YAML_ENV_REF_RE.match(line)
            if m_env:
                pkg = "rule0" if m_env.group(1) == "RULE0_REF" else "rule0-poweruser"
                val, _has_tok = _parse_yaml_scalar(m_env.group(2))
                m_expr = _EXPR_REF_FALLBACK_RE.search(val)
                if m_expr:
                    expr_pkg = "rule0" if m_expr.group(1) == "rule0_ref" else "rule0-poweruser"
                    hit = _check_workflow_ref_value(
                        val=m_expr.group(3).strip(),
                        pkg=expr_pkg,
                        expected_ver=pins.get(expr_pkg),
                        kind="env_default",
                        rel=rel,
                        lineno=lineno,
                        exempt=line_exempt,
                    )
                else:
                    hit = _check_workflow_ref_value(
                        val=val,
                        pkg=pkg,
                        expected_ver=pins.get(pkg),
                        kind="env_default",
                        rel=rel,
                        lineno=lineno,
                        exempt=line_exempt,
                    )
                if hit is not None:
                    drifts.append(hit)
                continue

            m_uses = _YAML_USES_LINE_RE.match(line)
            if m_uses:
                target, _has_tok = _parse_yaml_scalar(m_uses.group(1))
                m_target = _RULE0_USES_TARGET_RE.match(target)
                if m_target:
                    pkg = m_target.group(1)
                    hit = _check_workflow_ref_value(
                        val=m_target.group(2),
                        pkg=pkg,
                        expected_ver=pins.get(pkg),
                        kind="uses_ref",
                        rel=rel,
                        lineno=lineno,
                        exempt=line_exempt,
                    )
                    if hit is not None:
                        drifts.append(hit)
                continue

            for m_sh in _SHELL_REF_FALLBACK_RE.finditer(line):
                pkg = "rule0" if m_sh.group(1) == "RULE0_REF" else "rule0-poweruser"
                raw_val = m_sh.group(2).strip()
                if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ("'", '"'):
                    raw_val = raw_val[1:-1].strip()
                hit = _check_workflow_ref_value(
                    val=raw_val,
                    pkg=pkg,
                    expected_ver=pins.get(pkg),
                    kind="shell_fallback",
                    rel=rel,
                    lineno=lineno,
                    exempt=line_exempt,
                )
                if hit is not None:
                    drifts.append(hit)

    return drifts

