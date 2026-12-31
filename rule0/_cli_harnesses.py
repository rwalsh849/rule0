"""Harness adapter detection/rendering and managed Git hook installers (`cli_entrypoint`, `#288`)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
import stat
from typing import Any, Dict, List, Optional, Sequence, Tuple

from rule0._cli_verify import run_git
from rule0._guard_assets import (
    ANTIGRAVITY_HOOKS_RELPATH,
    ANTIGRAVITY_RULE0_SKILLS_PATH,
    ANTIGRAVITY_RULE_RELPATH,
    ANTIGRAVITY_SKILLS_RELPATH,
    normalize_skills_json_path,
    parse_and_validate_antigravity_skills_json,
)
from rule0.config import DEFAULT_VENV_CANDIDATES, load_config

MANAGED_HOOK_MARKER = "# rule0-managed-hook:"
MANAGED_ADAPTER_MARKER = "rule0-managed-adapter:"

SUPPORTED_HARNESSES: Tuple[str, ...] = ("claude", "cursor", "codex", "antigravity")
CLAUDE_SETTINGS_RELPATH = ".claude/settings.json"
CURSOR_RULE_RELPATH = ".cursor/rules/rule0.mdc"
CODEX_AGENTS_RELPATH = "AGENTS.md"
ANTIGRAVITY_GUARD_HOOK_KEY = "rule0-anti-hack-guard"
CLAUDE_GUARD_HOOK_COMMAND = "rule0 guard --repo-root ."
_ANTIGRAVITY_MANAGED_CMD_PREFIX = "ROOT=$(git rev-parse --show-toplevel 2>/dev/null"
_ANTIGRAVITY_LEGACY_DEFAULT_COMMANDS = frozenset(
    {
        "rule0 guard --repo-root .",
        "rule0-guard --repo-root .",
    }
)


def _normalize_venv_candidates(venv_candidates: Optional[Sequence[str]]) -> Tuple[str, ...]:
    raw_seq = DEFAULT_VENV_CANDIDATES if venv_candidates is None else venv_candidates
    if isinstance(raw_seq, (str, bytes)):
        raise ValueError(f"venv_candidates must be a sequence of strings, not {type(raw_seq).__name__}")
    normalized: List[str] = []
    seen: set[str] = set()
    for raw in raw_seq:
        if not isinstance(raw, str):
            raise ValueError(f"venv_candidates entries must be strings, got {type(raw).__name__}")
        if any(ch in raw for ch in ("\n", "\r", "\x00")):
            raise ValueError(f"Invalid control character in venv_candidates entry: {raw!r}")
        cleaned = raw.strip().replace("\\", "/")
        if not cleaned:
            continue
        while cleaned.startswith("./"):
            cleaned = cleaned[2:]
        cleaned = cleaned.rstrip("/")
        if not cleaned:
            continue
        if cleaned not in seen:
            seen.add(cleaned)
            normalized.append(cleaned)
    return tuple(normalized)


def build_antigravity_guard_command(
    venv_candidates: Optional[Sequence[str]] = None,
) -> str:
    """Build a POSIX `sh` command for `.agents/hooks.json` resolving repo root & `.venv`/worktree `rule0`."""
    venvs = _normalize_venv_candidates(venv_candidates)
    parts: List[str] = [
        'ROOT=$(git rev-parse --show-toplevel 2>/dev/null || true)',
        'if [ -z "$ROOT" ]; then case "$(pwd)" in */.agents) ROOT=$(CDPATH= cd .. && pwd) ;; *) ROOT=$(pwd) ;; esac; fi',
        'COMMON_ROOT=""',
        'COMMON_DIR=$(git -C "$ROOT" rev-parse --git-common-dir 2>/dev/null || true)',
        (
            'if [ -n "$COMMON_DIR" ]; then '
            'case "$COMMON_DIR" in /*|[A-Za-z]:/*|[A-Za-z]:\\\\*) COMMON_GIT="$COMMON_DIR" ;; *) COMMON_GIT="$ROOT/$COMMON_DIR" ;; esac; '
            'if [ -d "$COMMON_GIT" ]; then '
            'COMMON_ROOT=$(CDPATH= cd -- "$COMMON_GIT/.." 2>/dev/null && pwd -P || true); '
            "fi; fi"
        ),
    ]
    if venvs:
        quoted_venvs = " ".join(shlex.quote(v) for v in venvs)
        parts.append(
            f'for base in "$ROOT" "$COMMON_ROOT"; do [ -n "$base" ] || continue; '
            f"for v in {quoted_venvs}; do "
            'case "$v" in /*|[A-Za-z]:/*) p="$v" ;; *) p="$base/$v" ;; esac; '
            'for b in "$p/bin/rule0" "$p/Scripts/rule0.exe"; do '
            'if [ -f "$b" ] && [ -x "$b" ]; then exec "$b" guard --repo-root "$ROOT"; fi; '
            "done; done; done"
        )
    parts.append('if command -v rule0 >/dev/null 2>&1; then exec rule0 guard --repo-root "$ROOT"; fi')
    parts.append(
        'for b in "${HOME:+$HOME/.local/bin/rule0}" "/opt/homebrew/bin/rule0" "/usr/local/bin/rule0"; do '
        'if [ -n "$b" ] && [ -f "$b" ] && [ -x "$b" ]; then exec "$b" guard --repo-root "$ROOT"; fi; '
        "done"
    )
    if venvs:
        quoted_venvs = " ".join(shlex.quote(v) for v in venvs)
        parts.append(
            f'for base in "$ROOT" "$COMMON_ROOT"; do [ -n "$base" ] || continue; '
            f"for v in {quoted_venvs}; do "
            'case "$v" in /*|[A-Za-z]:/*) p="$v" ;; *) p="$base/$v" ;; esac; '
            'for py in "$p/bin/python" "$p/Scripts/python.exe"; do '
            'if [ -f "$py" ] && [ -x "$py" ] && "$py" -c "import rule0" >/dev/null 2>&1; then exec "$py" -m rule0.cli guard --repo-root "$ROOT"; fi; '
            "done; done; done"
        )
    parts.append('exec rule0 guard --repo-root "$ROOT"')
    return "; ".join(parts)


ANTIGRAVITY_GUARD_HOOK_COMMAND = build_antigravity_guard_command()
ANTIGRAVITY_PRE_EDIT_MATCHERS: Tuple[str, ...] = (
    "edit_file",
    "write_file",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
)
ANTIGRAVITY_PRE_READ_MATCHERS: Tuple[str, ...] = (
    "read_file",
    "view_file",
    "grep_search",
    "find_by_name",
    "list_dir",
    "view_file_outline",
    "view_code_item",
)
_ANTIGRAVITY_MANAGED_MATCHERS = frozenset({"run_command", *ANTIGRAVITY_PRE_EDIT_MATCHERS, *ANTIGRAVITY_PRE_READ_MATCHERS})
_ANTIGRAVITY_PREINVOCATION_TIMEOUT_S = 10
_ANTIGRAVITY_RUN_COMMAND_TIMEOUT_S = 30
_ANTIGRAVITY_PRE_EDIT_TIMEOUT_S = 15
_ANTIGRAVITY_PRE_READ_TIMEOUT_S = 10
_ANTIGRAVITY_STOP_TIMEOUT_S = 25


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f"{path.name}.tmp.{os.getpid()}")
    tmp_path.write_text(content, encoding="utf-8")
    os.replace(tmp_path, path)


def has_antigravity_marker(repo_root: Path) -> bool:
    if (repo_root / ".gemini").is_dir():
        return True
    agents_dir = repo_root / ".agents"
    if not agents_dir.is_dir():
        return False
    try:
        entries = {p.name for p in agents_dir.iterdir()}
    except OSError:
        return False
    if not entries:
        return True
    return bool(entries - {"rule0", "rule0.json"})


def detect_present_harnesses(repo_root: Path) -> List[str]:
    detected: List[str] = []
    if (repo_root / ".claude").is_dir():
        detected.append("claude")
    if (repo_root / ".cursor").is_dir():
        detected.append("cursor")
    if (repo_root / "AGENTS.md").is_file() or (repo_root / "CODEX.md").is_file():
        detected.append("codex")
    if has_antigravity_marker(repo_root):
        detected.append("antigravity")
    return detected


def detect_harnesses(repo_root: Path) -> List[str]:
    """Auto-detect coding-agent harnesses present in `repo_root`, defaulting to `['codex']`."""
    present = detect_present_harnesses(Path(repo_root).resolve())
    return present if present else ["codex"]


def parse_harness_arg(
    raw_values: Optional[Sequence[str]],
    repo_root: Path,
    *,
    default_none: bool,
) -> Tuple[Optional[List[str]], Optional[str]]:
    if not raw_values:
        return ([], None) if default_none else (None, None)

    tokens: List[str] = []
    for raw_item in raw_values:
        parts = raw_item.split(",")
        for part in parts:
            cleaned = part.strip().lower()
            if not cleaned:
                return (
                    None,
                    "Empty value in --harness; expected 'auto', 'none', or a comma-separated list of "
                    f"{', '.join(SUPPORTED_HARNESSES)}.",
                )
            tokens.append(cleaned)

    valid_all = set(SUPPORTED_HARNESSES) | {"auto", "none"}
    invalid = sorted({tok for tok in tokens if tok not in valid_all})
    if invalid:
        return (
            None,
            f"Unsupported --harness value(s): {', '.join(invalid)}. "
            f"Expected 'auto', 'none', or one or more of: {', '.join(SUPPORTED_HARNESSES)}.",
        )

    if "none" in tokens:
        if len(set(tokens)) > 1:
            return None, "Cannot combine --harness none with other harness values."
        return [], None

    chosen: set[str] = set()
    explicit = [tok for tok in tokens if tok != "auto"]
    if "auto" in tokens:
        present = detect_present_harnesses(repo_root)
        chosen.update(present)
        if not present and not explicit:
            chosen.add("codex")
    chosen.update(explicit)

    ordered = [h for h in SUPPORTED_HARNESSES if h in chosen]
    return ordered, None


def is_rule0_managed_adapter_file(path: Path) -> bool:
    if path.is_symlink() or not path.is_file():
        return False
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return MANAGED_ADAPTER_MARKER in content


def is_claude_rule0_hook_item(item: Any) -> bool:
    if not isinstance(item, dict) or item.get("type") != "command":
        return False
    cmd = item.get("command")
    return isinstance(cmd, str) and ("rule0 guard" in cmd or "rule0-guard" in cmd)


def is_claude_rule0_hook_entry(entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    hooks = entry.get("hooks")
    return isinstance(hooks, list) and any(is_claude_rule0_hook_item(item) for item in hooks)


def build_claude_hook_entries(
    *,
    include_pre_edit: bool = False,
    include_pre_read: bool = False,
) -> Dict[str, List[Dict[str, Any]]]:
    cmd_hook = [{"type": "command", "command": CLAUDE_GUARD_HOOK_COMMAND}]
    pre_entries: List[Dict[str, Any]] = [{"matcher": "Bash", "hooks": list(cmd_hook)}]
    if include_pre_edit:
        pre_entries.append({"matcher": "Edit|Write|MultiEdit|NotebookEdit", "hooks": list(cmd_hook)})
    if include_pre_read:
        pre_entries.append({"matcher": "Read|Grep|Glob", "hooks": list(cmd_hook)})
    return {"PreToolUse": pre_entries, "Stop": [{"hooks": list(cmd_hook)}]}


def parse_and_validate_claude_settings(settings_path: Path) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    if not settings_path.exists() and not settings_path.is_symlink():
        return {}, None
    try:
        raw_text = settings_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        err_msg = f"Failed reading {CLAUDE_SETTINGS_RELPATH}: {exc}"
        return None, err_msg
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        err_msg = f"Invalid JSON in {CLAUDE_SETTINGS_RELPATH}: {exc}"
        return None, err_msg
    if not isinstance(data, dict):
        return None, f"{CLAUDE_SETTINGS_RELPATH} must contain a JSON object."
    if "hooks" in data:
        hooks_obj = data["hooks"]
        if not isinstance(hooks_obj, dict):
            return None, f"{CLAUDE_SETTINGS_RELPATH} field 'hooks' must be a JSON object."
        for event_name in ("PreToolUse", "Stop"):
            if event_name in hooks_obj and not isinstance(hooks_obj[event_name], list):
                return None, f"{CLAUDE_SETTINGS_RELPATH} field 'hooks.{event_name}' must be a JSON array."
    return data, None


def merge_claude_settings(
    existing: Dict[str, Any],
    *,
    include_pre_edit: bool = False,
    include_pre_read: bool = False,
) -> Dict[str, Any]:
    merged: Dict[str, Any] = dict(existing)
    existing_hooks = existing.get("hooks")
    hooks_obj: Dict[str, Any] = dict(existing_hooks) if isinstance(existing_hooks, dict) else {}
    desired_entries = build_claude_hook_entries(
        include_pre_edit=include_pre_edit,
        include_pre_read=include_pre_read,
    )

    for event_name, desired_list in desired_entries.items():
        current_list = list(hooks_obj.get(event_name, []))
        new_list: List[Any] = []
        replaced = False
        for entry in current_list:
            if is_claude_rule0_hook_entry(entry):
                other_items = [item for item in entry["hooks"] if not is_claude_rule0_hook_item(item)]
                if other_items:
                    new_list.append({**entry, "hooks": other_items})
                if not replaced:
                    new_list.extend(desired_list)
                    replaced = True
            else:
                new_list.append(entry)
        if not replaced:
            new_list.extend(desired_list)
        hooks_obj[event_name] = new_list

    merged["hooks"] = hooks_obj
    return merged


def _is_managed_antigravity_guard_command(cmd: str) -> bool:
    stripped = cmd.strip()
    if stripped in _ANTIGRAVITY_LEGACY_DEFAULT_COMMANDS:
        return True
    return stripped.startswith(_ANTIGRAVITY_MANAGED_CMD_PREFIX) and "rule0 guard --repo-root" in stripped


def _is_antigravity_guard_hook_item(item: Any, *, managed_command: str) -> bool:
    if not isinstance(item, dict) or item.get("type") != "command":
        return False
    cmd = item.get("command")
    if not isinstance(cmd, str):
        return False
    return (
        cmd == managed_command
        or _is_managed_antigravity_guard_command(cmd)
        or "rule0 guard" in cmd
        or "rule0-guard" in cmd
        or "rule0/guard.py" in cmd
    )


def _is_recognized_antigravity_guard_command(cmd: str) -> bool:
    return (
        _is_managed_antigravity_guard_command(cmd)
        or "rule0 guard" in cmd
        or "rule0-guard" in cmd
        or "rule0/guard.py" in cmd
    )


def _extract_existing_antigravity_guard_command(guard_group: Dict[str, Any]) -> Optional[str]:
    candidates: List[str] = []
    pre_entries = guard_group.get("PreToolUse")
    if isinstance(pre_entries, list):
        for target_first in (True, False):
            for entry in pre_entries:
                if not isinstance(entry, dict):
                    continue
                matcher = entry.get("matcher")
                if target_first and matcher != "run_command":
                    continue
                if not target_first and (matcher == "run_command" or matcher not in _ANTIGRAVITY_MANAGED_MATCHERS):
                    continue
                hooks = entry.get("hooks")
                if not isinstance(hooks, list):
                    continue
                for item in hooks:
                    if isinstance(item, dict) and item.get("type") == "command":
                        cmd = item.get("command")
                        if isinstance(cmd, str) and cmd.strip():
                            candidates.append(cmd)
    for event_name in ("PreInvocation", "Stop"):
        entries = guard_group.get(event_name)
        if isinstance(entries, list):
            for item in entries:
                if isinstance(item, dict) and item.get("type") == "command":
                    cmd = item.get("command")
                    if isinstance(cmd, str) and cmd.strip():
                        candidates.append(cmd)
    for cmd in candidates:
        if _is_recognized_antigravity_guard_command(cmd):
            return cmd
    return candidates[0] if candidates else None


def build_antigravity_hook_entries(
    *,
    command: str = ANTIGRAVITY_GUARD_HOOK_COMMAND,
    include_pre_edit: bool = False,
    include_pre_read: bool = False,
) -> Dict[str, List[Dict[str, Any]]]:
    pre_entries: List[Dict[str, Any]] = [
        {
            "matcher": "run_command",
            "hooks": [{"type": "command", "command": command, "timeout": _ANTIGRAVITY_RUN_COMMAND_TIMEOUT_S}],
        }
    ]
    if include_pre_edit:
        for matcher in ANTIGRAVITY_PRE_EDIT_MATCHERS:
            pre_entries.append(
                {
                    "matcher": matcher,
                    "hooks": [{"type": "command", "command": command, "timeout": _ANTIGRAVITY_PRE_EDIT_TIMEOUT_S}],
                }
            )
    if include_pre_read:
        for matcher in ANTIGRAVITY_PRE_READ_MATCHERS:
            pre_entries.append(
                {
                    "matcher": matcher,
                    "hooks": [{"type": "command", "command": command, "timeout": _ANTIGRAVITY_PRE_READ_TIMEOUT_S}],
                }
            )
    return {
        "PreInvocation": [{"type": "command", "command": command, "timeout": _ANTIGRAVITY_PREINVOCATION_TIMEOUT_S}],
        "PreToolUse": pre_entries,
        "Stop": [{"type": "command", "command": command, "timeout": _ANTIGRAVITY_STOP_TIMEOUT_S}],
    }


def parse_and_validate_antigravity_hooks(hooks_path: Path) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    if not hooks_path.exists() and not hooks_path.is_symlink():
        return {}, None
    try:
        raw_text = hooks_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        err_msg = f"Failed reading {ANTIGRAVITY_HOOKS_RELPATH}: {exc}"
        return None, err_msg
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        err_msg = f"Invalid JSON in {ANTIGRAVITY_HOOKS_RELPATH}: {exc}"
        return None, err_msg
    if not isinstance(data, dict):
        return None, f"{ANTIGRAVITY_HOOKS_RELPATH} must contain a JSON object."
    if ANTIGRAVITY_GUARD_HOOK_KEY in data:
        group = data[ANTIGRAVITY_GUARD_HOOK_KEY]
        if not isinstance(group, dict):
            return None, f"{ANTIGRAVITY_HOOKS_RELPATH} field '{ANTIGRAVITY_GUARD_HOOK_KEY}' must be a JSON object."
        for event_name in ("PreInvocation", "PreToolUse", "Stop"):
            if event_name in group and not isinstance(group[event_name], list):
                return (
                    None,
                    f"{ANTIGRAVITY_HOOKS_RELPATH} field '{ANTIGRAVITY_GUARD_HOOK_KEY}.{event_name}' must be a JSON array.",
                )
    return data, None


def merge_antigravity_hooks(
    existing: Dict[str, Any],
    *,
    include_pre_edit: bool = False,
    include_pre_read: bool = False,
    venv_candidates: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    merged: Dict[str, Any] = dict(existing)
    existing_group_raw = existing.get(ANTIGRAVITY_GUARD_HOOK_KEY)
    group_obj: Dict[str, Any] = dict(existing_group_raw) if isinstance(existing_group_raw, dict) else {}
    default_command = (
        ANTIGRAVITY_GUARD_HOOK_COMMAND
        if venv_candidates is None
        else build_antigravity_guard_command(venv_candidates=venv_candidates)
    )
    existing_command = _extract_existing_antigravity_guard_command(group_obj)
    if existing_command is not None and not _is_managed_antigravity_guard_command(existing_command):
        eff_command = existing_command
    else:
        eff_command = default_command
    desired = build_antigravity_hook_entries(
        command=eff_command,
        include_pre_edit=include_pre_edit,
        include_pre_read=include_pre_read,
    )

    for simple_event in ("PreInvocation", "Stop"):
        current_items = list(group_obj.get(simple_event, []))
        new_items: List[Any] = []
        replaced_simple = False
        for item in current_items:
            if _is_antigravity_guard_hook_item(item, managed_command=eff_command):
                if not replaced_simple:
                    item_cmd = item.get("command") if isinstance(item, dict) else None
                    if isinstance(item_cmd, str) and _is_managed_antigravity_guard_command(item_cmd):
                        new_items.extend(desired[simple_event])
                    else:
                        new_items.append(item)
                    replaced_simple = True
            else:
                new_items.append(item)
        if not replaced_simple:
            new_items.extend(desired[simple_event])
        group_obj[simple_event] = new_items

    current_pre = list(group_obj.get("PreToolUse", []))
    new_pre: List[Any] = []
    replaced = False
    for entry in current_pre:
        if (
            isinstance(entry, dict)
            and entry.get("matcher") in _ANTIGRAVITY_MANAGED_MATCHERS
            and isinstance(entry.get("hooks"), list)
            and any(_is_antigravity_guard_hook_item(item, managed_command=eff_command) for item in entry["hooks"])
        ):
            other_items = [
                item for item in entry["hooks"] if not _is_antigravity_guard_hook_item(item, managed_command=eff_command)
            ]
            if other_items:
                new_pre.append({**entry, "hooks": other_items})
            if not replaced:
                new_pre.extend(desired["PreToolUse"])
                replaced = True
        else:
            new_pre.append(entry)
    if not replaced:
        new_pre.extend(desired["PreToolUse"])
    group_obj["PreToolUse"] = new_pre

    merged[ANTIGRAVITY_GUARD_HOOK_KEY] = group_obj
    return merged


def merge_antigravity_skills_json(
    existing: Dict[str, Any],
    *,
    required_paths: Sequence[str] = (ANTIGRAVITY_RULE0_SKILLS_PATH,),
) -> Dict[str, Any]:
    """Idempotently register required skill directories in `.agents/skills.json`, preserving user entries/inherits."""
    merged: Dict[str, Any] = dict(existing)
    existing_entries = existing.get("entries")
    current_entries: List[Any] = list(existing_entries) if isinstance(existing_entries, list) else []
    present_norm = {
        normalize_skills_json_path(entry["path"])
        for entry in current_entries
        if isinstance(entry, dict) and isinstance(entry.get("path"), str)
    }
    for raw_req in required_paths:
        norm_req = normalize_skills_json_path(raw_req)
        if norm_req and norm_req not in present_norm:
            current_entries.append({"path": norm_req})
            present_norm.add(norm_req)
    merged["entries"] = current_entries
    return merged


def render_cursor_rule_mdc(level: int) -> str:
    lines = [
        "---",
        "description: Rule 0 mechanical guardrails and Thin-Router pointers for AI coding agents",
        "alwaysApply: true",
        "---",
        f"<!-- {MANAGED_ADAPTER_MARKER} v1 -->",
        "# Rule 0 Guardrails",
        "",
        "- Follow `.agents/rule0/standards/RULE0.md` (zero hacks, fail-closed defaults, zero shims).",
        "- Before committing, follow `.agents/rule0/skills/rule0-diff-audit/SKILL.md` and run `rule0 verify --repo-root .` (1-line token-lean check; wraps `rule0 guard --check` and `rule0 guard --check-diff`).",
    ]
    if level >= 2:
        lines.append(
            "- Run proactive audits using `.agents/rule0/standards/LOOKING_FOR_TROUBLE.md` (and install optional `sdid` from https://github.com/rwalsh849/rule0-sdid if using `spec/` or experiment ledgers)."
        )
    if level >= 3:
        lines.append(
            "- For Level-3 multi-worker queue/train orchestration, install companion `rule0-poweruser` (`pip install \"rule0[poweruser]\"`, https://github.com/rwalsh849/rule0-poweruser)."
        )
    lines.append("- Never merge to `main`, cut release tags, or deploy without explicit human approval.")
    return "\n".join(lines) + "\n"


def render_codex_agents_md(repo_name: str, level: int) -> str:
    lines = [
        f"<!-- {MANAGED_ADAPTER_MARKER} v1 -->",
        f"# Agent Guide ({repo_name})",
        "",
        "Keep this file a **thin router** (`< 8 KB` target, `24 KB` hard cap): 1-line stop-rules + 1-line `<trigger> -> <pointer>` rows. Detailed standards live in `.agents/rule0/`.",
        "",
        "## Hard Stop-Rules (Always On)",
        "1. **Rule 0:** Two-line Pre-Edit Contract, fail-closed defaults, zero shims -> `.agents/rule0/standards/RULE0.md`",
        "2. **Human Gate:** Never merge to `main`, cut release tags, or deploy without explicit approval.",
        "3. **Audit Footer:** End implementation/audit responses with `### ✅` or `### ⚠️ Warnings & Audit Summary`.",
        "",
        "## Routing Table (Read On Demand)",
        "| When doing... | Read |",
        "| :--- | :--- |",
        "| Pre-commit / diff review | `.agents/rule0/skills/rule0-diff-audit/SKILL.md` |",
    ]
    if level >= 2:
        lines.append("| Proactive audit | `.agents/rule0/skills/looking-for-trouble/SKILL.md` |")
        lines.append("| Pre-close shutdown check (`ssc`) | `.agents/rule0/skills/session-shutdown-check/SKILL.md` |")
    if level >= 3:
        lines.append("| Upgrading `rule0` | `.agents/rule0/skills/upgrade-rule0/SKILL.md` |")
        lines.append("| Multi-worker queue & train | Companion `rule0-poweruser` (`pip install \"rule0[poweruser]\"`, https://github.com/rwalsh849/rule0-poweruser) |")
    lines.extend(
        [
            "",
            "## Verify",
            "- `rule0 verify --repo-root .` *(1-line token-lean check; wraps `rule0 guard --repo-root . --check --check-diff` + any installed plugins such as `sdid`)*",
        ]
    )
    if level >= 2:
        lines.append("- `sdid spec --repo-root . --check --check-index-fresh` *(optional: install `sdid` from https://github.com/rwalsh849/rule0-sdid when `spec/` is present)*")
    return "\n".join(lines) + "\n"


def render_antigravity_rule_md(level: int) -> str:
    lines = [
        "---",
        "trigger: always_on",
        "description: Rule 0 mechanical guardrails and Thin-Router pointers for AI coding agents",
        "---",
        f"<!-- {MANAGED_ADAPTER_MARKER} v1 -->",
        "# Rule 0 Operational Guardrails",
        "",
        "Materialized standards and Open Agent Skills live in `.agents/rule0/` (registered for discovery via `.agents/skills.json`).",
        "",
        "## Always-On Rules",
        "1. **Rule 0:** Zero hacks, fail-closed defaults, zero shims -> `.agents/rule0/standards/RULE0.md`",
        "2. **Pre-Commit Diff Audit:** Follow `.agents/rule0/skills/rule0-diff-audit/SKILL.md` and run `rule0 verify --repo-root .` (1-line token-lean check).",
    ]
    if level >= 2:
        lines.append(
            "3. **Proactive Audits & Reviews:** Follow `.agents/rule0/standards/LOOKING_FOR_TROUBLE.md` and `.agents/rule0/skills/looking-for-trouble/SKILL.md` (optional SDID specs & ledgers: https://github.com/rwalsh849/rule0-sdid)."
        )
        lines.append(
            "4. **Pre-Close Shutdown Check (`ssc`):** On `ssc` or `session shutdown check`, follow `.agents/rule0/skills/session-shutdown-check/SKILL.md` (read-only first, fail-closed)."
        )
    if level >= 3:
        lines.append(
            "5. **Parallel Queue & Train:** Install companion `rule0-poweruser` (`pip install \"rule0[poweruser]\"`, https://github.com/rwalsh849/rule0-poweruser)."
        )
    lines.append("- **Human Gate:** Never merge to `main`, cut release tags, or deploy without explicit approval.")
    lines.extend(
        [
            "",
            "## Routing Table (Read On Demand)",
            "| When doing... | Read |",
            "| :--- | :--- |",
            "| Pre-commit / diff review | `.agents/rule0/skills/rule0-diff-audit/SKILL.md` |",
        ]
    )
    if level >= 2:
        lines.append("| Proactive audit | `.agents/rule0/skills/looking-for-trouble/SKILL.md` |")
        lines.append("| Pre-close shutdown check (`ssc`) | `.agents/rule0/skills/session-shutdown-check/SKILL.md` |")
    if level >= 3:
        lines.append("| Upgrading `rule0` | `.agents/rule0/skills/upgrade-rule0/SKILL.md` |")
        lines.append(
            "| Multi-worker queue & train | Companion `rule0-poweruser` (`pip install \"rule0[poweruser]\"`, https://github.com/rwalsh849/rule0-poweruser) |"
        )
    return "\n".join(lines) + "\n"


def harness_file_targets(harnesses: Sequence[str]) -> List[Tuple[str, str]]:
    mapping = {
        "cursor": CURSOR_RULE_RELPATH,
        "codex": CODEX_AGENTS_RELPATH,
        "antigravity": ANTIGRAVITY_RULE_RELPATH,
    }
    return [(h, mapping[h]) for h in harnesses if h in mapping]


def check_harnesses_preflight(
    repo_root: Path,
    *,
    harnesses: Sequence[str],
    mode: str,
    force: bool,
) -> Optional[str]:
    if "claude" in harnesses:
        _, claude_err = parse_and_validate_claude_settings(repo_root / CLAUDE_SETTINGS_RELPATH)
        if claude_err is not None:
            return claude_err
    if "antigravity" in harnesses:
        _, agy_err = parse_and_validate_antigravity_hooks(repo_root / ANTIGRAVITY_HOOKS_RELPATH)
        if agy_err is not None:
            return agy_err
        _, skills_err = parse_and_validate_antigravity_skills_json(repo_root / ANTIGRAVITY_SKILLS_RELPATH)
        if skills_err is not None:
            return skills_err

    if mode == "init" and not force:
        conflicts: List[str] = []
        for _harness, relpath in harness_file_targets(harnesses):
            target = repo_root / relpath
            if (target.exists() or target.is_symlink()) and not is_rule0_managed_adapter_file(target):
                conflicts.append(relpath)
        if conflicts:
            joined = ", ".join(conflicts)
            return (
                f"Refusing to clobber existing non-rule0 harness file(s): {joined}. "
                "Re-run with --force to overwrite or wire the Thin-Router snippet manually."
            )
    return None


def apply_harnesses(
    repo_root: Path,
    *,
    harnesses: Sequence[str],
    level: int,
    mode: str,
    force: bool,
) -> Tuple[List[str], List[str]]:
    written: List[str] = []
    notes: List[str] = []

    cfg_loaded = None
    include_pre_edit = False
    include_pre_read = False
    if "claude" in harnesses or "antigravity" in harnesses:
        from rule0._guard_assets import is_pre_edit_context_enforced

        cfg_loaded = load_config(repo_root)
        include_pre_edit = is_pre_edit_context_enforced(cfg_loaded, repo_root=repo_root)
        include_pre_read = bool(cfg_loaded.rule0.pre_read_hook)

    if "claude" in harnesses:
        settings_path = repo_root / CLAUDE_SETTINGS_RELPATH
        existing, err = parse_and_validate_claude_settings(settings_path)
        if err is not None or existing is None:
            raise ValueError(err or f"Failed parsing {CLAUDE_SETTINGS_RELPATH}")
        merged = merge_claude_settings(
            existing,
            include_pre_edit=include_pre_edit,
            include_pre_read=include_pre_read,
        )
        _atomic_write_text(settings_path, json.dumps(merged, indent=2) + "\n")
        written.append(CLAUDE_SETTINGS_RELPATH)

    if "antigravity" in harnesses:
        hooks_path = repo_root / ANTIGRAVITY_HOOKS_RELPATH
        existing_agy, agy_err = parse_and_validate_antigravity_hooks(hooks_path)
        if agy_err is not None or existing_agy is None:
            raise ValueError(agy_err or f"Failed parsing {ANTIGRAVITY_HOOKS_RELPATH}")
        merged_agy = merge_antigravity_hooks(
            existing_agy,
            include_pre_edit=include_pre_edit,
            include_pre_read=include_pre_read,
            venv_candidates=cfg_loaded.venv_candidates if cfg_loaded is not None else None,
        )
        _atomic_write_text(hooks_path, json.dumps(merged_agy, indent=2) + "\n")
        written.append(ANTIGRAVITY_HOOKS_RELPATH)

        skills_path = repo_root / ANTIGRAVITY_SKILLS_RELPATH
        existing_skills, skills_err = parse_and_validate_antigravity_skills_json(skills_path)
        if skills_err is not None or existing_skills is None:
            raise ValueError(skills_err or f"Failed parsing {ANTIGRAVITY_SKILLS_RELPATH}")
        merged_skills = merge_antigravity_skills_json(existing_skills)
        _atomic_write_text(skills_path, json.dumps(merged_skills, indent=2, allow_nan=False) + "\n")
        written.append(ANTIGRAVITY_SKILLS_RELPATH)

    for harness, relpath in harness_file_targets(harnesses):
        target = repo_root / relpath
        exists = target.exists() or target.is_symlink()
        if exists and not is_rule0_managed_adapter_file(target):
            if mode == "sync" and not force:
                notes.append(f"Preserved existing non-rule0 {relpath}; skipped overwrite.")
                continue
        if harness == "cursor":
            content = render_cursor_rule_mdc(level)
        elif harness == "codex":
            content = render_codex_agents_md(repo_root.name, level)
        elif harness == "antigravity":
            content = render_antigravity_rule_md(level)
        else:
            raise ValueError(f"Unsupported file harness emitter: {harness!r}")
        _atomic_write_text(target, content)
        written.append(relpath)

    return written, notes




def resolve_git_hooks_dir(repo_root: Path) -> Tuple[Optional[Path], Optional[str]]:
    """Return `(hooks_dir, core_hooks_path)` if `repo_root` is a Git repo, else `(None, None)`."""
    if not (repo_root / ".git").exists():
        return None, None
    rc_top, _, _ = run_git(repo_root, ["rev-parse", "--git-common-dir"])
    if rc_top != 0:
        return None, None
    rc_cfg, existing_hooks_path, _ = run_git(repo_root, ["config", "--local", "--get", "core.hooksPath"])
    core_hooks_path = existing_hooks_path if rc_cfg == 0 and existing_hooks_path else None
    rc_dir, common_dir_raw, _ = run_git(repo_root, ["rev-parse", "--git-common-dir"])
    if rc_dir != 0 or not common_dir_raw:
        return None, core_hooks_path
    common_dir = Path(common_dir_raw)
    if not common_dir.is_absolute():
        common_dir = (repo_root / common_dir).resolve()
    return common_dir / "hooks", core_hooks_path


def is_rule0_managed_hook(hook_path: Path) -> bool:
    if hook_path.is_symlink() or not hook_path.is_file():
        return False
    try:
        content = hook_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return MANAGED_HOOK_MARKER in content


def render_managed_hook(hook_name: str) -> str:
    if hook_name == "pre-commit":
        guard_args = '--repo-root "$REPO_ROOT" --check --check-diff --staged'
        friction_source = "pre_commit"
    elif hook_name == "pre-push":
        guard_args = '--repo-root "$REPO_ROOT" --check --check-diff --check-issue-claim --pre-push-stdin'
        friction_source = "pre_push"
    else:
        raise ValueError(f"Unsupported managed hook name: {hook_name}")
    return (
        "#!/usr/bin/env sh\n"
        f"{MANAGED_HOOK_MARKER} v6\n"
        "# Installed by `rule0 init` and refreshed by `rule0 sync`.\n"
        "set -eu\n\n"
        f'export RULE0_FRICTION_SOURCE="${{RULE0_FRICTION_SOURCE:-{friction_source}}}"\n\n'
        'REPO_ROOT="$(git rev-parse --show-toplevel)"\n'
        'REPO_ROOT_PHYS="$(CDPATH= cd -- "$REPO_ROOT" 2>/dev/null && pwd -P || printf \'%s\' "$REPO_ROOT")"\n'
        'COMMON_ROOT=""\n'
        'COMMON_DIR="$(git -C "$REPO_ROOT" rev-parse --git-common-dir 2>/dev/null || true)"\n'
        'if [ -n "$COMMON_DIR" ]; then\n'
        '  case "$COMMON_DIR" in\n'
        "    /*|[A-Za-z]:/*|[A-Za-z]:\\\\*)\n"
        '      COMMON_GIT_ABS="$COMMON_DIR"\n'
        "      ;;\n"
        "    *)\n"
        '      COMMON_GIT_ABS="$REPO_ROOT/$COMMON_DIR"\n'
        "      ;;\n"
        "  esac\n"
        '  if [ -d "$COMMON_GIT_ABS" ]; then\n'
        '    COMMON_CAND="$(CDPATH= cd -- "$COMMON_GIT_ABS/.." 2>/dev/null && pwd -P || true)"\n'
        '    if [ -n "$COMMON_CAND" ] && [ "$COMMON_CAND" != "$REPO_ROOT" ] && [ "$COMMON_CAND" != "$REPO_ROOT_PHYS" ]; then\n'
        '      COMMON_ROOT="$COMMON_CAND"\n'
        "    fi\n"
        "  fi\n"
        "fi\n\n"
        "if command -v rule0 >/dev/null 2>&1; then\n"
        f"  exec rule0 guard {guard_args}\n"
        "fi\n\n"
        "for cand in \\\n"
        '  "$REPO_ROOT/.venv/bin/rule0" \\\n'
        '  "$REPO_ROOT/.venv/Scripts/rule0.exe" \\\n'
        '  "$REPO_ROOT/.local_env/venv/bin/rule0" \\\n'
        '  "$REPO_ROOT/.local_env/venv/Scripts/rule0.exe" \\\n'
        '  "$REPO_ROOT/backend/.venv/bin/rule0" \\\n'
        '  "$REPO_ROOT/backend/.venv/Scripts/rule0.exe" \\\n'
        '  "${COMMON_ROOT:+$COMMON_ROOT/.venv/bin/rule0}" \\\n'
        '  "${COMMON_ROOT:+$COMMON_ROOT/.venv/Scripts/rule0.exe}" \\\n'
        '  "${COMMON_ROOT:+$COMMON_ROOT/.local_env/venv/bin/rule0}" \\\n'
        '  "${COMMON_ROOT:+$COMMON_ROOT/.local_env/venv/Scripts/rule0.exe}" \\\n'
        '  "${COMMON_ROOT:+$COMMON_ROOT/backend/.venv/bin/rule0}" \\\n'
        '  "${COMMON_ROOT:+$COMMON_ROOT/backend/.venv/Scripts/rule0.exe}" \\\n'
        '  "${HOME:+$HOME/.local/bin/rule0}" \\\n'
        '  "/opt/homebrew/bin/rule0" \\\n'
        '  "/usr/local/bin/rule0"\n'
        "do\n"
        '  if [ -n "$cand" ] && [ -f "$cand" ] && [ -x "$cand" ]; then\n'
        f'    exec "$cand" guard {guard_args}\n'
        "  fi\n"
        "done\n\n"
        "for py_cand in \\\n"
        '  "$REPO_ROOT/.venv/bin/python" \\\n'
        '  "$REPO_ROOT/.venv/Scripts/python.exe" \\\n'
        '  "$REPO_ROOT/.local_env/venv/bin/python" \\\n'
        '  "$REPO_ROOT/.local_env/venv/Scripts/python.exe" \\\n'
        '  "$REPO_ROOT/backend/.venv/bin/python" \\\n'
        '  "$REPO_ROOT/backend/.venv/Scripts/python.exe" \\\n'
        '  "${COMMON_ROOT:+$COMMON_ROOT/.venv/bin/python}" \\\n'
        '  "${COMMON_ROOT:+$COMMON_ROOT/.venv/Scripts/python.exe}" \\\n'
        '  "${COMMON_ROOT:+$COMMON_ROOT/.local_env/venv/bin/python}" \\\n'
        '  "${COMMON_ROOT:+$COMMON_ROOT/.local_env/venv/Scripts/python.exe}" \\\n'
        '  "${COMMON_ROOT:+$COMMON_ROOT/backend/.venv/bin/python}" \\\n'
        '  "${COMMON_ROOT:+$COMMON_ROOT/backend/.venv/Scripts/python.exe}" \\\n'
        '  "/opt/homebrew/bin/python3" \\\n'
        '  "/usr/local/bin/python3"\n'
        "do\n"
        '  if [ -n "$py_cand" ] && [ -f "$py_cand" ] && [ -x "$py_cand" ] && "$py_cand" -c "import rule0" >/dev/null 2>&1; then\n'
        f'    exec "$py_cand" -m rule0.cli guard {guard_args}\n'
        "  fi\n"
        "done\n\n"
        'PY_BIN="python3"\n'
        'if ! command -v "$PY_BIN" >/dev/null 2>&1; then\n'
        '  PY_BIN="python"\n'
        "fi\n"
        f'exec "$PY_BIN" -m rule0.cli guard {guard_args}\n'
    )


def check_hooks_preflight(repo_root: Path, *, mode: str) -> Tuple[Optional[Path], List[str], Optional[str]]:
    """Inspect `.git/hooks/` and `core.hooksPath` before writing hooks.

    Returns `(hooks_dir, notes, error_message)`.
    In `init` mode, existing non-rule0 hooks or non-submodule `core.hooksPath` fail closed.
    In `sync` mode, only already-managed hooks are refreshed; custom hooks are left untouched.
    """
    hooks_dir, core_hooks_path = resolve_git_hooks_dir(repo_root)
    notes: List[str] = []
    if hooks_dir is None:
        notes.append("Not a Git repository; skipped Git hook setup.")
        return None, notes, None

    if core_hooks_path is not None:
        norm = core_hooks_path.replace("\\", "/")
        if norm.startswith(".rule0/") or "/.rule0/" in norm:
            notes.append(f"Preserved existing submodule core.hooksPath ({core_hooks_path}).")
            return None, notes, None
        if mode == "sync":
            notes.append(f"Preserved custom core.hooksPath ({core_hooks_path}); skipped hook overwrite.")
            return None, notes, None
        return (
            None,
            notes,
            f"Refusing to clobber existing core.hooksPath ({core_hooks_path!r}). "
            "Re-run with --skip-hooks and invoke 'rule0 guard --repo-root . --check --check-diff' "
            "from your existing hook manager or .pre-commit-config.yaml.",
        )

    if mode == "init":
        conflicts: List[str] = []
        for hook_name in ("pre-commit", "pre-push"):
            cand = hooks_dir / hook_name
            if (cand.exists() or cand.is_symlink()) and not is_rule0_managed_hook(cand):
                conflicts.append(hook_name)
        if conflicts:
            joined = ", ".join(conflicts)
            return (
                None,
                notes,
                f"Refusing to clobber existing non-rule0 Git hook(s) in {hooks_dir}: {joined}. "
                "Re-run with --skip-hooks and wire 'rule0 guard --repo-root . --check --check-diff' "
                "into your existing hook or .pre-commit-config.yaml.",
            )

    return hooks_dir, notes, None


def write_managed_hooks(hooks_dir: Path, *, only_existing_managed: bool) -> List[str]:
    hooks_dir.mkdir(parents=True, exist_ok=True)
    written: List[str] = []
    for hook_name in ("pre-commit", "pre-push"):
        hook_path = hooks_dir / hook_name
        exists = hook_path.exists() or hook_path.is_symlink()
        if only_existing_managed:
            if not is_rule0_managed_hook(hook_path):
                continue
        elif exists and not is_rule0_managed_hook(hook_path):
            continue
        _atomic_write_text(hook_path, render_managed_hook(hook_name))
        cur_mode = hook_path.stat().st_mode
        hook_path.chmod(cur_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        written.append(hook_name)
    return written
