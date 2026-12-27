"""Local opt-in friction telemetry helpers (`config_core`, `DEC-010`, `#288`)."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
from typing import Any, Dict, Mapping, Optional, Sequence

from rule0._config_models import (
    FRICTION_LOG_FILENAME,
    VALID_FRICTION_OUTCOMES,
    VALID_FRICTION_SOURCES,
    VALID_FRICTION_TOOLS,
    ProjectConfig,
    FIXED_VIOLATION_PREFIXES as _FIXED_VIOLATION_PREFIXES,
    LEADING_CODE_TAG_RE as _LEADING_CODE_TAG_RE,
    SAFE_RULE_CODE_RE as _SAFE_RULE_CODE_RE,
)


def is_friction_telemetry_enabled(config: Optional[ProjectConfig] = None) -> bool:
    """Return True only when opted in via config or ``RULE0_FRICTION_TELEMETRY=1`` (and not disabled via ``RULE0_DISABLE_TELEMETRY=1``)."""
    if os.environ.get("RULE0_DISABLE_TELEMETRY") == "1":
        return False
    if os.environ.get("RULE0_FRICTION_TELEMETRY") == "1":
        return True
    return bool(config is not None and config.rule0.friction_telemetry)


def infer_friction_source(default: str = "manual") -> str:
    """Resolve friction event source from ``RULE0_FRICTION_SOURCE``, ``CI``, or ``default``."""
    raw = os.environ.get("RULE0_FRICTION_SOURCE", "").strip()
    if raw in VALID_FRICTION_SOURCES:
        return raw
    if os.environ.get("CI"):
        return "ci"
    return default if default in VALID_FRICTION_SOURCES else "manual"


def resolve_friction_log_path(repo_root: Path) -> Optional[Path]:
    """Resolve ``<common_gitdir>/rule0_friction.jsonl`` safely for repos and linked worktrees."""
    root = Path(repo_root)
    if not root.exists():
        return None
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--git-common-dir"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=5.0,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    raw_dir = proc.stdout.strip()
    if not raw_dir:
        return None
    git_dir = Path(raw_dir)
    git_dir = git_dir.resolve() if git_dir.is_absolute() else (root / git_dir).resolve()
    if not git_dir.is_dir():
        return None
    return git_dir / FRICTION_LOG_FILENAME


def resolve_friction_branch(repo_root: Path) -> str:
    """Return current Git branch name for friction metadata, or ``'unknown'``."""
    root = Path(repo_root)
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=5.0,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    if proc.returncode != 0:
        return "unknown"
    name = proc.stdout.strip()
    return name[:128] if name else "unknown"


def sanitize_rule_code(raw: str, *, fallback: str = "unspecified") -> str:
    cleaned = " ".join(str(raw).strip().split())
    if cleaned and _SAFE_RULE_CODE_RE.match(cleaned):
        return cleaned
    return fallback


def extract_rule_codes(
    messages: Sequence[str],
    *,
    default_code: str = "unspecified",
) -> Dict[str, int]:
    """Extract metadata-only ``[RuleCode]`` counts without retaining message bodies."""
    counts: Dict[str, int] = {}
    fallback = sanitize_rule_code(default_code, fallback="unspecified")
    for raw_msg in messages:
        text = str(raw_msg).lstrip()
        for prefix in _FIXED_VIOLATION_PREFIXES:
            if text.startswith(prefix):
                text = text[len(prefix) :].lstrip()
                break
        match = _LEADING_CODE_TAG_RE.match(text)
        code = sanitize_rule_code(match.group(1), fallback=fallback) if match else fallback
        counts[code] = counts.get(code, 0) + 1
    return counts


def record_friction_event(
    repo_root: Path,
    *,
    source: str,
    tool: str,
    outcome: str,
    codes: Optional[Mapping[str, int]] = None,
    messages: Optional[Sequence[str]] = None,
    default_code: str = "unspecified",
    branch: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
    ts: Optional[str] = None,
) -> bool:
    """Append one metadata-only JSONL record to ``<common_gitdir>/rule0_friction.jsonl`` if opted in.

    Zero subprocess calls and zero disk I/O when disabled. Never records raw shell commands,
    file contents, source diffs, or credentials.
    """
    if not is_friction_telemetry_enabled(config):
        return False
    if source not in VALID_FRICTION_SOURCES:
        raise ValueError(f"Invalid friction source {source!r}; expected one of {VALID_FRICTION_SOURCES}")
    if tool not in VALID_FRICTION_TOOLS:
        raise ValueError(f"Invalid friction tool {tool!r}; expected one of {VALID_FRICTION_TOOLS}")
    if outcome not in VALID_FRICTION_OUTCOMES:
        raise ValueError(f"Invalid friction outcome {outcome!r}; expected one of {VALID_FRICTION_OUTCOMES}")

    log_path = resolve_friction_log_path(repo_root)
    if log_path is None:
        return False

    safe_codes: Dict[str, int] = {}
    if codes:
        for raw_k, raw_v in codes.items():
            if isinstance(raw_v, bool) or not isinstance(raw_v, int) or raw_v <= 0:
                continue
            key = sanitize_rule_code(raw_k, fallback="unspecified")
            safe_codes[key] = safe_codes.get(key, 0) + raw_v
    if messages:
        for key, cnt in extract_rule_codes(messages, default_code=default_code).items():
            safe_codes[key] = safe_codes.get(key, 0) + cnt

    branch_name = (branch or "").strip()[:128] or resolve_friction_branch(repo_root)
    timestamp = ts.strip() if ts and ts.strip() else datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    record: Dict[str, Any] = {
        "ts": timestamp,
        "branch": branch_name,
        "source": source,
        "tool": tool,
        "outcome": outcome,
        "codes": dict(sorted(safe_codes.items())),
    }
    raw_model = os.environ.get("RULE0_MODEL", "").strip()
    if raw_model:
        record["model"] = raw_model[:128]

    line_bytes = (json.dumps(record, separators=(",", ":"), ensure_ascii=True) + "\n").encode("utf-8")
    try:
        fd = os.open(str(log_path), os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
        try:
            os.write(fd, line_bytes)
        finally:
            os.close(fd)
    except OSError:
        return False
    return True
