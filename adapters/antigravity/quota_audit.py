"""Read-only quota, context-size, and prompt-cache efficiency audit for Antigravity transcripts.

Parses local Antigravity `transcript.jsonl` logs under:
  `<brain_dir>/<conversation_id>/.system_generated/logs/transcript.jsonl`

Supports:
  - Single-conversation inspection (`--conversation-id`, `$ANTIGRAVITY_CONVERSATION_ID`, or
    `--transcript-path`) with optional `--include-children` subagent/swarm discovery (via
    transcript inspection plus optional local `ConversationService` HTTP+JSON metadata when
    `$ANTIGRAVITY_LS_ADDRESS` is set, falling back cleanly to transcript-only mode).
  - Rolling time-window burst inspection across `<brain_dir>` (`--hours` / `--days`).
  - Fail-closed exits on missing, unreadable, or malformed explicit targets, and clean
    `skipped` exit `0` when invoked without an explicit target outside Antigravity.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import json
import math
import os
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple
import urllib.error
import urllib.request

sys.dont_write_bytecode = True

DEFAULT_COMPACT_THRESHOLD_TOKENS = 200_000
DEFAULT_COLD_RELOAD_WARN_PCT = 40.0
DEFAULT_COLD_RELOAD_MIN_TOKENS = 20_000
DEFAULT_LS_TIMEOUT_SECONDS = 2.0
TRANSCRIPT_RELPATH = Path(".system_generated") / "logs" / "transcript.jsonl"
CHECKPOINT_MODEL_LABEL = "(system/checkpoint)"
UNKNOWN_MODEL_LABEL = "(unknown)"

_SAFE_CONVERSATION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_CHILD_ID_JSON_FIELD_RE = re.compile(
    r'"(?:conversation_id|conversationId|child_conversation_id|childConversationId|subagent_id|subagentId)"'
    r'\s*:\s*"([A-Za-z0-9][A-Za-z0-9._-]{0,127})"'
)
_BRAIN_URI_ID_RE = re.compile(
    r"/brain/([A-Za-z0-9][A-Za-z0-9._-]{0,127})/\.system_generated/logs/transcript\.jsonl"
)
_COMPLETED_AT_SPLIT_RE = re.compile(
    r"^Created At:\s*[^\n]+\nCompleted At:\s*[^\n]+\n",
    re.MULTILINE,
)


class QuotaAuditError(RuntimeError):
    """Raised fail-closed when inputs, target paths, or transcript JSONL records are invalid."""


@dataclass(frozen=True)
class UsageTurn:
    """Normalized token-usage turn extracted from a `transcript.jsonl` entry."""

    step_index: int
    model: str
    uncached_input_tokens: int
    cached_input_tokens: int
    output_tokens: int
    timestamp: Optional[datetime]

    @property
    def context_tokens(self) -> int:
        return self.uncached_input_tokens + self.cached_input_tokens


@dataclass
class ModelTotals:
    """Aggregated token and turn counters for a single model identifier."""

    turns: int = 0
    uncached_input_tokens: int = 0
    cached_input_tokens: int = 0
    output_tokens: int = 0
    cold_reload_turns: int = 0
    cold_reload_input_tokens: int = 0

    def to_dict(self) -> Dict[str, Any]:
        total_in = self.uncached_input_tokens + self.cached_input_tokens
        hit_pct = round(100.0 * self.cached_input_tokens / total_in, 2) if total_in > 0 else 0.0
        return {
            "turns": self.turns,
            "uncached_input_tokens": self.uncached_input_tokens,
            "cached_input_tokens": self.cached_input_tokens,
            "total_input_tokens": total_in,
            "output_tokens": self.output_tokens,
            "cache_hit_pct": hit_pct,
            "cold_reload_turns": self.cold_reload_turns,
            "cold_reload_input_tokens": self.cold_reload_input_tokens,
        }


@dataclass
class ParsedTranscript:
    """Parsed usage turns, child references, and metadata for one conversation transcript."""

    conversation_id: str
    transcript_path: Path
    role: str
    file_mtime: datetime
    turns: List[UsageTurn] = field(default_factory=list)
    referenced_child_ids: List[str] = field(default_factory=list)
    malformed_errors: List[Dict[str, Any]] = field(default_factory=list)
    title: str = ""
    run_state: str = ""


def _reject_bad_json_constant(const_str: str) -> Any:
    raise ValueError(f"Non-finite JSON constant is invalid in JSONL: {const_str!r}")


def validate_conversation_id(raw_id: str) -> str:
    """Validate that a conversation identifier is a single safe directory name."""
    cid = raw_id.strip()
    if not cid or cid in {".", ".."} or "/" in cid or "\\" in cid or not _SAFE_CONVERSATION_ID_RE.match(cid):
        raise QuotaAuditError(f"Invalid conversation ID: {raw_id!r}")
    return cid


def resolve_brain_dir(
    cli_brain_dir: Optional[str],
    env: Mapping[str, str],
) -> Path:
    """Resolve `<brain_dir>` from CLI flag, environment override, or `Path.home()`."""
    if cli_brain_dir is not None and cli_brain_dir.strip():
        return Path(cli_brain_dir.strip()).expanduser()
    env_brain = env.get("ANTIGRAVITY_BRAIN_DIR", "").strip()
    if env_brain:
        return Path(env_brain).expanduser()
    env_app_data = env.get("ANTIGRAVITY_APP_DATA_DIR", "").strip()
    if env_app_data:
        return Path(env_app_data).expanduser() / "brain"
    return Path.home() / ".gemini" / "antigravity" / "brain"


def parse_rfc3339_timestamp(raw: Any) -> Optional[datetime]:
    """Parse an ISO-8601 / RFC 3339 timestamp string into a UTC-aware `datetime`."""
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    norm = f"{text[:-1]}+00:00" if text.endswith(("Z", "z")) else text
    try:
        dt = datetime.fromisoformat(norm)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _require_nonneg_token_int(raw: Any, field_name: str, path: Path, lineno: int) -> int:
    if raw is None:
        return 0
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        raise ValueError(
            f"{path}:{lineno}: field {field_name!r} must be a non-negative integer, got {raw!r}"
        )
    return raw


def _extract_usage_turn(
    record: Mapping[str, Any],
    *,
    path: Path,
    lineno: int,
    fallback_index: int,
) -> Optional[UsageTurn]:
    token_keys = ("input_tokens", "cache_read_tokens", "output_tokens")
    token_container: Optional[Mapping[str, Any]] = None
    if any(record.get(k) is not None for k in token_keys):
        token_container = record
    else:
        nested = record.get("usage")
        if isinstance(nested, Mapping) and any(nested.get(k) is not None for k in token_keys):
            token_container = nested
    if token_container is None:
        return None

    uncached_in = _require_nonneg_token_int(token_container.get("input_tokens"), "input_tokens", path, lineno)
    cached_in = _require_nonneg_token_int(
        token_container.get("cache_read_tokens"),
        "cache_read_tokens",
        path,
        lineno,
    )
    out_tok = _require_nonneg_token_int(token_container.get("output_tokens"), "output_tokens", path, lineno)

    raw_model = record.get("model")
    if isinstance(raw_model, str) and raw_model.strip():
        model = raw_model.strip()
    elif record.get("type") == "CHECKPOINT":
        model = CHECKPOINT_MODEL_LABEL
    else:
        model = UNKNOWN_MODEL_LABEL

    raw_step = record.get("step_index")
    step_idx = raw_step if (isinstance(raw_step, int) and not isinstance(raw_step, bool)) else fallback_index
    ts = parse_rfc3339_timestamp(record.get("created_at") or record.get("timestamp"))
    return UsageTurn(
        step_index=step_idx,
        model=model,
        uncached_input_tokens=uncached_in,
        cached_input_tokens=cached_in,
        output_tokens=out_tok,
        timestamp=ts,
    )


def _strip_tool_timing_prefix(content: str) -> str:
    return _COMPLETED_AT_SPLIT_RE.sub("", content, count=1)


def _is_non_spawning_tool_output(body: str) -> bool:
    """Exclude `read_file` and `run_command` stdout blocks from child-ID scraping."""
    if body.startswith("Showing lines "):
        return True
    if body.startswith("Command exited with code ") or "\nCommand output:\n" in body[:200]:
        return True
    if body.startswith("The tool's output was truncated"):
        return True
    return False


def _extract_child_ids_from_record(
    record: Mapping[str, Any],
    *,
    self_id: str,
) -> List[str]:
    found: List[str] = []
    seen: Set[str] = set()

    def _add_candidate(raw_val: Any) -> None:
        if not isinstance(raw_val, str):
            return
        cand = raw_val.strip()
        if not cand or cand == self_id or cand in seen:
            return
        if _SAFE_CONVERSATION_ID_RE.match(cand):
            seen.add(cand)
            found.append(cand)

    rec_type = str(record.get("type", ""))
    rec_source = str(record.get("source", ""))
    if rec_source == "USER_EXPLICIT" or rec_type in {"USER_INPUT", "SYSTEM_MESSAGE"}:
        return found

    for direct_key in ("child_conversation_id", "childConversationId", "subagent_id", "subagentId"):
        _add_candidate(record.get(direct_key))

    for nested_key in ("result", "output"):
        nested_obj = record.get(nested_key)
        if isinstance(nested_obj, Mapping):
            for id_key in (
                "conversation_id",
                "conversationId",
                "child_conversation_id",
                "childConversationId",
                "subagent_id",
                "subagentId",
            ):
                _add_candidate(nested_obj.get(id_key))

    tool_calls = record.get("tool_calls")
    if isinstance(tool_calls, list):
        for tc in tool_calls:
            if not isinstance(tc, Mapping):
                continue
            if tc.get("name") not in {"invoke_subagent", "swarm", "wait_subagent", "send_message"}:
                continue
            args = tc.get("args")
            if isinstance(args, Mapping):
                for id_key in (
                    "conversation_id",
                    "conversationId",
                    "child_conversation_id",
                    "childConversationId",
                    "subagent_id",
                    "subagentId",
                ):
                    val = args.get(id_key)
                    if isinstance(val, str):
                        _add_candidate(val.strip('"'))

    raw_content = record.get("content")
    if isinstance(raw_content, str) and raw_content.strip():
        body = _strip_tool_timing_prefix(raw_content).lstrip()
        if not _is_non_spawning_tool_output(body):
            is_spawner_payload = (
                body.startswith("Created the following subagent:")
                or body.startswith("{")
            )
            if is_spawner_payload:
                for match in _CHILD_ID_JSON_FIELD_RE.finditer(body):
                    _add_candidate(match.group(1))
                for uri_match in _BRAIN_URI_ID_RE.finditer(body):
                    _add_candidate(uri_match.group(1))

    return found


def _infer_conversation_id_from_path(transcript_path: Path, brain_dir: Path) -> str:
    try:
        rel = transcript_path.resolve().relative_to(brain_dir.resolve())
        parts = rel.parts
        if len(parts) >= 4 and parts[1:4] == (".system_generated", "logs", "transcript.jsonl"):
            return parts[0]
    except (OSError, ValueError):
        return transcript_path.stem
    return transcript_path.parent.name or transcript_path.stem


def parse_transcript_file(
    transcript_path: Path,
    *,
    conversation_id: str,
    role: str,
    skip_malformed_lines: bool = False,
    cutoff_utc: Optional[datetime] = None,
) -> ParsedTranscript:
    """Read and parse a single `transcript.jsonl` file strictly read-only."""
    if not transcript_path.exists():
        raise QuotaAuditError(f"Transcript file does not exist: {transcript_path}")
    if not transcript_path.is_file():
        raise QuotaAuditError(f"Transcript path is not a regular file: {transcript_path}")

    try:
        st = transcript_path.stat()
        raw_text = transcript_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise QuotaAuditError(f"Failed reading transcript {transcript_path}: {exc}") from exc

    file_mtime = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc)
    parsed = ParsedTranscript(
        conversation_id=conversation_id,
        transcript_path=transcript_path,
        role=role,
        file_mtime=file_mtime,
    )
    seen_children: Set[str] = set()

    for lineno, raw_line in enumerate(raw_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            record = json.loads(stripped, parse_constant=_reject_bad_json_constant)
            if not isinstance(record, dict):
                raise ValueError(f"Expected JSON object on line {lineno}, got {type(record).__name__}")
            turn = _extract_usage_turn(
                record,
                path=transcript_path,
                lineno=lineno,
                fallback_index=lineno - 1,
            )
        except (json.JSONDecodeError, ValueError) as exc:
            if not skip_malformed_lines:
                raise QuotaAuditError(f"Malformed JSONL in {transcript_path}:{lineno}: {exc}") from exc
            parsed.malformed_errors.append(
                {
                    "file": str(transcript_path),
                    "line": lineno,
                    "error": str(exc),
                }
            )
            continue

        for child_id in _extract_child_ids_from_record(record, self_id=conversation_id):
            if child_id not in seen_children:
                seen_children.add(child_id)
                parsed.referenced_child_ids.append(child_id)

        if turn is not None:
            effective_ts = turn.timestamp if turn.timestamp is not None else file_mtime
            if cutoff_utc is None or effective_ts >= cutoff_utc:
                parsed.turns.append(turn)

    return parsed


def _call_conversation_service(
    ls_address: str,
    csrf_token: str,
    method: str,
    payload: Mapping[str, Any],
    *,
    timeout_seconds: float = DEFAULT_LS_TIMEOUT_SECONDS,
) -> Dict[str, Any]:
    """Call local Antigravity `ConversationService/<method>` over Connect HTTP+JSON."""
    clean_addr = ls_address.strip()
    if clean_addr.startswith(("http://", "https://")):
        base_url = clean_addr.rstrip("/")
    else:
        base_url = f"http://{clean_addr}"
    url = f"{base_url}/product.v1.ConversationService/{method}"
    headers = {
        "Content-Type": "application/json",
        "Connect-Protocol-Version": "1",
    }
    if csrf_token:
        headers["x-antigravity-csrf-token"] = csrf_token
    req = urllib.request.Request(
        url,
        data=json.dumps(dict(payload)).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
        raw_body = resp.read().decode("utf-8")
    doc = json.loads(raw_body, parse_constant=_reject_bad_json_constant)
    if not isinstance(doc, dict):
        raise ValueError(f"ConversationService/{method} returned non-object JSON")
    return doc


def _unwrap_conversation_obj(doc: Mapping[str, Any]) -> Mapping[str, Any]:
    inner = doc.get("conversation")
    if isinstance(inner, Mapping) and isinstance(inner.get("id"), str):
        return inner
    return doc


def _extract_conv_metadata(conv_obj: Mapping[str, Any]) -> Tuple[str, str, Optional[str], List[str]]:
    """Return `(title, run_state, parent_id, explicit_child_ids)` from a `Conversation` payload."""
    annotations = conv_obj.get("annotations")
    state = conv_obj.get("state")
    metadata = conv_obj.get("metadata")

    title = ""
    if isinstance(annotations, Mapping) and isinstance(annotations.get("title"), str):
        title = annotations["title"].strip()
    if not title and isinstance(state, Mapping) and isinstance(state.get("summary"), str):
        title = state["summary"].strip()

    run_state = ""
    if isinstance(state, Mapping) and isinstance(state.get("runState"), str):
        run_state = state["runState"].strip()

    parent_id: Optional[str] = None
    if isinstance(metadata, Mapping) and isinstance(metadata.get("parentConversationId"), str):
        raw_parent = metadata["parentConversationId"].strip()
        if raw_parent:
            parent_id = raw_parent

    explicit_children: List[str] = []
    for list_key in ("childConversationIds", "subagentConversationIds", "children"):
        raw_list = conv_obj.get(list_key)
        if not isinstance(raw_list, list) and isinstance(metadata, Mapping):
            raw_list = metadata.get(list_key)
        if isinstance(raw_list, list):
            for item in raw_list:
                if isinstance(item, str) and _SAFE_CONVERSATION_ID_RE.match(item.strip()):
                    explicit_children.append(item.strip())
                elif isinstance(item, Mapping) and isinstance(item.get("id"), str):
                    cand = item["id"].strip()
                    if _SAFE_CONVERSATION_ID_RE.match(cand):
                        explicit_children.append(cand)

    return title, run_state, parent_id, explicit_children


def _list_ls_children_for_parent(
    ls_address: str,
    csrf_token: str,
    parent_id: str,
    *,
    brain_dir: Path,
    parent_mtime: datetime,
    ls_warnings: List[str],
    conv_meta_cache: Dict[str, Tuple[str, str, Optional[str], List[str]]],
    timeout_seconds: float,
) -> Tuple[List[str], bool]:
    """Query `ConversationService` (`GetConversation` + `ListConversations`) for child IDs."""
    ls_ok = False
    discovered: List[str] = []
    seen: Set[str] = set()

    def _remember(cid: str) -> None:
        if cid != parent_id and cid not in seen and _SAFE_CONVERSATION_ID_RE.match(cid):
            seen.add(cid)
            discovered.append(cid)

    try:
        parent_doc = _call_conversation_service(
            ls_address,
            csrf_token,
            "GetConversation",
            {"conversationId": parent_id},
            timeout_seconds=timeout_seconds,
        )
        parent_conv = _unwrap_conversation_obj(parent_doc)
        meta = _extract_conv_metadata(parent_conv)
        conv_meta_cache[parent_id] = meta
        ls_ok = True
        for cid in meta[3]:
            _remember(cid)
    except (
        urllib.error.HTTPError,
        urllib.error.URLError,
        TimeoutError,
        OSError,
        json.JSONDecodeError,
        ValueError,
    ) as exc:
        ls_warnings.append(f"ConversationService/GetConversation({parent_id}) unavailable: {exc}")
        return [], False

    list_succeeded = False
    page_token = ""
    for _ in range(10):
        req_body: Dict[str, Any] = {
            "parentConversationId": parent_id,
            "includeArchived": True,
            "pageSize": 100,
        }
        if page_token:
            req_body["pageToken"] = page_token
        try:
            list_doc = _call_conversation_service(
                ls_address,
                csrf_token,
                "ListConversations",
                req_body,
                timeout_seconds=timeout_seconds,
            )
            list_succeeded = True
        except (
            urllib.error.HTTPError,
            urllib.error.URLError,
            TimeoutError,
            OSError,
            json.JSONDecodeError,
            ValueError,
        ) as exc:
            ls_warnings.append(f"ConversationService/ListConversations({parent_id}) unavailable: {exc}")
            break

        convs = list_doc.get("conversations")
        if isinstance(convs, list):
            for c_item in convs:
                if not isinstance(c_item, Mapping):
                    continue
                raw_cid = c_item.get("id")
                if isinstance(raw_cid, str) and raw_cid.strip():
                    cid = raw_cid.strip()
                    conv_meta_cache[cid] = _extract_conv_metadata(c_item)
                    _remember(cid)
        next_tok = list_doc.get("nextPageToken")
        if isinstance(next_tok, str) and next_tok.strip():
            page_token = next_tok.strip()
        else:
            break

    # Fallback when a server/mock implements GetConversation but not ListConversations:
    # check local sibling transcripts modified around or after the parent transcript.
    if not list_succeeded and brain_dir.is_dir():
        min_epoch = parent_mtime.timestamp() - 3600.0
        for entry in sorted(brain_dir.iterdir(), key=lambda p: p.name):
            if not entry.is_dir() or entry.name == parent_id or not _SAFE_CONVERSATION_ID_RE.match(entry.name):
                continue
            cand_transcript = entry / TRANSCRIPT_RELPATH
            if not cand_transcript.is_file():
                continue
            try:
                if cand_transcript.stat().st_mtime < min_epoch:
                    continue
            except OSError:
                continue
            try:
                c_doc = _call_conversation_service(
                    ls_address,
                    csrf_token,
                    "GetConversation",
                    {"conversationId": entry.name},
                    timeout_seconds=timeout_seconds,
                )
                c_meta = _extract_conv_metadata(_unwrap_conversation_obj(c_doc))
                conv_meta_cache[entry.name] = c_meta
                if c_meta[2] == parent_id:
                    _remember(entry.name)
            except (
                urllib.error.HTTPError,
                urllib.error.URLError,
                TimeoutError,
                OSError,
                json.JSONDecodeError,
                ValueError,
            ) as exc:
                ls_warnings.append(f"ConversationService/GetConversation({entry.name}) failed: {exc}")

    return discovered, ls_ok


def _summarize_conversation(
    item: ParsedTranscript,
    *,
    cold_reload_min_tokens: int,
) -> Dict[str, Any]:
    uncached = sum(t.uncached_input_tokens for t in item.turns)
    cached = sum(t.cached_input_tokens for t in item.turns)
    total_in = uncached + cached
    out_tok = sum(t.output_tokens for t in item.turns)
    latest_ctx = item.turns[-1].context_tokens if item.turns else 0
    peak_ctx = max((t.context_tokens for t in item.turns), default=0)
    cold_turns = [
        t for t in item.turns if t.cached_input_tokens == 0 and t.uncached_input_tokens > cold_reload_min_tokens
    ]
    cold_tok = sum(t.uncached_input_tokens for t in cold_turns)
    hit_pct = round(100.0 * cached / total_in, 2) if total_in > 0 else 0.0
    cold_pct = round(100.0 * cold_tok / uncached, 2) if uncached > 0 else 0.0
    res: Dict[str, Any] = {
        "conversation_id": item.conversation_id,
        "role": item.role,
        "transcript_path": str(item.transcript_path),
        "turns": len(item.turns),
        "latest_context_tokens": latest_ctx,
        "peak_context_tokens": peak_ctx,
        "uncached_input_tokens": uncached,
        "cached_input_tokens": cached,
        "total_input_tokens": total_in,
        "output_tokens": out_tok,
        "cache_hit_pct": hit_pct,
        "cold_reload_turns": len(cold_turns),
        "cold_reload_input_tokens": cold_tok,
        "cold_reload_share_pct": cold_pct,
    }
    if item.title:
        res["title"] = item.title
    if item.run_state:
        res["run_state"] = item.run_state
    return res


def _build_aggregate_report(
    *,
    audit_kind: str,
    brain_dir: Path,
    target_conversation_id: Optional[str],
    include_children: bool,
    child_discovery_source: Optional[str],
    window_hours: Optional[float],
    compact_threshold: int,
    cold_reload_warn_pct: float,
    cold_reload_min_tokens: int,
    transcripts: Sequence[ParsedTranscript],
    ls_warnings: Sequence[str],
) -> Dict[str, Any]:
    by_model_acc: Dict[str, ModelTotals] = {}
    all_turns: List[UsageTurn] = []
    malformed_errors: List[Dict[str, Any]] = []

    for tr in transcripts:
        malformed_errors.extend(tr.malformed_errors)
        for turn in tr.turns:
            all_turns.append(turn)
            bucket = by_model_acc.setdefault(turn.model, ModelTotals())
            bucket.turns += 1
            bucket.uncached_input_tokens += turn.uncached_input_tokens
            bucket.cached_input_tokens += turn.cached_input_tokens
            bucket.output_tokens += turn.output_tokens
            if turn.cached_input_tokens == 0 and turn.uncached_input_tokens > cold_reload_min_tokens:
                bucket.cold_reload_turns += 1
                bucket.cold_reload_input_tokens += turn.uncached_input_tokens

    uncached_in = sum(t.uncached_input_tokens for t in all_turns)
    cached_in = sum(t.cached_input_tokens for t in all_turns)
    total_in = uncached_in + cached_in
    out_tok = sum(t.output_tokens for t in all_turns)
    cache_hit_pct = round(100.0 * cached_in / total_in, 2) if total_in > 0 else 0.0

    large_turns = [t for t in all_turns if t.context_tokens > cold_reload_min_tokens]
    cold_turns = [
        t for t in all_turns if t.cached_input_tokens == 0 and t.uncached_input_tokens > cold_reload_min_tokens
    ]
    cold_in_tok = sum(t.uncached_input_tokens for t in cold_turns)
    cold_share_pct = round(100.0 * cold_in_tok / uncached_in, 2) if uncached_in > 0 else 0.0
    cold_turn_share_pct = round(100.0 * len(cold_turns) / len(large_turns), 2) if large_turns else 0.0

    conv_summaries = [
        _summarize_conversation(tr, cold_reload_min_tokens=cold_reload_min_tokens)
        for tr in transcripts
    ]
    peak_ctx = max((c["peak_context_tokens"] for c in conv_summaries), default=0)
    max_session_latest_ctx = max((c["latest_context_tokens"] for c in conv_summaries), default=0)

    if audit_kind == "conversation" and conv_summaries:
        latest_ctx = int(conv_summaries[0]["latest_context_tokens"])
    elif conv_summaries:
        # Most recently active conversation in the rolling window
        def _last_activity_key(tr: ParsedTranscript) -> Tuple[datetime, str]:
            last_turn_ts = next((t.timestamp for t in reversed(tr.turns) if t.timestamp is not None), None)
            return (last_turn_ts or tr.file_mtime, tr.conversation_id)

        newest_tr = max(transcripts, key=_last_activity_key)
        latest_ctx = newest_tr.turns[-1].context_tokens if newest_tr.turns else 0
    else:
        latest_ctx = 0

    warning_codes: List[str] = []
    warnings: List[str] = []

    over_threshold_convs = [
        c for c in conv_summaries if int(c["latest_context_tokens"]) > compact_threshold
    ]
    if latest_ctx > compact_threshold or over_threshold_convs:
        warning_codes.append("context_threshold_exceeded")
        flagged_ctx = max(latest_ctx, max_session_latest_ctx)
        flagged_ids = ", ".join(str(c["conversation_id"]) for c in over_threshold_convs[:3])
        id_suffix = f" (session(s): {flagged_ids})" if flagged_ids else ""
        warnings.append(
            f"[ContextThreshold] Current context size {flagged_ctx:,} tok{id_suffix} exceeds "
            f"--compact-threshold ({compact_threshold:,} tok). Run `ssc` and roll over to a fresh tab "
            "with the Next-Session Handoff Prompt by default (reserve `/compact` strictly for an "
            "active mid-wave `/swarm`)."
        )

    if uncached_in > 0 and cold_share_pct > cold_reload_warn_pct:
        warning_codes.append("cold_reload_share_exceeded")
        non_system_models = sorted(m for m in by_model_acc if m != CHECKPOINT_MODEL_LABEL)
        multi_model_hint = (
            f" Multiple models detected ({', '.join(non_system_models)}); two-model Plan-Execute "
            "Orchestrator handoffs evict prompt cache on model switches."
            if len(non_system_models) >= 2
            else " Likely two-model Plan-Execute Orchestrator handoffs or short-TTL idle cache eviction."
        )
        warnings.append(
            f"[ColdReloadShare] {cold_share_pct:.1f}% of uncached input tokens "
            f"({cold_in_tok:,} / {uncached_in:,} tok across {len(cold_turns)} cache=0 turn(s) "
            f">{cold_reload_min_tokens:,} tok) came from cold reloads "
            f"(warn threshold: {cold_reload_warn_pct:.1f}%).{multi_model_hint} "
            "Prefer a standalone single model in a fresh tab when cache efficiency matters."
        )

    by_model_sorted = {
        model_name: by_model_acc[model_name].to_dict()
        for model_name in sorted(by_model_acc)
    }

    return {
        "status": "ok",
        "mode": audit_kind,
        "brain_dir": str(brain_dir),
        "target_conversation_id": target_conversation_id,
        "include_children": include_children,
        "child_discovery_source": child_discovery_source,
        "window_hours": round(window_hours, 4) if window_hours is not None else None,
        "thresholds": {
            "compact_threshold_tokens": compact_threshold,
            "cold_reload_warn_pct": cold_reload_warn_pct,
            "cold_reload_min_tokens": cold_reload_min_tokens,
        },
        "conversations_scanned": len(transcripts),
        "turns": len(all_turns),
        "latest_context_tokens": latest_ctx,
        "max_session_latest_context_tokens": max_session_latest_ctx,
        "peak_context_tokens": peak_ctx,
        "uncached_input_tokens": uncached_in,
        "cached_input_tokens": cached_in,
        "total_input_tokens": total_in,
        "output_tokens": out_tok,
        "cache_hit_pct": cache_hit_pct,
        "cold_reload_turns": len(cold_turns),
        "large_prompt_turns": len(large_turns),
        "cold_reload_input_tokens": cold_in_tok,
        "cold_reload_share_pct": cold_share_pct,
        "cold_reload_turn_share_pct": cold_turn_share_pct,
        "malformed_lines": len(malformed_errors),
        "malformed_errors": malformed_errors,
        "ls_warnings": list(ls_warnings),
        "warning_codes": warning_codes,
        "warnings": warnings,
        "by_model": by_model_sorted,
        "conversations": conv_summaries,
    }


def format_human_report(report: Mapping[str, Any]) -> str:
    """Format an audit report dictionary as a deterministic human-readable text summary."""
    if report.get("status") == "skipped":
        return f"Antigravity Quota Audit: skipped ({report.get('reason', 'outside Antigravity')})"

    audit_kind = report.get("mode")
    n_convs = int(report.get("conversations_scanned", 0))
    n_turns = int(report.get("turns", 0))
    if audit_kind == "window":
        win_h = float(report.get("window_hours") or 0.0)
        scope_label = f"rolling {win_h:g}h window | {n_convs} session(s) | {n_turns} turn(s)"
    else:
        target_id = report.get("target_conversation_id") or "transcript"
        children_tag = f" + {max(0, n_convs - 1)} child(ren)" if report.get("include_children") else ""
        scope_label = f"conversation {target_id}{children_tag} | {n_turns} turn(s)"

    thresholds = report.get("thresholds") if isinstance(report.get("thresholds"), Mapping) else {}
    compact_thresh = int(thresholds.get("compact_threshold_tokens", DEFAULT_COMPACT_THRESHOLD_TOKENS))
    cold_warn_pct = float(thresholds.get("cold_reload_warn_pct", DEFAULT_COLD_RELOAD_WARN_PCT))
    cold_min_tok = int(thresholds.get("cold_reload_min_tokens", DEFAULT_COLD_RELOAD_MIN_TOKENS))

    latest_ctx = int(report.get("latest_context_tokens", 0))
    max_latest_ctx = int(report.get("max_session_latest_context_tokens", latest_ctx))
    peak_ctx = int(report.get("peak_context_tokens", 0))
    ctx_status = "OVER THRESHOLD" if max(latest_ctx, max_latest_ctx) > compact_thresh else "OK"

    uncached_in = int(report.get("uncached_input_tokens", 0))
    cached_in = int(report.get("cached_input_tokens", 0))
    total_in = int(report.get("total_input_tokens", 0))
    out_tok = int(report.get("output_tokens", 0))
    hit_pct = float(report.get("cache_hit_pct", 0.0))

    cold_tok = int(report.get("cold_reload_input_tokens", 0))
    cold_turns = int(report.get("cold_reload_turns", 0))
    large_turns = int(report.get("large_prompt_turns", 0))
    cold_pct = float(report.get("cold_reload_share_pct", 0.0))

    if max_latest_ctx > latest_ctx:
        ctx_line = (
            f"  Context (latest / max-active / peak): {latest_ctx:,} / {max_latest_ctx:,} / {peak_ctx:,} tok "
            f"(rollover threshold: {compact_thresh:,} tok - {ctx_status})"
        )
    else:
        ctx_line = (
            f"  Context (latest / peak): {latest_ctx:,} / {peak_ctx:,} tok "
            f"(rollover threshold: {compact_thresh:,} tok - {ctx_status})"
        )

    lines = [
        f"Antigravity Quota & Cache Audit ({scope_label})",
        ctx_line,
        (
            f"  Input tokens:            {uncached_in:,} uncached + {cached_in:,} cached "
            f"= {total_in:,} total (cache hit: {hit_pct:.1f}%)"
        ),
        f"  Output tokens:           {out_tok:,} tok",
        (
            f"  Cold reloads (>{cold_min_tok:,}):  {cold_tok:,} uncached tok across "
            f"{cold_turns}/{large_turns} large turn(s) "
            f"({cold_pct:.1f}% of uncached input; warn > {cold_warn_pct:.1f}%)"
        ),
    ]

    by_model = report.get("by_model")
    if isinstance(by_model, Mapping) and by_model:
        lines.append("  Per-model breakdown:")
        width = max(len(str(m)) for m in by_model)
        for model_name, stats in by_model.items():
            if not isinstance(stats, Mapping):
                continue
            lines.append(
                f"    {str(model_name):<{width}}  "
                f"turns={int(stats.get('turns', 0))}  "
                f"uncached_in={int(stats.get('uncached_input_tokens', 0)):,}  "
                f"cached_in={int(stats.get('cached_input_tokens', 0)):,}  "
                f"hit={float(stats.get('cache_hit_pct', 0.0)):.1f}%  "
                f"out={int(stats.get('output_tokens', 0)):,}"
            )
    else:
        lines.append("  Per-model breakdown:     none")

    malformed_count = int(report.get("malformed_lines", 0))
    if malformed_count > 0:
        lines.append(f"  Malformed lines skipped: {malformed_count}")

    warnings = report.get("warnings")
    if isinstance(warnings, list) and warnings:
        lines.append("  Advisories:")
        for w in warnings:
            lines.append(f"    - {w}")
    else:
        lines.append("  Advisories:              none")

    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    """Build the `argparse.ArgumentParser` for `quota_audit.py`."""
    parser = argparse.ArgumentParser(
        description="Read-only Antigravity session transcript quota and cache-efficiency audit.",
    )
    target_group = parser.add_mutually_exclusive_group()
    target_group.add_argument(
        "--conversation-id",
        default=None,
        help="Inspect a specific conversation ID under <brain-dir>/<id>/.system_generated/logs/transcript.jsonl.",
    )
    target_group.add_argument(
        "--transcript-path",
        default=None,
        help="Inspect an explicit path to a transcript.jsonl file.",
    )
    target_group.add_argument(
        "--hours",
        type=float,
        default=None,
        help="Inspect all local session transcripts active within the last N hours (e.g. --hours 5).",
    )
    target_group.add_argument(
        "--days",
        type=float,
        default=None,
        help="Inspect all local session transcripts active within the last N days (e.g. --days 1).",
    )

    parser.add_argument(
        "--brain-dir",
        default=None,
        help="Override Antigravity brain directory (default: $ANTIGRAVITY_BRAIN_DIR or ~/.gemini/antigravity/brain).",
    )
    parser.add_argument(
        "--include-children",
        action="store_true",
        help="Include child subagent and swarm worker transcripts in single-conversation mode.",
    )
    parser.add_argument(
        "--compact-threshold",
        type=int,
        default=DEFAULT_COMPACT_THRESHOLD_TOKENS,
        help=f"Context rollover / /compact advisory threshold in tokens (default: {DEFAULT_COMPACT_THRESHOLD_TOKENS}).",
    )
    parser.add_argument(
        "--cold-reload-warn-pct",
        type=float,
        default=DEFAULT_COLD_RELOAD_WARN_PCT,
        help=f"Cold-reload share warning threshold percentage (default: {DEFAULT_COLD_RELOAD_WARN_PCT}).",
    )
    parser.add_argument(
        "--cold-reload-min-tokens",
        type=int,
        default=DEFAULT_COLD_RELOAD_MIN_TOKENS,
        help=f"Minimum uncached prompt tokens to classify a cache=0 turn as a cold reload (default: {DEFAULT_COLD_RELOAD_MIN_TOKENS}).",
    )
    parser.add_argument(
        "--skip-malformed-lines",
        action="store_true",
        help="Record and skip malformed JSONL lines instead of failing closed.",
    )
    parser.add_argument(
        "--ls-timeout",
        type=float,
        default=DEFAULT_LS_TIMEOUT_SECONDS,
        help=f"Timeout in seconds for local ConversationService requests (default: {DEFAULT_LS_TIMEOUT_SECONDS}).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON output.",
    )
    return parser


def _validate_cli_thresholds(args: argparse.Namespace) -> Optional[float]:
    if args.compact_threshold <= 0:
        raise QuotaAuditError(f"--compact-threshold must be > 0, got {args.compact_threshold}")
    if not math.isfinite(args.cold_reload_warn_pct) or not (0.0 <= args.cold_reload_warn_pct <= 100.0):
        raise QuotaAuditError(
            f"--cold-reload-warn-pct must be between 0 and 100, got {args.cold_reload_warn_pct}"
        )
    if args.cold_reload_min_tokens < 0:
        raise QuotaAuditError(
            f"--cold-reload-min-tokens must be >= 0, got {args.cold_reload_min_tokens}"
        )
    if not math.isfinite(args.ls_timeout) or args.ls_timeout <= 0.0:
        raise QuotaAuditError(f"--ls-timeout must be > 0, got {args.ls_timeout}")

    window_hours: Optional[float] = None
    if args.hours is not None:
        if not math.isfinite(args.hours) or args.hours <= 0.0:
            raise QuotaAuditError(f"--hours must be a finite number > 0, got {args.hours}")
        window_hours = float(args.hours)
    elif args.days is not None:
        if not math.isfinite(args.days) or args.days <= 0.0:
            raise QuotaAuditError(f"--days must be a finite number > 0, got {args.days}")
        window_hours = float(args.days) * 24.0

    if window_hours is not None and args.include_children:
        raise QuotaAuditError("--include-children is only valid in single-conversation mode")

    return window_hours


def run_quota_audit(
    args: argparse.Namespace,
    *,
    env: Optional[Mapping[str, str]] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Execute the read-only quota audit and return the structured report dictionary."""
    eff_env: Mapping[str, str] = os.environ if env is None else env
    window_hours = _validate_cli_thresholds(args)
    brain_dir = resolve_brain_dir(args.brain_dir, eff_env)
    env_cid = eff_env.get("ANTIGRAVITY_CONVERSATION_ID", "").strip()

    # 1. Explicit --transcript-path or --conversation-id (must fail closed if missing/unreadable)
    explicit_transcript: Optional[Path] = None
    target_cid: Optional[str] = None
    if args.transcript_path is not None:
        raw_tp = args.transcript_path.strip()
        if not raw_tp:
            raise QuotaAuditError("--transcript-path must not be empty")
        explicit_transcript = Path(raw_tp).expanduser()
        target_cid = _infer_conversation_id_from_path(explicit_transcript, brain_dir)
    elif args.conversation_id is not None:
        target_cid = validate_conversation_id(args.conversation_id)
        explicit_transcript = brain_dir / target_cid / TRANSCRIPT_RELPATH

    # 2. Rolling window mode (--hours / --days)
    if window_hours is not None:
        if not brain_dir.exists():
            return {
                "status": "skipped",
                "mode": "skipped",
                "reason": (
                    f"Antigravity brain directory does not exist ({brain_dir}) "
                    "and no explicit transcript target was requested."
                ),
                "brain_dir": str(brain_dir),
            }
        if not brain_dir.is_dir():
            raise QuotaAuditError(f"Brain path is not a directory: {brain_dir}")

        ref_now = datetime.now(timezone.utc) if now is None else now.astimezone(timezone.utc)
        cutoff_utc = ref_now - timedelta(hours=window_hours)
        cutoff_epoch = cutoff_utc.timestamp()

        window_transcripts: List[ParsedTranscript] = []
        for entry in sorted(brain_dir.iterdir(), key=lambda p: p.name):
            if not entry.is_dir() or not _SAFE_CONVERSATION_ID_RE.match(entry.name):
                continue
            cand_path = entry / TRANSCRIPT_RELPATH
            if not cand_path.is_file():
                continue
            if now is None:
                try:
                    if cand_path.stat().st_mtime < cutoff_epoch - 60.0:
                        continue
                except OSError as exc:
                    raise QuotaAuditError(f"Failed stating transcript {cand_path}: {exc}") from exc

            parsed_tr = parse_transcript_file(
                cand_path,
                conversation_id=entry.name,
                role="session",
                skip_malformed_lines=bool(args.skip_malformed_lines),
                cutoff_utc=cutoff_utc,
            )
            if parsed_tr.turns or parsed_tr.malformed_errors:
                window_transcripts.append(parsed_tr)

        return _build_aggregate_report(
            audit_kind="window",
            brain_dir=brain_dir,
            target_conversation_id=None,
            include_children=False,
            child_discovery_source=None,
            window_hours=window_hours,
            compact_threshold=args.compact_threshold,
            cold_reload_warn_pct=args.cold_reload_warn_pct,
            cold_reload_min_tokens=args.cold_reload_min_tokens,
            transcripts=window_transcripts,
            ls_warnings=(),
        )

    # 3. Implicit current conversation via $ANTIGRAVITY_CONVERSATION_ID, or clean skip outside Antigravity
    if explicit_transcript is None:
        if not env_cid:
            reason = (
                f"Antigravity brain directory not found ({brain_dir}) and ANTIGRAVITY_CONVERSATION_ID is not set."
                if not brain_dir.exists()
                else "ANTIGRAVITY_CONVERSATION_ID is not set (pass --hours 5 or --conversation-id <id>)."
            )
            return {
                "status": "skipped",
                "mode": "skipped",
                "reason": reason,
                "brain_dir": str(brain_dir),
            }
        target_cid = validate_conversation_id(env_cid)
        explicit_transcript = brain_dir / target_cid / TRANSCRIPT_RELPATH

    assert target_cid is not None
    primary = parse_transcript_file(
        explicit_transcript,
        conversation_id=target_cid,
        role="target",
        skip_malformed_lines=bool(args.skip_malformed_lines),
    )
    collected: List[ParsedTranscript] = [primary]
    ls_warnings: List[str] = []
    child_discovery_source: Optional[str] = None

    if args.include_children:
        ls_addr = eff_env.get("ANTIGRAVITY_LS_ADDRESS", "").strip()
        csrf_tok = eff_env.get("ANTIGRAVITY_CSRF_TOKEN", "").strip()
        conv_meta_cache: Dict[str, Tuple[str, str, Optional[str], List[str]]] = {}
        ls_used = False

        visited: Set[str] = {target_cid}
        queue: List[ParsedTranscript] = [primary]

        while queue:
            current_tr = queue.pop(0)
            candidate_ids: List[str] = []

            if ls_addr and _SAFE_CONVERSATION_ID_RE.match(current_tr.conversation_id):
                ls_children, ok = _list_ls_children_for_parent(
                    ls_addr,
                    csrf_tok,
                    current_tr.conversation_id,
                    brain_dir=brain_dir,
                    parent_mtime=current_tr.file_mtime,
                    ls_warnings=ls_warnings,
                    conv_meta_cache=conv_meta_cache,
                    timeout_seconds=args.ls_timeout,
                )
                if ok:
                    ls_used = True
                candidate_ids.extend(ls_children)

            for ref_id in current_tr.referenced_child_ids:
                if ref_id not in candidate_ids:
                    candidate_ids.append(ref_id)

            if current_tr.conversation_id in conv_meta_cache:
                c_title, c_state, _, _ = conv_meta_cache[current_tr.conversation_id]
                current_tr.title = current_tr.title or c_title
                current_tr.run_state = current_tr.run_state or c_state

            for child_id in candidate_ids:
                if child_id in visited:
                    continue
                # If LS metadata is available for this candidate and proves it is a top-level root
                # (parent_id is None) or belongs to an unrelated conversation, ignore it.
                if ls_addr and child_id not in conv_meta_cache:
                    try:
                        c_doc = _call_conversation_service(
                            ls_addr,
                            csrf_tok,
                            "GetConversation",
                            {"conversationId": child_id},
                            timeout_seconds=args.ls_timeout,
                        )
                        conv_meta_cache[child_id] = _extract_conv_metadata(_unwrap_conversation_obj(c_doc))
                        ls_used = True
                    except (
                        urllib.error.HTTPError,
                        urllib.error.URLError,
                        TimeoutError,
                        OSError,
                        json.JSONDecodeError,
                        ValueError,
                    ) as exc:
                        ls_warnings.append(f"ConversationService/GetConversation({child_id}) unavailable: {exc}")

                if child_id in conv_meta_cache:
                    _, _, ls_parent_id, _ = conv_meta_cache[child_id]
                    if ls_parent_id is None or ls_parent_id not in visited:
                        continue

                child_path = brain_dir / child_id / TRANSCRIPT_RELPATH
                if not child_path.is_file():
                    continue
                visited.add(child_id)
                child_tr = parse_transcript_file(
                    child_path,
                    conversation_id=child_id,
                    role="child",
                    skip_malformed_lines=bool(args.skip_malformed_lines),
                )
                if child_id in conv_meta_cache:
                    c_title, c_state, _, _ = conv_meta_cache[child_id]
                    child_tr.title = c_title
                    child_tr.run_state = c_state
                collected.append(child_tr)
                queue.append(child_tr)

        child_discovery_source = "conversation_service+transcript" if ls_used else "transcript_only"

    return _build_aggregate_report(
        audit_kind="conversation",
        brain_dir=brain_dir,
        target_conversation_id=target_cid,
        include_children=bool(args.include_children),
        child_discovery_source=child_discovery_source,
        window_hours=None,
        compact_threshold=args.compact_threshold,
        cold_reload_warn_pct=args.cold_reload_warn_pct,
        cold_reload_min_tokens=args.cold_reload_min_tokens,
        transcripts=collected,
        ls_warnings=ls_warnings,
    )


def main(
    argv: Optional[Sequence[str]] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
    now: Optional[datetime] = None,
) -> int:
    """CLI entry point returning `0` on clean execution/skip and `2` on fail-closed errors."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        report = run_quota_audit(args, env=env, now=now)
    except QuotaAuditError as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 2

    if args.as_json:
        sys.stdout.write(json.dumps(report, indent=2, allow_nan=False) + "\n")
    else:
        if report.get("malformed_lines", 0):
            sys.stderr.write(
                f"WARN: Skipped {report['malformed_lines']} malformed JSONL line(s) via --skip-malformed-lines.\n"
            )
        sys.stdout.write(format_human_report(report) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
