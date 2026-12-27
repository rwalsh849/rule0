"""Watermarked top-level Antigravity `PreInvocation` context & cold-reload advisories (`DEC-016`).

Pure Python standard library; zero subprocess calls and bounded `~64 KB` tail-reads so
lifecycle hooks stay instant and non-Antigravity harnesses incur zero overhead.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import subprocess
import sys
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple

from rule0._guard_assets import is_claude_hook_payload
from rule0._guard_test_selection import is_worker_feature_branch
from rule0.config import ProjectConfig, build_canonical_git_diff_cmd, load_config, safe_finite_float

DEFAULT_MAX_SESSION_TRANSCRIPT_BYTES: int = 2_097_152
DEFAULT_MAX_SESSION_PROMPT_TOKENS: int = 200_000

TAIL_READ_BYTES: int = 65_536
COLD_RELOAD_MIN_INPUT_TOKENS: int = 50_000
ROLLING_CACHE_WINDOW_TURNS: int = 8
COLD_THRASH_MIN_TOKENS: int = 100_000
IDLE_TTL_MIN_TOKENS: int = 150_000
ACTIVE_BURST_MAX_GAP_SECONDS: float = 60.0
FRESH_TAB_STARTUP_TOKENS: int = 35_000
CONTEXT_WATERMARK_FILENAME: str = "rule0_context_watermark.json"
WATERMARK_SCHEMA_VERSION: int = 2
_CHECKPOINT_RECORD_TYPE: str = "CHECKPOINT"
_INPUT_TOKEN_KEYS: Tuple[str, ...] = ("input_tokens", "inputTokens")
_CACHE_READ_TOKEN_KEYS: Tuple[str, ...] = (
    "cache_read_tokens",
    "cacheReadTokens",
    "cache_read_input_tokens",
    "cached_input_tokens",
)
_TIMESTAMP_KEYS: Tuple[str, ...] = ("timestamp", "createdAt", "created_at", "ts", "time")
_REGIME_RANK: Mapping[str, int] = {
    "normal": 0,
    "warm_cache_boundary": 1,
    "scalar_watermark": 2,
    "high_context_moderate_cache": 2,
    "idle_ttl_cliff": 3,
    "cold_cache_thrash": 4,
}


@dataclass(frozen=True)
class TranscriptTailSummary:
    """Aggregated token-usage metrics extracted from the bounded `~64 KB` tail of `transcript.jsonl`."""

    turns_parsed: int
    latest_prompt_tokens: int
    recent_cold_reloads: int
    model_switches: int
    distinct_models: Tuple[str, ...]
    skipped_corrupt_lines: int
    latest_uncached_tokens: int = 0
    latest_cached_tokens: int = 0
    has_cache_telemetry: bool = False
    rolling_cache_hit_rate: Optional[float] = None
    rolling_uncached_mean: float = 0.0
    rolling_cached_mean: float = 0.0
    latest_turn_ts: Optional[float] = None
    prev_turn_ts: Optional[float] = None


def _reject_nonfinite_json_constant(const_str: str) -> Any:
    raise ValueError(f"Non-finite JSON constant is invalid: {const_str!r}")


def _conversation_digest(conversation_id: str) -> str:
    clean = str(conversation_id or "").strip() or "default"
    return hashlib.sha256(clean.encode("utf-8", errors="surrogatepass")).hexdigest()[:16]


def _is_symlink_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return bool(getattr(st, "st_file_attributes", 0) & 0x0400)


def _resolve_common_git_dir(repo_root: Path) -> Optional[Path]:
    """Resolve `<common_gitdir>` via pure filesystem inspection without spawning subprocesses."""
    root = Path(repo_root).resolve()
    git_entry = root / ".git"
    if _is_symlink_or_junction(git_entry):
        return None
    git_dir: Optional[Path] = None
    if git_entry.is_dir():
        git_dir = git_entry.resolve()
    elif git_entry.is_file():
        try:
            lines = git_entry.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return None
        if lines and lines[0].strip().lower().startswith("gitdir:"):
            raw_dir = lines[0].split(":", 1)[1].strip()
            if raw_dir:
                cand = Path(raw_dir)
                resolved_cand = cand.resolve() if cand.is_absolute() else (root / cand).resolve()
                if resolved_cand.is_dir():
                    git_dir = resolved_cand

    if git_dir is None:
        return None

    commondir_file = git_dir / "commondir"
    if commondir_file.is_file() and not _is_symlink_or_junction(commondir_file):
        try:
            raw_common = commondir_file.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            raw_common = ""
        if raw_common:
            common_cand = Path(raw_common)
            resolved_common = (
                common_cand.resolve() if common_cand.is_absolute() else (git_dir / common_cand).resolve()
            )
            if resolved_common.is_dir():
                return resolved_common
    return git_dir


def resolve_context_watermark_path(
    repo_root: Path,
    artifact_dir: Optional[str],
    conversation_id: str,
) -> Path:
    """Resolve the confined per-conversation context watermark JSON path.

    Never interpolates raw `conversation_id` into filesystem paths, preventing path
    traversal even under adversarial `conversationId` inputs.
    """
    digest = _conversation_digest(conversation_id)
    if isinstance(artifact_dir, str) and artifact_dir.strip():
        raw_base = Path(artifact_dir.strip())
        if _is_symlink_or_junction(raw_base):
            raise ValueError(f"Refusing symlinked artifactDirectoryPath: {raw_base}")
        base_dir = raw_base.resolve()
        scratch_raw = base_dir / "scratch"
        if _is_symlink_or_junction(scratch_raw):
            raise ValueError(f"Refusing symlinked scratch directory: {scratch_raw}")
        scratch_dir = scratch_raw.resolve()
        if not scratch_dir.is_relative_to(base_dir):
            raise ValueError(f"Watermark scratch directory escaped artifactDirectoryPath: {scratch_dir}")
        target = scratch_dir / CONTEXT_WATERMARK_FILENAME
        if _is_symlink_or_junction(target):
            raise ValueError(f"Refusing symlinked watermark file: {target}")
        resolved_target = target.resolve()
        if resolved_target.parent != scratch_dir:
            raise ValueError(f"Watermark path escaped scratch directory: {resolved_target}")
        return resolved_target

    common_git_dir = _resolve_common_git_dir(repo_root)
    if common_git_dir is not None:
        base_fallback = common_git_dir
        filename = f"rule0_context_watermark_{digest}.json"
    else:
        base_fallback = Path(repo_root).resolve()
        filename = f".rule0_context_watermark_{digest}.json"

    target = base_fallback / filename
    if _is_symlink_or_junction(target):
        raise ValueError(f"Refusing symlinked watermark file: {target}")
    resolved_target = target.resolve()
    if resolved_target.parent != base_fallback:
        raise ValueError(f"Watermark path escaped fallback directory: {resolved_target}")
    return resolved_target


def _select_token_container(record: Mapping[str, Any]) -> Optional[Mapping[str, Any]]:
    all_keys = _INPUT_TOKEN_KEYS + _CACHE_READ_TOKEN_KEYS
    if any(record.get(k) is not None for k in all_keys):
        return record
    for nested_key in ("usage", "tokenUsage", "token_usage"):
        nested = record.get(nested_key)
        if isinstance(nested, Mapping) and any(nested.get(k) is not None for k in all_keys):
            return nested
    msg = record.get("message")
    if isinstance(msg, Mapping):
        if any(msg.get(k) is not None for k in all_keys):
            return msg
        msg_usage = msg.get("usage")
        if isinstance(msg_usage, Mapping) and any(msg_usage.get(k) is not None for k in all_keys):
            return msg_usage
    return None


def _extract_nonneg_int(container: Mapping[str, Any], candidate_keys: Tuple[str, ...]) -> Optional[int]:
    for key in candidate_keys:
        raw = container.get(key)
        if raw is not None:
            if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
                return None
            # Reject astronomical >308-digit integers that would trigger OverflowError on float conversion
            if safe_finite_float(raw) is None:
                return None
            return raw
    return 0


def _has_any_key_present(container: Mapping[str, Any], candidate_keys: Tuple[str, ...]) -> bool:
    return any(container.get(k) is not None for k in candidate_keys)


def _parse_epoch_timestamp(raw: Any) -> Optional[float]:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        val = safe_finite_float(raw)
        if val is None or val < 0.0:
            return None
        # Heuristic: treat values >= 1e11 as epoch milliseconds
        if val >= 1e11:
            val /= 1000.0
        return val
    if isinstance(raw, str):
        clean = raw.strip()
        if not clean:
            return None
        try:
            num = float(clean)
            if math.isfinite(num) and num >= 0.0:
                return num / 1000.0 if num >= 1e11 else num
        except (ValueError, OverflowError):
            pass
        iso = clean[:-1] + "+00:00" if clean.endswith(("Z", "z")) else clean
        try:
            dt = datetime.fromisoformat(iso)
        except ValueError:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        try:
            ts_val = dt.timestamp()
        except (OSError, OverflowError, ValueError):
            return None
        if not math.isfinite(ts_val) or ts_val < 0.0:
            return None
        return ts_val
    return None


def _extract_turn_timestamp(record: Mapping[str, Any], container: Mapping[str, Any]) -> Optional[float]:
    msg = record.get("message")
    sources: List[Mapping[str, Any]] = [record, container]
    if isinstance(msg, Mapping):
        sources.append(msg)
    for src in sources:
        for key in _TIMESTAMP_KEYS:
            if key in src and src[key] is not None:
                parsed = _parse_epoch_timestamp(src[key])
                if parsed is not None:
                    return parsed
    return None


def _read_git_head_sha_fs(repo_root: Path) -> str:
    """Read current Git HEAD commit SHA via pure filesystem reads (zero subprocesses)."""
    root = Path(repo_root).resolve()
    git_entry = root / ".git"
    if _is_symlink_or_junction(git_entry):
        return ""
    git_dir: Optional[Path] = None
    if git_entry.is_dir():
        git_dir = git_entry.resolve()
    elif git_entry.is_file():
        try:
            first = git_entry.read_text(encoding="utf-8", errors="replace").splitlines()[0].strip()
        except (OSError, IndexError):
            return ""
        if first.lower().startswith("gitdir:"):
            raw = first.split(":", 1)[1].strip()
            if raw:
                cand = Path(raw)
                resolved = cand.resolve() if cand.is_absolute() else (root / cand).resolve()
                if resolved.is_dir():
                    git_dir = resolved
    if git_dir is None:
        return ""
    head_file = git_dir / "HEAD"
    if not head_file.is_file() or _is_symlink_or_junction(head_file):
        return ""
    try:
        head_raw = head_file.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""
    if not head_raw:
        return ""
    if not head_raw.startswith("ref:"):
        return head_raw[:40]
    ref_rel = head_raw.split(":", 1)[1].strip()
    if (
        not ref_rel
        or not ref_rel.startswith("refs/")
        or Path(ref_rel).is_absolute()
        or (len(ref_rel) >= 2 and ref_rel[1] == ":")
        or ".." in Path(ref_rel).parts
    ):
        return ""
    common_dir = _resolve_common_git_dir(root) or git_dir
    for base in (git_dir, common_dir):
        base_res = base.resolve()
        ref_file = base_res / ref_rel
        if ref_file.is_file() and not _is_symlink_or_junction(ref_file):
            try:
                resolved_ref = ref_file.resolve()
                if not resolved_ref.is_relative_to(base_res):
                    continue
                return resolved_ref.read_text(encoding="utf-8", errors="replace").strip()[:40]
            except OSError:
                return ""
    packed_refs = common_dir / "packed-refs"
    if packed_refs.is_file() and not _is_symlink_or_junction(packed_refs):
        try:
            for line in packed_refs.read_text(encoding="utf-8", errors="replace").splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith(("#", "^")):
                    continue
                parts = stripped.split(None, 1)
                if len(parts) == 2 and parts[1].strip() == ref_rel:
                    return parts[0][:40]
        except OSError:
            return ""
    return ""


def _extract_turn_model(record: Mapping[str, Any], container: Mapping[str, Any]) -> str:
    rec_type = str(record.get("type") or "").strip().upper()
    if rec_type == _CHECKPOINT_RECORD_TYPE:
        return ""
    for candidate in (
        record.get("model"),
        record.get("modelName"),
        container.get("model"),
        record.get("message").get("model") if isinstance(record.get("message"), Mapping) else None,
    ):
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()
    return ""


def inspect_transcript_tail(
    transcript_path: Path,
    *,
    active_model_name: str = "",
    max_bytes: int = TAIL_READ_BYTES,
) -> Optional[TranscriptTailSummary]:
    """Read at most ``max_bytes`` from the end of ``transcript_path`` and summarize usage turns."""
    if max_bytes <= 0 or _is_symlink_or_junction(transcript_path) or not transcript_path.is_file():
        return None
    try:
        with transcript_path.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            file_size = fh.tell()
            if file_size <= 0:
                return None
            if file_size <= max_bytes:
                fh.seek(0, os.SEEK_SET)
                raw_bytes = fh.read(file_size)
            else:
                offset = file_size - max_bytes
                fh.seek(offset - 1, os.SEEK_SET)
                raw_bytes = fh.read(max_bytes + 1)
                nl_idx = raw_bytes.find(b"\n")
                if nl_idx < 0:
                    return None
                raw_bytes = raw_bytes[nl_idx + 1 :]
    except OSError:
        return None

    if not raw_bytes:
        return None

    text = raw_bytes.decode("utf-8", errors="replace")
    turns: List[Tuple[int, int, str, bool, Optional[float]]] = []
    skipped_corrupt_lines = 0

    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            record = json.loads(stripped, parse_constant=_reject_nonfinite_json_constant)
        except (json.JSONDecodeError, ValueError):
            skipped_corrupt_lines += 1
            continue
        if not isinstance(record, Mapping):
            skipped_corrupt_lines += 1
            continue
        container = _select_token_container(record)
        if container is None:
            continue
        uncached_in = _extract_nonneg_int(container, _INPUT_TOKEN_KEYS)
        cached_in = _extract_nonneg_int(container, _CACHE_READ_TOKEN_KEYS)
        if uncached_in is None or cached_in is None:
            skipped_corrupt_lines += 1
            continue
        has_cache_key = _has_any_key_present(container, _CACHE_READ_TOKEN_KEYS)
        turn_model = _extract_turn_model(record, container)
        turn_ts = _extract_turn_timestamp(record, container)
        turns.append((uncached_in, cached_in, turn_model, has_cache_key, turn_ts))

    if not turns:
        return None

    last_uncached, last_cached, _, _, _ = turns[-1]
    latest_prompt_tokens = last_uncached + last_cached
    recent_cold_reloads = sum(
        1 for u_in, c_in, _, _, _ in turns if c_in == 0 and u_in > COLD_RELOAD_MIN_INPUT_TOKENS
    )

    window = turns[-ROLLING_CACHE_WINDOW_TURNS:]
    has_cache_telemetry = any(has_ck for _, _, _, has_ck, _ in window)
    win_uncached_f = safe_finite_float(sum(u for u, _, _, _, _ in window)) or 0.0
    win_cached_f = safe_finite_float(sum(c for _, c, _, _, _ in window)) or 0.0
    win_total_f = safe_finite_float(win_uncached_f + win_cached_f) or 0.0
    rolling_cache_hit_rate: Optional[float] = (
        (win_cached_f / win_total_f) if (has_cache_telemetry and win_total_f > 0.0) else None
    )
    rolling_uncached_mean = win_uncached_f / len(window)
    rolling_cached_mean = win_cached_f / len(window)

    ts_values = [ts for _, _, _, _, ts in turns if ts is not None]
    latest_turn_ts = ts_values[-1] if ts_values else None
    prev_turn_ts = ts_values[-2] if len(ts_values) >= 2 else None

    model_seq: List[str] = [m for _, _, m, _, _ in turns if m]
    clean_active = active_model_name.strip() if isinstance(active_model_name, str) else ""
    if clean_active:
        model_seq.append(clean_active)

    distinct_models: List[str] = []
    seen_models: Set[str] = set()
    model_switches = 0
    prev_model: Optional[str] = None
    for model_id in model_seq:
        if model_id not in seen_models:
            seen_models.add(model_id)
            distinct_models.append(model_id)
        if prev_model is not None and model_id != prev_model:
            model_switches += 1
        prev_model = model_id

    return TranscriptTailSummary(
        turns_parsed=len(turns),
        latest_prompt_tokens=latest_prompt_tokens,
        recent_cold_reloads=recent_cold_reloads,
        model_switches=model_switches,
        distinct_models=tuple(distinct_models),
        skipped_corrupt_lines=skipped_corrupt_lines,
        latest_uncached_tokens=last_uncached,
        latest_cached_tokens=last_cached,
        has_cache_telemetry=has_cache_telemetry,
        rolling_cache_hit_rate=rolling_cache_hit_rate,
        rolling_uncached_mean=rolling_uncached_mean,
        rolling_cached_mean=rolling_cached_mean,
        latest_turn_ts=latest_turn_ts,
        prev_turn_ts=prev_turn_ts,
    )


def _load_watermark_state(
    watermark_path: Path,
    conv_digest: str,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    default_entry: Dict[str, Any] = {
        "last_context_bucket": 0,
        "cold_reload_advised": False,
        "last_regime": "normal",
        "turns_seen": 0,
        "last_advisory_turn": -1,
        "last_seen_ts": None,
        "last_git_head": "",
    }
    if not watermark_path.is_file():
        return dict(default_entry), {}
    try:
        raw_text = watermark_path.read_text(encoding="utf-8")
        doc = json.loads(raw_text, parse_constant=_reject_nonfinite_json_constant)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        sys.stderr.write(f"WARNING: resetting unreadable/corrupt context watermark {watermark_path}: {exc}\n")
        return dict(default_entry), {}
    if not isinstance(doc, dict):
        return dict(default_entry), {}

    convs = doc.get("conversations")
    entry = convs.get(conv_digest) if isinstance(convs, Mapping) else None
    if not isinstance(entry, Mapping):
        return dict(default_entry), doc

    raw_bucket = entry.get("last_context_bucket", 0)
    bucket = raw_bucket if (isinstance(raw_bucket, int) and not isinstance(raw_bucket, bool) and raw_bucket >= 0) else 0
    cold_advised = entry.get("cold_reload_advised") is True
    raw_regime = entry.get("last_regime")
    last_regime = raw_regime if isinstance(raw_regime, str) and raw_regime in _REGIME_RANK else "normal"
    raw_turns = entry.get("turns_seen", 0)
    turns_seen = raw_turns if (isinstance(raw_turns, int) and not isinstance(raw_turns, bool) and raw_turns >= 0) else 0
    raw_last_adv = entry.get("last_advisory_turn", -1)
    last_adv = raw_last_adv if (isinstance(raw_last_adv, int) and not isinstance(raw_last_adv, bool) and raw_last_adv >= -1) else -1
    raw_ts = entry.get("last_seen_ts")
    parsed_ts = safe_finite_float(raw_ts)
    last_seen_ts = parsed_ts if (parsed_ts is not None and parsed_ts >= 0.0) else None
    raw_head = entry.get("last_git_head")
    last_git_head = raw_head.strip() if isinstance(raw_head, str) else ""

    return (
        {
            "last_context_bucket": bucket,
            "cold_reload_advised": cold_advised,
            "last_regime": last_regime,
            "turns_seen": turns_seen,
            "last_advisory_turn": last_adv,
            "last_seen_ts": last_seen_ts,
            "last_git_head": last_git_head,
        },
        doc,
    )


def _save_watermark_state(
    watermark_path: Path,
    conv_digest: str,
    existing_doc: Mapping[str, Any],
    *,
    state: Mapping[str, Any],
) -> None:
    convs: Dict[str, Any] = {}
    raw_existing_convs = existing_doc.get("conversations")
    if isinstance(raw_existing_convs, Mapping):
        for k, v in raw_existing_convs.items():
            if isinstance(k, str) and isinstance(v, Mapping):
                convs[k] = dict(v)
    entry: Dict[str, Any] = {
        "last_context_bucket": int(state["last_context_bucket"]),
        "cold_reload_advised": bool(state["cold_reload_advised"]),
        "last_regime": str(state["last_regime"]),
        "turns_seen": int(state["turns_seen"]),
        "last_advisory_turn": int(state["last_advisory_turn"]),
        "last_seen_ts": state["last_seen_ts"],
        "last_git_head": str(state["last_git_head"] or ""),
    }
    convs[conv_digest] = entry
    out_doc: Dict[str, Any] = {
        "version": WATERMARK_SCHEMA_VERSION,
        "last_context_bucket": int(state["last_context_bucket"]),
        "cold_reload_advised": bool(state["cold_reload_advised"]),
        "last_regime": str(state["last_regime"]),
        "conversations": convs,
    }
    payload_text = json.dumps(out_doc, separators=(",", ":"), allow_nan=False)
    try:
        watermark_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = watermark_path.with_name(f"{watermark_path.name}.tmp.{os.getpid()}")
        tmp_path.write_text(payload_text, encoding="utf-8")
        os.replace(tmp_path, watermark_path)
    except OSError as exc:
        sys.stderr.write(f"WARNING: failed saving context watermark {watermark_path}: {exc}\n")


def parse_zero_invocation_num(raw_inv: Any) -> bool:
    if isinstance(raw_inv, bool):
        return False
    if raw_inv is None or raw_inv == "":
        return True
    if isinstance(raw_inv, int):
        return raw_inv == 0
    if isinstance(raw_inv, str):
        clean = raw_inv.strip()
        if not clean:
            return True
        digits = clean[1:] if clean.startswith(("+", "-")) else clean
        return digits.isdigit() and int(clean) == 0
    return False


def _format_k_tokens(tokens: float) -> str:
    val = safe_finite_float(tokens)
    if val is None:
        return "n/a"
    if val >= 1000.0:
        return f"{int(round(val / 1000.0))}k"
    return str(int(round(val)))


def _compute_weighted_burn_and_breakeven(
    summary: TranscriptTailSummary,
    *,
    alpha: float,
) -> Tuple[float, Optional[int]]:
    """Compute cost-equivalent tokens/turn (`uncached + alpha * cached`) and break-even turns vs fresh tab."""
    if summary.has_cache_telemetry:
        weighted = safe_finite_float(summary.rolling_uncached_mean + alpha * summary.rolling_cached_mean) or 0.0
    else:
        weighted = safe_finite_float(summary.latest_prompt_tokens) or 0.0
    fresh_per_turn = alpha * FRESH_TAB_STARTUP_TOKENS
    savings_per_turn = weighted - fresh_per_turn
    if savings_per_turn <= 1000.0:
        return weighted, None
    breakeven = max(1, math.ceil(FRESH_TAB_STARTUP_TOKENS / savings_per_turn))
    return weighted, breakeven


def _format_advisory_message(
    summary: TranscriptTailSummary,
    *,
    regime: str,
    context_triggered: bool,
    bucket_floor_tokens: int,
    compact_threshold: int,
    cold_reload_triggered: bool,
    idle_gap_sec: Optional[float],
    is_active_burst: bool,
    weighted_burn: float,
    breakeven_turns: Optional[int],
) -> str:
    ctx_k = _format_k_tokens(summary.latest_prompt_tokens)
    hit_pct = (
        f" @ {int(round(summary.rolling_cache_hit_rate * 100.0))}% cache hit"
        if summary.rolling_cache_hit_rate is not None
        else ""
    )
    if regime == "cold_cache_thrash":
        regime_tag = f"{ctx_k}{hit_pct}, cold-cache thrash"
    elif regime == "idle_ttl_cliff":
        idle_mins = max(1, int(round((idle_gap_sec or 0.0) / 60.0)))
        regime_tag = f"{ctx_k}{hit_pct}, {idle_mins}m idle KV-TTL cliff"
    elif regime == "warm_cache_boundary":
        burst_label = "active burst" if is_active_burst else "warm cache"
        regime_tag = f"{ctx_k}{hit_pct}, {burst_label}"
    elif regime == "high_context_moderate_cache":
        regime_tag = f"{ctx_k}{hit_pct}, moderate cache"
    else:
        regime_tag = f"{ctx_k} (scalar watermark)"

    burn_str = f"weighted ~{_format_k_tokens(weighted_burn)}/turn"
    if breakeven_turns is not None:
        burn_str += f", break-even ~{breakeven_turns} turn{'s' if breakeven_turns != 1 else ''} vs fresh tab"

    reasons: List[str] = []
    if regime == "idle_ttl_cliff":
        idle_mins = max(1, int(round((idle_gap_sec or 0.0) / 60.0)))
        reasons.append(
            f"Context is {summary.latest_prompt_tokens:,} tokens after {idle_mins}m idle; "
            "resuming risks a full cold-cache rewrite — roll over via `ssc` before starting a new wave."
        )
    elif regime == "warm_cache_boundary":
        reasons.append(
            f"Prompt context reached {summary.latest_prompt_tokens:,} tokens "
            f"(crossed {bucket_floor_tokens or compact_threshold:,}-token watermark; warm cache — finish current PR/wave, then roll over via `ssc`)."
        )
    elif context_triggered or regime in ("scalar_watermark", "high_context_moderate_cache"):
        reasons.append(
            f"Prompt context reached {summary.latest_prompt_tokens:,} tokens "
            f"(crossed {bucket_floor_tokens or compact_threshold:,}-token watermark; configured threshold {compact_threshold:,})."
        )

    if cold_reload_triggered:
        if len(summary.distinct_models) >= 2 or summary.model_switches > 0:
            models_str = ", ".join(summary.distinct_models)
            reasons.append(
                f"Detected {summary.recent_cold_reloads} recent cold-cache reloads "
                f"(cache_read_tokens=0, input_tokens>{COLD_RELOAD_MIN_INPUT_TOKENS:,}) across model switches "
                f"({models_str}; two-model Plan-Execute Orchestrator switching evicts prompt cache)."
            )
        else:
            reasons.append(
                f"Detected {summary.recent_cold_reloads} recent cold-cache reloads "
                f"(cache_read_tokens=0, input_tokens>{COLD_RELOAD_MIN_INPUT_TOKENS:,}; repeated cold reloads "
                "burn uncached input quota)."
            )
    elif regime == "cold_cache_thrash":
        reasons.append(
            "Cold-cache thrashing detected; avoid model switching and roll over via `ssc`."
        )

    return (
        f"[Rule0ContextAdvisory] {regime_tag} ({burn_str}) — "
        + " ".join(reasons)
        + " Include a concise 1-line operator hint in your reply recommending: "
        "Default — run `ssc` (`session-shutdown-check`) to generate a carry-over handoff prompt and "
        "roll over to a fresh standalone single-model tab (cheaper and cleaner than `/compact`, and "
        "avoids two-model Orchestrator cold-cache thrashing); "
        "In-place fallback — run `/compact` only when staying attached to an active mid-wave `/swarm` board."
    )


def evaluate_preinvocation_context_advisory(
    payload: Mapping[str, Any],
    *,
    repo_root: Path,
    config: ProjectConfig,
) -> Dict[str, Any]:
    """Evaluate multi-signal watermarked top-level Antigravity `PreInvocation` quota-burn advisories."""
    if not isinstance(payload, Mapping) or is_claude_hook_payload(payload):
        return {}
    if str(payload.get("hookEventName") or "").strip() != "PreInvocation":
        return {}
    if not parse_zero_invocation_num(payload.get("invocationNum", 0)):
        return {}

    raw_conv = payload.get("conversationId")
    conv_id = str(raw_conv).strip() if raw_conv is not None else ""
    raw_root_conv = payload.get("rootConversationId")
    root_conv_id = str(raw_root_conv).strip() if raw_root_conv is not None else ""
    if root_conv_id and conv_id != root_conv_id:
        return {}

    r0 = config.rule0
    compact_threshold = r0.context_compact_hint_tokens
    cold_reload_min_count = r0.context_cold_reload_hint_min_count
    if compact_threshold <= 0 and cold_reload_min_count <= 0:
        return {}

    raw_tp = payload.get("transcriptPath")
    if not isinstance(raw_tp, str) or not raw_tp.strip():
        return {}

    raw_model = payload.get("modelName")
    active_model = raw_model.strip() if isinstance(raw_model, str) else ""
    summary = inspect_transcript_tail(Path(raw_tp.strip()), active_model_name=active_model)
    if summary is None:
        return {}

    raw_artifact = payload.get("artifactDirectoryPath")
    artifact_dir = raw_artifact.strip() if isinstance(raw_artifact, str) and raw_artifact.strip() else None
    try:
        wm_path = resolve_context_watermark_path(repo_root, artifact_dir, conv_id)
    except ValueError as exc:
        sys.stderr.write(f"WARNING: skipping context advisory watermark due to unsafe path: {exc}\n")
        return {}

    conv_digest = _conversation_digest(conv_id)
    prev_state, existing_doc = _load_watermark_state(wm_path, conv_digest)

    last_context_bucket = int(prev_state["last_context_bucket"])
    cold_reload_advised = bool(prev_state["cold_reload_advised"])
    last_regime = str(prev_state["last_regime"])
    turns_seen = int(prev_state["turns_seen"]) + 1
    last_advisory_turn = int(prev_state["last_advisory_turn"])
    last_seen_ts: Optional[float] = prev_state["last_seen_ts"]
    last_git_head = str(prev_state["last_git_head"])

    # Determine idle gap strictly from payload/transcript timestamps (never wall-clock when telemetry absent)
    payload_ts = _extract_turn_timestamp(payload, payload)
    current_ts = payload_ts if payload_ts is not None else summary.latest_turn_ts
    idle_gap_sec: Optional[float] = None
    if payload_ts is not None and summary.latest_turn_ts is not None and payload_ts >= summary.latest_turn_ts:
        idle_gap_sec = payload_ts - summary.latest_turn_ts
    elif payload_ts is not None and last_seen_ts is not None and payload_ts >= last_seen_ts:
        idle_gap_sec = payload_ts - last_seen_ts
    elif summary.latest_turn_ts is not None and last_seen_ts is not None and summary.latest_turn_ts > last_seen_ts:
        idle_gap_sec = summary.latest_turn_ts - last_seen_ts
    elif summary.latest_turn_ts is not None and summary.prev_turn_ts is not None and summary.latest_turn_ts >= summary.prev_turn_ts:
        idle_gap_sec = summary.latest_turn_ts - summary.prev_turn_ts

    cur_git_head = _read_git_head_sha_fs(repo_root)
    git_boundary_crossed = bool(cur_git_head and last_git_head and cur_git_head != last_git_head)

    # Watermark bucket progression
    next_context_bucket = last_context_bucket
    bucket_crossed = False
    bucket_floor_tokens = 0
    if compact_threshold > 0:
        reset_ceiling = int(0.75 * compact_threshold)
        if summary.latest_prompt_tokens < reset_ceiling:
            next_context_bucket = 0
        elif summary.latest_prompt_tokens >= compact_threshold:
            step = max(1, compact_threshold // 2)
            bucket = 1 + (summary.latest_prompt_tokens - compact_threshold) // step
            bucket_floor_tokens = compact_threshold + (bucket - 1) * step
            if bucket > next_context_bucket:
                bucket_crossed = True
                next_context_bucket = bucket

    # Cold-reload episode tracking (preserves exact existing semantics)
    next_cold_advised = cold_reload_advised
    cold_reload_triggered = False
    if cold_reload_min_count > 0:
        if summary.recent_cold_reloads < cold_reload_min_count:
            next_cold_advised = False
        elif not next_cold_advised:
            cold_reload_triggered = True
            next_cold_advised = True

    # Multi-signal regime classification
    is_active_burst = idle_gap_sec is not None and 0.0 <= idle_gap_sec < ACTIVE_BURST_MAX_GAP_SECONDS
    idle_ttl_sec = r0.context_idle_ttl_minutes * 60.0
    ttl_min_tokens = min(IDLE_TTL_MIN_TOKENS, compact_threshold) if compact_threshold > 0 else IDLE_TTL_MIN_TOKENS
    is_idle_ttl_cliff = (
        compact_threshold > 0
        and idle_ttl_sec > 0.0
        and idle_gap_sec is not None
        and idle_gap_sec >= idle_ttl_sec
        and summary.latest_prompt_tokens >= ttl_min_tokens
    )
    cold_thrash_min_tokens = min(COLD_THRASH_MIN_TOKENS, compact_threshold) if compact_threshold > 0 else COLD_THRASH_MIN_TOKENS
    is_cold_thrash_rate = (
        cold_reload_min_count > 0
        and summary.has_cache_telemetry
        and summary.rolling_cache_hit_rate is not None
        and summary.latest_prompt_tokens >= cold_thrash_min_tokens
        and summary.rolling_cache_hit_rate < r0.context_cache_hit_warn_floor
    )

    if cold_reload_triggered or is_cold_thrash_rate:
        regime = "cold_cache_thrash"
    elif is_idle_ttl_cliff:
        regime = "idle_ttl_cliff"
    elif compact_threshold > 0 and summary.latest_prompt_tokens >= compact_threshold:
        if not summary.has_cache_telemetry or summary.rolling_cache_hit_rate is None:
            regime = "scalar_watermark"
        elif summary.rolling_cache_hit_rate >= r0.context_cache_hit_warm_floor:
            regime = "warm_cache_boundary"
        else:
            regime = "high_context_moderate_cache"
    else:
        regime = "normal"

    # Hysteresis cooldown & firing decision
    cooldown = r0.context_advisory_cooldown_turns
    turns_since_last = (turns_seen - last_advisory_turn) if last_advisory_turn >= 0 else None
    in_cooldown = turns_since_last is not None and turns_since_last <= cooldown
    regime_escalated = _REGIME_RANK[regime] > _REGIME_RANK.get(last_regime, 0)
    regime_changed = regime != last_regime and regime != "normal"

    should_fire = False
    if regime == "normal":
        should_fire = False
    elif cold_reload_triggered:
        should_fire = True
    elif regime == "idle_ttl_cliff":
        should_fire = regime_changed or not in_cooldown
    elif regime == "cold_cache_thrash":
        should_fire = regime_escalated or regime_changed or bucket_crossed or not in_cooldown
    elif regime == "warm_cache_boundary":
        if is_active_burst:
            # Suppress redundant mid-burst nags while cache stays hot; fire on first entry, git boundary, or after cooldown on new watermark
            if last_advisory_turn < 0 or regime_escalated:
                should_fire = True
            elif git_boundary_crossed:
                should_fire = True
            elif bucket_crossed and not in_cooldown:
                should_fire = True
        else:
            should_fire = bucket_crossed or (git_boundary_crossed and not in_cooldown)
    else:
        should_fire = bucket_crossed or (regime_escalated and not in_cooldown) or (git_boundary_crossed and not in_cooldown)

    next_advisory_turn = turns_seen if should_fire else last_advisory_turn
    next_regime = regime if (should_fire or regime == "normal") else last_regime
    next_ts = current_ts if current_ts is not None else last_seen_ts
    next_head = cur_git_head if should_fire else (last_git_head or cur_git_head)

    # Persist state only when watermark/advisory/multi-signal telemetry actually needs tracking
    should_persist = (
        should_fire
        or wm_path.is_file()
        or next_context_bucket != last_context_bucket
        or next_cold_advised != cold_reload_advised
        or current_ts is not None
    )
    if should_persist:
        _save_watermark_state(
            wm_path,
            conv_digest,
            existing_doc,
            state={
                "last_context_bucket": next_context_bucket,
                "cold_reload_advised": next_cold_advised,
                "last_regime": next_regime,
                "turns_seen": turns_seen,
                "last_advisory_turn": next_advisory_turn,
                "last_seen_ts": next_ts,
                "last_git_head": next_head,
            },
        )

    if not should_fire:
        return {}

    weighted_burn, breakeven_turns = _compute_weighted_burn_and_breakeven(
        summary, alpha=r0.context_cached_token_weight
    )
    advisory = _format_advisory_message(
        summary,
        regime=regime,
        context_triggered=bucket_crossed,
        bucket_floor_tokens=bucket_floor_tokens,
        compact_threshold=compact_threshold,
        cold_reload_triggered=cold_reload_triggered,
        idle_gap_sec=idle_gap_sec,
        is_active_burst=is_active_burst,
        weighted_burn=weighted_burn,
        breakeven_turns=breakeven_turns,
    )
    return {
        "injectSteps": [
            {
                "systemMessage": {
                    "systemMessage": advisory,
                }
            }
        ]
    }


def _count_changed_lines_against_base(repo_root: Path, cfg: ProjectConfig) -> Optional[int]:
    """Return total added+deleted lines in working tree vs base branch (None if unresolvable)."""
    candidates: List[str] = []
    for raw_b in (cfg.train.base_branch, cfg.queue.integration_branch, cfg.worktree.default_branch or ""):
        clean = str(raw_b or "").strip().removeprefix("refs/remotes/").removeprefix("origin/").removeprefix("refs/heads/").strip()
        if clean:
            for c in (f"origin/{clean}", clean):
                if c not in candidates:
                    candidates.append(c)
    for fb in ("origin/main", "origin/master", "main", "master"):  # rule0-default-branch-fallback
        if fb not in candidates:
            candidates.append(fb)

    base_sha: Optional[str] = None
    for cand in candidates:
        try:
            mb = subprocess.run(
                ["git", "-C", str(repo_root), "merge-base", cand, "HEAD"],
                capture_output=True,
                text=True,
                check=False,
                timeout=5.0,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if mb.returncode == 0 and mb.stdout.strip():
            base_sha = mb.stdout.strip()
            break
    if base_sha is None:
        return None
    try:
        ns = subprocess.run(
            build_canonical_git_diff_cmd(repo_root, ["--numstat", base_sha]),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=10.0,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if ns.returncode != 0:
        return None
    total = 0
    for ln in ns.stdout.splitlines():
        parts = ln.split("\t")
        if len(parts) >= 2:
            if parts[0].isdigit():
                total += int(parts[0])
            if parts[1].isdigit():
                total += int(parts[1])

    # Include untracked files so brand-new uncommitted modules count toward cold_audit_min_changed_lines
    skip_dirs = set(cfg.rule0.skip_dirs)
    try:
        ut = subprocess.run(
            ["git", "-C", str(repo_root), "-c", "core.quotepath=false", "ls-files", "--others", "--exclude-standard"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=10.0,
        )
    except (OSError, subprocess.SubprocessError):
        ut = None
    if ut is not None and ut.returncode == 0:
        for raw_rel in ut.stdout.splitlines():
            rel = raw_rel.strip().replace("\\", "/")
            while rel.startswith("./"):
                rel = rel[2:]
            rel = rel.lstrip("/")
            if not rel or any(part in skip_dirs for part in Path(rel).parts):
                continue
            fp = repo_root / rel
            if not _is_symlink_or_junction(fp) and fp.is_file():
                try:
                    total += len(fp.read_text(encoding="utf-8", errors="replace").splitlines())
                except OSError:
                    continue
    return total


def should_run_stop_cold_audit(repo_root: Path, cfg: ProjectConfig) -> bool:
    """Return True when the post-gate `Stop` LLM cold-diff-audit bounce prompt should fire (`DEC-017`)."""
    scope = cfg.rule0.cold_audit_scope
    min_lines = cfg.rule0.cold_audit_min_changed_lines
    if scope == "every_diff" and min_lines <= 0:
        return True

    if scope == "default_branch_and_train":
        if not is_worker_feature_branch(repo_root, cfg):
            return True
        if min_lines > 0:
            changed = _count_changed_lines_against_base(repo_root, cfg)
            return True if changed is None else (changed >= min_lines)
        return False

    # scope == "every_diff" with min_lines > 0
    changed = _count_changed_lines_against_base(repo_root, cfg)
    return True if changed is None else (changed >= min_lines)


def check_session_context_budget(
    repo_root: Path,
    *,
    config: Optional[ProjectConfig] = None,
    transcript_path: Optional[str | Path] = None,
    max_transcript_bytes: int = DEFAULT_MAX_SESSION_TRANSCRIPT_BYTES,
    max_prompt_tokens: Optional[int] = None,
) -> Dict[str, Any]:
    """Evaluate active conversation transcript size and tail prompt-token budget (`DEC-017`)."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    if max_transcript_bytes <= 0:
        raise ValueError("--max-transcript-bytes must be > 0")
    eff_max_tokens = (
        int(max_prompt_tokens)
        if max_prompt_tokens is not None
        else (cfg.rule0.context_compact_hint_tokens if cfg.rule0.context_compact_hint_tokens > 0 else DEFAULT_MAX_SESSION_PROMPT_TOKENS)
    )
    if eff_max_tokens <= 0:
        raise ValueError("--max-prompt-tokens must be > 0")

    raw_tp = (
        str(transcript_path).strip()
        if transcript_path is not None and str(transcript_path).strip()
        else (os.environ.get("RULE0_TRANSCRIPT_PATH", "").strip() or os.environ.get("ANTIGRAVITY_TRANSCRIPT_PATH", "").strip())
    )
    if not raw_tp:
        return {
            "ok": True,
            "status": "no_transcript",
            "transcript_path": None,
            "transcript_bytes": None,
            "latest_prompt_tokens": None,
            "max_transcript_bytes": max_transcript_bytes,
            "max_prompt_tokens": eff_max_tokens,
            "reasons": [],
            "recommendation": None,
        }

    tp = Path(raw_tp)
    if _is_symlink_or_junction(tp) or not tp.is_file():
        return {
            "ok": True,
            "status": "no_transcript",
            "transcript_path": str(tp),
            "transcript_bytes": None,
            "latest_prompt_tokens": None,
            "max_transcript_bytes": max_transcript_bytes,
            "max_prompt_tokens": eff_max_tokens,
            "reasons": [],
            "recommendation": None,
        }

    size_bytes = int(tp.stat().st_size)
    tail = inspect_transcript_tail(tp)
    latest_tokens = tail.latest_prompt_tokens if tail is not None else None
    reasons: List[str] = []
    if size_bytes > max_transcript_bytes:
        reasons.append(
            f"transcript size {size_bytes} bytes exceeds budget {max_transcript_bytes} bytes"
        )
    if latest_tokens is not None and latest_tokens >= eff_max_tokens:
        reasons.append(
            f"latest prompt context {latest_tokens} tokens >= ceiling {eff_max_tokens} tokens"
        )

    exceeded = bool(reasons)
    recommendation = (
        "Run `ssc` (`session-shutdown-check`) to emit a concise handoff prompt and boot the SDLC rolling train in a fresh tab (or run `/compact` first) so wave wakeups do not re-bill oversized uncached context."
        if exceeded
        else None
    )
    return {
        "ok": not exceeded,
        "status": "exceeded" if exceeded else "within_budget",
        "transcript_path": str(tp),
        "transcript_bytes": size_bytes,
        "latest_prompt_tokens": latest_tokens,
        "max_transcript_bytes": max_transcript_bytes,
        "max_prompt_tokens": eff_max_tokens,
        "reasons": reasons,
        "recommendation": recommendation,
    }


def run_session_budget_cli(
    repo_root: Path,
    *,
    config: ProjectConfig,
    transcript_path: Optional[str],
    max_transcript_bytes: int,
    max_prompt_tokens: Optional[int],
    as_json: bool,
) -> int:
    """CLI handler for `rule0 guard --check-session-budget` (`DEC-017`)."""
    try:
        report = check_session_context_budget(
            repo_root,
            config=config,
            transcript_path=transcript_path,
            max_transcript_bytes=max_transcript_bytes,
            max_prompt_tokens=max_prompt_tokens,
        )
    except ValueError as exc:
        if as_json:
            print(json.dumps({"ok": False, "status": "invalid_args", "error": str(exc)}, indent=2))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if as_json:
        print(json.dumps(report, indent=2, allow_nan=False))
    elif report["ok"]:
        tok_str = f"{report['latest_prompt_tokens']} tokens" if report["latest_prompt_tokens"] is not None else "n/a"
        print(f"SESSION BUDGET [OK]: status={report['status']}, latest_prompt_tokens={tok_str}")
    else:
        print(f"SESSION BUDGET [EXCEEDED]: {'; '.join(report['reasons'])}")
        print(f"RECOMMENDATION: {report['recommendation']}")
    return 0 if report["ok"] else 1

