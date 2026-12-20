"""Fail-closed Spec-Driven Iterative Development (SDID) validator and deterministic index compiler.

Pure Python standard library (`>= 3.12`) enforcing the 5-layer clean-room `spec/` architecture:
  1. `spec/architecture/system_graph.json` (acyclic DAG, tier allowlist, forbidden dependencies)
  2. `spec/schemas/*.schema.json` (finite JSON Schema objects with title, type, properties)
  3. `spec/capabilities/CAP-*.md` (YAML-subset frontmatter, required H2 sections, path-safe refs)
  4. `spec/decisions/DEC-*.md` (evidence_refs, reopen_triggers, anti_specs, ledger verification)
  5. `spec/contracts/` + deterministic compiled `spec/spec_graph.json` and `spec/SPEC_INDEX.md`
"""

from __future__ import annotations

import argparse
import ast
from dataclasses import dataclass
import fnmatch
import glob as globlib
import json
import math
import os
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

sys.dont_write_bytecode = True

if __package__ in (None, ""):
    _THIS_ROOT = str(Path(__file__).resolve().parent.parent)
    if _THIS_ROOT not in sys.path:
        sys.path.insert(0, _THIS_ROOT)

from rule0.config import ProjectConfig, load_config

VALID_TIERS: frozenset[str] = frozenset(
    {
        "core",
        "domain",
        "service",
        "adapter",
        "interface",
        "runtime",
        "infra",
        "data",
        "eval",
        "tooling",
    }
)

VALID_DECISION_STATUSES: frozenset[str] = frozenset(
    {
        "accepted",
        "provisional",
        "pending_decision",
        "superseded",
        "rejected",
    }
)

VALID_BLOCKING_FOR: frozenset[str] = frozenset(
    {
        "none",
        "preprod",
        "release",
    }
)

VALID_OPEN_QUESTION_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "question",
        "default_in_code",
        "blocking_for",
        "options",
        "tracking_issue",
    }
)

TYPED_EVIDENCE_PREFIXES: Tuple[str, ...] = (
    "run:",
    "pr:",
    "issue:",
    "commit:",
    "doc:",
    "test:",
    "audit:",
)

_ISSUE_OR_PR_REF_RE = re.compile(r"^(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?#?([1-9][0-9]*)$")
_TICKET_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*-[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*$")
_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
_RULE0_OK_RE = re.compile(r"#\s*rule0-ok\s*:")

CAP_REQUIRED_FRONTMATTER_KEYS: Tuple[str, ...] = (
    "id",
    "title",
    "status",
    "owner_node",
    "tier",
    "schemas",
    "decisions",
    "contracts",
    "source_issues",
    "source_prs",
)

CAP_REQUIRED_HEADINGS: Tuple[str, ...] = (
    "## Purpose & Behavior",
    "## Fail-Closed Invariants",
    "## Abstract Operator Affordances",
)

DEC_REQUIRED_FRONTMATTER_KEYS: Tuple[str, ...] = (
    "id",
    "title",
    "status",
    "evidence_refs",
    "reopen_triggers",
    "anti_specs",
    "capabilities",
    "source_issues",
    "source_prs",
)

DEC_REQUIRED_HEADINGS: Tuple[str, ...] = (
    "## Context & Evidence",
    "## Decision",
    "## Anti-Specs (Do Not Rebuild)",
)

NODE_REQUIRED_KEYS: Tuple[str, ...] = (
    "id",
    "name",
    "tier",
    "purpose",
    "depends_on",
    "forbidden_deps",
    "capabilities",
)

_YAML_KEY_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*)\s*:\s*(.*)$")
_YAML_MAP_ENTRY_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*):(?:\s+(.*)|\s*)$")
_INT_RE = re.compile(r"^-?[0-9]+$")
_FLOAT_RE = re.compile(r"^-?(?:[0-9]+\.[0-9]*|\.[0-9]+|[0-9]+)(?:[eE][+-]?[0-9]+)?$")
_HASH_DIGITS_RE = re.compile(r"^#[0-9]+$")
_FORBIDDEN_UNQUOTED_PREFIXES = ("{", "[", "*", "&", "!", "|", ">", "@", "`")


class SpecGuardError(ValueError):
    """Raised fail-closed when spec parsing, validation, or path safety fails."""


@dataclass(frozen=True)
class ParsedMarkdownSpec:
    """Parsed YAML-subset frontmatter and Markdown body."""

    frontmatter: Dict[str, Any]
    body: str
    headings: Tuple[str, ...]


def _reject_bad_json_constant(const_str: str) -> Any:
    raise SpecGuardError(f"Non-finite JSON constant is forbidden: {const_str!r}")


def _parse_finite_json_float(raw: str) -> float:
    val = float(raw)
    if not math.isfinite(val):
        raise SpecGuardError(f"Non-finite JSON float overflow is forbidden: {raw!r}")
    return val


def _strip_inline_comment(raw: str) -> str:
    """Strip unquoted `# ...` comment when preceded by whitespace or at index 0."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(raw):
        if escaped:
            escaped = False
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch == "#" and (idx == 0 or raw[idx - 1].isspace()):
            return raw[:idx].rstrip()
    return raw.rstrip()


def _parse_quoted_string(raw: str, *, source: str, line_no: int) -> str:
    quote = raw[0]
    if len(raw) < 2 or raw[-1] != quote:
        raise SpecGuardError(f"{source}:{line_no}: Unterminated quoted string {raw!r}")
    inner = raw[1:-1]
    if quote == "'":
        if "'" in inner.replace("''", ""):
            raise SpecGuardError(f"{source}:{line_no}: Invalid single-quoted string {raw!r}")
        return inner.replace("''", "'")

    out: List[str] = []
    idx = 0
    while idx < len(inner):
        ch = inner[idx]
        if ch == "\\":
            idx += 1
            if idx >= len(inner):
                raise SpecGuardError(f"{source}:{line_no}: Trailing backslash in double-quoted string")
            esc = inner[idx]
            escape_map = {'"': '"', "\\": "\\", "n": "\n", "r": "\r", "t": "\t", "/": "/"}
            if esc not in escape_map:
                raise SpecGuardError(f"{source}:{line_no}: Unsupported escape \\{esc} in double-quoted string")
            out.append(escape_map[esc])
        elif ch == '"':
            raise SpecGuardError(f"{source}:{line_no}: Unescaped quote inside double-quoted string")
        else:
            out.append(ch)
        idx += 1
    return "".join(out)


def _parse_yaml_scalar(raw: str, *, source: str, line_no: int) -> Any:
    cleaned = _strip_inline_comment(raw).strip()
    if not cleaned:
        raise SpecGuardError(f"{source}:{line_no}: Expected scalar value, got empty expression")
    if cleaned[0] in ('"', "'"):
        return _parse_quoted_string(cleaned, source=source, line_no=line_no)
    if cleaned[0] in _FORBIDDEN_UNQUOTED_PREFIXES:
        raise SpecGuardError(f"{source}:{line_no}: Unsupported YAML construct starting with {cleaned[0]!r}")

    lower = cleaned.lower()
    if lower == "true":
        return True
    if lower == "false":
        return False
    if lower in ("null", "~"):
        return None
    if lower in ("nan", ".nan", "inf", "+inf", "-inf", ".inf", "+.inf", "-.inf"):
        raise SpecGuardError(f"{source}:{line_no}: Non-finite numeric literal {cleaned!r} is forbidden")
    if _INT_RE.match(cleaned):
        return int(cleaned)
    if _FLOAT_RE.match(cleaned):
        val = float(cleaned)
        if not math.isfinite(val):
            raise SpecGuardError(f"{source}:{line_no}: Non-finite float {cleaned!r} is forbidden")
        return val
    return cleaned


def _parse_inline_list(raw: str, *, source: str, line_no: int) -> List[Any]:
    cleaned = _strip_inline_comment(raw).strip()
    if not cleaned.startswith("[") or not cleaned.endswith("]"):
        raise SpecGuardError(f"{source}:{line_no}: Malformed inline list {raw!r}")
    inner = cleaned[1:-1].strip()
    if not inner:
        return []

    tokens: List[str] = []
    cur: List[str] = []
    in_single = False
    in_double = False
    escaped = False
    for ch in inner:
        if escaped:
            cur.append(ch)
            escaped = False
            continue
        if in_double:
            cur.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            cur.append(ch)
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
            cur.append(ch)
        elif ch == "'":
            in_single = True
            cur.append(ch)
        elif ch == ",":
            tok = "".join(cur).strip()
            if not tok:
                raise SpecGuardError(f"{source}:{line_no}: Empty element in inline list {raw!r}")
            tokens.append(tok)
            cur = []
        elif ch in ("[", "]", "{", "}"):
            raise SpecGuardError(f"{source}:{line_no}: Nested collections are unsupported in inline list {raw!r}")
        else:
            cur.append(ch)

    if in_single or in_double or escaped:
        raise SpecGuardError(f"{source}:{line_no}: Unterminated quote in inline list {raw!r}")
    last_tok = "".join(cur).strip()
    if not last_tok:
        raise SpecGuardError(f"{source}:{line_no}: Trailing comma in inline list {raw!r}")
    tokens.append(last_tok)
    return [_parse_yaml_scalar(tok, source=source, line_no=line_no) for tok in tokens]


def _extract_h2_headings(body: str) -> Tuple[str, ...]:
    headings: List[str] = []
    fence: Optional[str] = None
    for line in body.splitlines():
        stripped = line.strip()
        if fence is None:
            if stripped.startswith("```") or stripped.startswith("~~~"):
                fence = stripped[:3]
                continue
            if stripped.startswith("## "):
                headings.append(stripped)
        else:
            if stripped.startswith(fence):
                fence = None
    return tuple(headings)


def _parse_flat_block_list(
    fm_lines: Sequence[str],
    start_idx: int,
    *,
    min_indent: int,
    key: str,
    source: str,
) -> Tuple[List[Any], int]:
    """Parse a flat `- scalar` block list whose lines are indented at least ``min_indent`` spaces."""
    items: List[Any] = []
    idx = start_idx
    while idx < len(fm_lines):
        sub_line = fm_lines[idx]
        sub_no = idx + 2
        if "\t" in sub_line[: len(sub_line) - len(sub_line.lstrip(" \t"))]:
            raise SpecGuardError(f"{source}:{sub_no}: Tab indentation is forbidden in YAML frontmatter")
        sub_stripped = sub_line.strip()
        if not sub_stripped or sub_stripped.startswith("#"):
            idx += 1
            continue
        sub_indent = len(sub_line) - len(sub_line.lstrip(" "))
        if sub_indent < min_indent:
            break
        if sub_stripped.startswith("- "):
            item_raw = sub_stripped[2:].strip()
            if not item_raw:
                raise SpecGuardError(f"{source}:{sub_no}: Empty block list item for key {key!r}")
            items.append(_parse_yaml_scalar(item_raw, source=source, line_no=sub_no))
            idx += 1
            continue
        if sub_stripped == "-":
            raise SpecGuardError(f"{source}:{sub_no}: Empty block list item '-' for key {key!r}")
        raise SpecGuardError(
            f"{source}:{sub_no}: Nested mappings/blocks are unsupported under {key!r}: {sub_line!r}"
        )
    if not items:
        raise SpecGuardError(f"{source}:{start_idx + 1}: Key {key!r} has empty value and no '- item' list")
    return items, idx


def _parse_mapping_list_item(
    fm_lines: Sequence[str],
    idx: int,
    *,
    dash_indent: int,
    first_key: str,
    first_val_raw: str,
    key_indent: int,
    parent_key: str,
    source: str,
) -> Tuple[Dict[str, Any], int]:
    """Parse a single `- key: value` flat mapping item inside a YAML-subset block list."""
    item_dict: Dict[str, Any] = {}

    def _assign_entry(entry_key: str, entry_val_raw: str, cur_idx: int) -> int:
        line_no = cur_idx + 2
        if entry_key in item_dict:
            raise SpecGuardError(
                f"{source}:{line_no}: Duplicate key {entry_key!r} inside list item for {parent_key!r}"
            )
        val_nc = _strip_inline_comment(entry_val_raw).strip()
        if val_nc == "":
            sub_items, next_idx = _parse_flat_block_list(
                fm_lines,
                cur_idx + 1,
                min_indent=key_indent + 1,
                key=f"{parent_key}.{entry_key}",
                source=source,
            )
            item_dict[entry_key] = sub_items
            return next_idx
        if val_nc.startswith("["):
            item_dict[entry_key] = _parse_inline_list(entry_val_raw, source=source, line_no=line_no)
        else:
            item_dict[entry_key] = _parse_yaml_scalar(entry_val_raw, source=source, line_no=line_no)
        return cur_idx + 1

    idx = _assign_entry(first_key, first_val_raw, idx)
    while idx < len(fm_lines):
        sub_line = fm_lines[idx]
        sub_no = idx + 2
        if "\t" in sub_line[: len(sub_line) - len(sub_line.lstrip(" \t"))]:
            raise SpecGuardError(f"{source}:{sub_no}: Tab indentation is forbidden in YAML frontmatter")
        sub_stripped = sub_line.strip()
        if not sub_stripped or sub_stripped.startswith("#"):
            idx += 1
            continue
        sub_indent = len(sub_line) - len(sub_line.lstrip(" "))
        if sub_indent <= dash_indent:
            break
        if sub_indent != key_indent:
            raise SpecGuardError(
                f"{source}:{sub_no}: Unexpected indentation in mapping item for {parent_key!r}: {sub_line!r}"
            )
        entry_match = _YAML_MAP_ENTRY_RE.match(sub_stripped)
        if not entry_match:
            raise SpecGuardError(
                f"{source}:{sub_no}: Expected 'key: value' inside mapping item for {parent_key!r}: {sub_line!r}"
            )
        idx = _assign_entry(entry_match.group(1), entry_match.group(2) or "", idx)
    return item_dict, idx


def parse_yaml_subset_frontmatter(text: str, *, source: str = "<markdown>") -> ParsedMarkdownSpec:
    """Parse strict YAML-subset frontmatter (flat scalars, lists, and lists of flat mappings)."""
    cleaned = text[1:] if text.startswith("\ufeff") else text
    lines = cleaned.splitlines()
    if not lines or lines[0].rstrip() != "---":
        raise SpecGuardError(f"{source}:1: Missing opening '---' YAML frontmatter delimiter on line 1")

    close_idx: Optional[int] = None
    for idx in range(1, len(lines)):
        if lines[idx].rstrip() == "---":
            close_idx = idx
            break
    if close_idx is None:
        raise SpecGuardError(f"{source}:1: Unclosed YAML frontmatter (missing closing '---')")

    fm_lines = lines[1:close_idx]
    body = "\n".join(lines[close_idx + 1 :])
    data: Dict[str, Any] = {}

    idx = 0
    while idx < len(fm_lines):
        raw_line = fm_lines[idx]
        line_no = idx + 2
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            raise SpecGuardError(f"{source}:{line_no}: Tab indentation is forbidden in YAML frontmatter")
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        if raw_line.startswith(" "):
            raise SpecGuardError(f"{source}:{line_no}: Unexpected indented line outside a list block: {raw_line!r}")

        match = _YAML_KEY_RE.match(raw_line)
        if not match:
            raise SpecGuardError(f"{source}:{line_no}: Malformed YAML frontmatter line {raw_line!r}")
        key = match.group(1)
        val_raw = match.group(2)
        if key in data:
            raise SpecGuardError(f"{source}:{line_no}: Duplicate frontmatter key {key!r}")

        val_no_comment = _strip_inline_comment(val_raw).strip()
        if val_no_comment == "":
            items: List[Any] = []
            saw_mapping = False
            saw_scalar = False
            idx += 1
            while idx < len(fm_lines):
                sub_line = fm_lines[idx]
                sub_no = idx + 2
                if "\t" in sub_line[: len(sub_line) - len(sub_line.lstrip(" \t"))]:
                    raise SpecGuardError(f"{source}:{sub_no}: Tab indentation is forbidden in YAML frontmatter")
                sub_stripped = sub_line.strip()
                if not sub_stripped or sub_stripped.startswith("#"):
                    idx += 1
                    continue
                if sub_stripped.startswith("- "):
                    after_dash = sub_stripped[2:]
                    item_raw = after_dash.strip()
                    if not item_raw:
                        raise SpecGuardError(f"{source}:{sub_no}: Empty block list item for key {key!r}")
                    map_match = _YAML_MAP_ENTRY_RE.match(item_raw)
                    if map_match:
                        if saw_scalar:
                            raise SpecGuardError(
                                f"{source}:{sub_no}: Cannot mix scalar and mapping items under list key {key!r}"
                            )
                        saw_mapping = True
                        dash_indent = len(sub_line) - len(sub_line.lstrip(" "))
                        lead_after_dash = len(after_dash) - len(after_dash.lstrip(" "))
                        key_indent = dash_indent + 2 + lead_after_dash
                        item_dict, idx = _parse_mapping_list_item(
                            fm_lines,
                            idx,
                            dash_indent=dash_indent,
                            first_key=map_match.group(1),
                            first_val_raw=map_match.group(2) or "",
                            key_indent=key_indent,
                            parent_key=key,
                            source=source,
                        )
                        items.append(item_dict)
                        continue
                    if saw_mapping:
                        raise SpecGuardError(
                            f"{source}:{sub_no}: Cannot mix mapping and scalar items under list key {key!r}"
                        )
                    saw_scalar = True
                    items.append(_parse_yaml_scalar(item_raw, source=source, line_no=sub_no))
                    idx += 1
                    continue
                if sub_stripped == "-":
                    raise SpecGuardError(f"{source}:{sub_no}: Empty block list item '-' for key {key!r}")
                if sub_line.startswith(" "):
                    raise SpecGuardError(
                        f"{source}:{sub_no}: Nested mappings/blocks are unsupported under {key!r}: {sub_line!r}"
                    )
                break
            if not items:
                raise SpecGuardError(f"{source}:{line_no}: Key {key!r} has empty value and no '- item' list")
            data[key] = items
            continue

        if val_no_comment.startswith("["):
            data[key] = _parse_inline_list(val_raw, source=source, line_no=line_no)
        else:
            data[key] = _parse_yaml_scalar(val_raw, source=source, line_no=line_no)
        idx += 1

    return ParsedMarkdownSpec(frontmatter=data, body=body, headings=_extract_h2_headings(body))


def _ensure_path_inside_root(candidate: Path, repo_root: Path, *, source: str) -> Tuple[Path, str]:
    """Verify ``candidate`` (including symlinks) resolves strictly inside ``repo_root``."""
    root_res = repo_root.resolve()
    resolved = candidate.resolve()
    try:
        rel = resolved.relative_to(root_res).as_posix()
    except ValueError as exc:
        raise SpecGuardError(f"{source}: Path {candidate} escapes repo_root") from exc
    return resolved, rel


def resolve_inside_root(raw_path: str, repo_root: Path, *, field: str, source: str) -> Path:
    """Resolve a repo-relative path strictly inside ``repo_root`` (fail-closed path-traversal guard)."""
    if not isinstance(raw_path, str) or not raw_path.strip() or "\x00" in raw_path:
        raise SpecGuardError(f"{source}: Field {field!r} contains invalid path {raw_path!r}")
    candidate_str = raw_path.strip()
    cand = Path(candidate_str)
    if cand.is_absolute() or (len(candidate_str) >= 2 and candidate_str[1] == ":"):
        raise SpecGuardError(f"{source}: Field {field!r} must be repo-relative, got {raw_path!r}")
    resolved, _ = _ensure_path_inside_root(repo_root.resolve() / cand, repo_root, source=f"{source} ({field})")
    return resolved


def _require_nonempty_str(val: Any, *, field: str, source: str) -> str:
    if not isinstance(val, str) or not val.strip():
        raise SpecGuardError(f"{source}: Field {field!r} must be a non-empty string")
    return val.strip()


def _require_str_list(val: Any, *, field: str, source: str, allow_empty: bool = True) -> List[str]:
    if not isinstance(val, list):
        raise SpecGuardError(f"{source}: Field {field!r} must be a list of strings")
    out: List[str] = []
    for item in val:
        if not isinstance(item, str) or not item.strip():
            raise SpecGuardError(f"{source}: Field {field!r} must contain only non-empty strings, got {item!r}")
        out.append(item.strip())
    if not allow_empty and not out:
        raise SpecGuardError(f"{source}: Field {field!r} must be a non-empty list")
    return out


def _normalize_ref_list(val: Any, *, field: str, source: str) -> List[str]:
    if not isinstance(val, list):
        raise SpecGuardError(f"{source}: Field {field!r} must be a list of issue/PR IDs")
    out: List[str] = []
    for item in val:
        if isinstance(item, bool):
            raise SpecGuardError(f"{source}: Field {field!r} cannot contain boolean {item!r}")
        if isinstance(item, int):
            if item <= 0:
                raise SpecGuardError(f"{source}: Field {field!r} integer ID must be > 0, got {item}")
            out.append(str(item))
        elif isinstance(item, str) and item.strip():
            s = item.strip()
            if _HASH_DIGITS_RE.match(s):
                s = s[1:]
            out.append(s)
        else:
            raise SpecGuardError(f"{source}: Field {field!r} contains invalid ref {item!r}")
    return out


def _collect_field(
    fn: Any,
    *args: Any,
    errors: List[str],
    prefix: str,
    default: Any = None,
    **kwargs: Any,
) -> Tuple[bool, Any]:
    try:
        return True, fn(*args, **kwargs)
    except SpecGuardError as exc:
        errors.append(f"{prefix} {exc}")
        return False, default


def _load_json_object(path: Path, *, source: str) -> Dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise SpecGuardError(f"{source}: Unreadable JSON file: {exc}") from exc
    try:
        parsed = json.loads(
            raw,
            parse_constant=_reject_bad_json_constant,
            parse_float=_parse_finite_json_float,
        )
    except json.JSONDecodeError as exc:
        raise SpecGuardError(f"{source}: Malformed JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise SpecGuardError(f"{source}: Top-level JSON value must be an object")
    return parsed


def _validate_system_graph(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    errors: List[str],
) -> Dict[str, Dict[str, Any]]:
    graph_file = spec_path / "architecture" / "system_graph.json"
    source = f"{spec_rel}/architecture/system_graph.json"
    try:
        resolved_graph, source = _ensure_path_inside_root(graph_file, repo_root, source=source)
    except SpecGuardError as exc:
        errors.append(f"[Architecture] {exc}")
        return {}
    if not resolved_graph.is_file():
        errors.append(f"[Architecture] Missing required file {source}")
        return {}

    try:
        payload = _load_json_object(resolved_graph, source=source)
    except SpecGuardError as exc:
        errors.append(f"[Architecture] {exc}")
        return {}

    nodes_raw = payload.get("nodes")
    if not isinstance(nodes_raw, list) or not nodes_raw:
        errors.append(f"[Architecture] {source}: 'nodes' must be a non-empty list")
        return {}

    nodes_by_id: Dict[str, Dict[str, Any]] = {}
    for idx, raw_node in enumerate(nodes_raw):
        node_src = f"{source}:nodes[{idx}]"
        if not isinstance(raw_node, dict):
            errors.append(f"[Architecture] {node_src}: node entry must be an object")
            continue
        missing = [k for k in NODE_REQUIRED_KEYS if k not in raw_node]
        if missing:
            errors.append(f"[Architecture] {node_src}: missing required keys {missing}")
            continue
        try:
            nid = _require_nonempty_str(raw_node["id"], field="id", source=node_src)
            name = _require_nonempty_str(raw_node["name"], field="name", source=node_src)
            tier = _require_nonempty_str(raw_node["tier"], field="tier", source=node_src)
            purpose = _require_nonempty_str(raw_node["purpose"], field="purpose", source=node_src)
            depends_on = _require_str_list(raw_node["depends_on"], field="depends_on", source=node_src)
            forbidden_deps = _require_str_list(raw_node["forbidden_deps"], field="forbidden_deps", source=node_src)
            capabilities = _require_str_list(raw_node["capabilities"], field="capabilities", source=node_src)
            module_globs = (
                _require_str_list(raw_node["module_globs"], field="module_globs", source=node_src)
                if "module_globs" in raw_node
                else []
            )
        except SpecGuardError as exc:
            errors.append(f"[Architecture] {exc}")
            continue

        if tier not in VALID_TIERS:
            errors.append(f"[Architecture] {node_src}: invalid tier {tier!r}; allowed={sorted(VALID_TIERS)}")
        if nid in nodes_by_id:
            errors.append(f"[Architecture] {source}: duplicate node id {nid!r}")
            continue

        node_entry: Dict[str, Any] = {
            "id": nid,
            "name": name,
            "tier": tier,
            "purpose": purpose,
            "depends_on": depends_on,
            "forbidden_deps": forbidden_deps,
            "capabilities": capabilities,
        }
        if module_globs:
            node_entry["module_globs"] = module_globs
        nodes_by_id[nid] = node_entry

    for nid, node in sorted(nodes_by_id.items()):
        for dep in node["depends_on"]:
            if dep == nid:
                errors.append(f"[Architecture] Node {nid!r} has self-dependency in depends_on")
            elif dep not in nodes_by_id:
                errors.append(f"[Architecture] Node {nid!r} depends_on unknown node {dep!r}")
        for fdep in node["forbidden_deps"]:
            if fdep == nid:
                errors.append(f"[Architecture] Node {nid!r} lists itself in forbidden_deps")
            elif fdep not in nodes_by_id:
                errors.append(f"[Architecture] Node {nid!r} forbidden_deps references unknown node {fdep!r}")
        overlap = sorted(set(node["depends_on"]) & set(node["forbidden_deps"]))
        if overlap:
            errors.append(f"[Architecture] Node {nid!r} both depends_on and forbids {overlap}")

    # Cycle detection (3-color DFS)
    state: Dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
    reported_cycles: Set[Tuple[str, ...]] = set()

    def _dfs_cycle(curr: str, stack: List[str]) -> None:
        state[curr] = 1
        stack.append(curr)
        for nxt in nodes_by_id[curr]["depends_on"]:
            if nxt not in nodes_by_id or nxt == curr:
                continue
            nxt_state = state.get(nxt, 0)
            if nxt_state == 1:
                cyc_start = stack.index(nxt)
                cyc = tuple(stack[cyc_start:] + [nxt])
                if cyc not in reported_cycles:
                    reported_cycles.add(cyc)
                    errors.append(f"[Architecture] Dependency cycle detected: {' -> '.join(cyc)}")
            elif nxt_state == 0:
                _dfs_cycle(nxt, stack)
        stack.pop()
        state[curr] = 2

    for nid in sorted(nodes_by_id):
        if state.get(nid, 0) == 0:
            _dfs_cycle(nid, [])

    # Transitive forbidden_deps check (only on reachable nodes; safe even if cycles exist)
    for nid, node in sorted(nodes_by_id.items()):
        forbidden_set = set(node["forbidden_deps"])
        if not forbidden_set:
            continue
        visited: Set[str] = set()
        queue: List[str] = [d for d in node["depends_on"] if d in nodes_by_id and d != nid]
        while queue:
            cur = queue.pop(0)
            if cur in visited:
                continue
            visited.add(cur)
            if cur in forbidden_set and cur not in node["depends_on"]:
                errors.append(f"[Architecture] Node {nid!r} transitively depends on forbidden node {cur!r}")
            for nxt in nodes_by_id[cur]["depends_on"]:
                if nxt in nodes_by_id and nxt not in visited and nxt != nid:
                    queue.append(nxt)

    return nodes_by_id


def _validate_schemas(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    errors: List[str],
) -> Dict[str, Dict[str, Any]]:
    schemas_dir = spec_path / "schemas"
    try:
        resolved_dir, _ = _ensure_path_inside_root(schemas_dir, repo_root, source=f"{spec_rel}/schemas")
    except SpecGuardError as exc:
        errors.append(f"[Schemas] {exc}")
        return {}
    if not resolved_dir.is_dir():
        errors.append(f"[Schemas] Missing directory {spec_rel}/schemas")
        return {}

    out: Dict[str, Dict[str, Any]] = {}
    for schema_file in sorted(resolved_dir.glob("*.schema.json")):
        try:
            resolved_schema, rel = _ensure_path_inside_root(
                schema_file, repo_root, source=f"{spec_rel}/schemas/{schema_file.name}"
            )
            obj = _load_json_object(resolved_schema, source=rel)
            title = _require_nonempty_str(obj.get("title"), field="title", source=rel)
            schema_type = _require_nonempty_str(obj.get("type"), field="type", source=rel)
            props = obj.get("properties")
            if not isinstance(props, dict):
                raise SpecGuardError(f"{rel}: Field 'properties' must be a JSON object")
        except SpecGuardError as exc:
            errors.append(f"[Schemas] {exc}")
            continue
        out[rel] = {
            "path": rel,
            "title": title,
            "type": schema_type,
            "properties": sorted(str(k) for k in props.keys()),
        }
    return out


def _validate_capabilities(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    nodes_by_id: Mapping[str, Mapping[str, Any]],
    schemas_by_path: Mapping[str, Mapping[str, Any]],
    errors: List[str],
) -> Tuple[Dict[str, Dict[str, Any]], Set[str]]:
    cap_dir = spec_path / "capabilities"
    try:
        resolved_dir, _ = _ensure_path_inside_root(cap_dir, repo_root, source=f"{spec_rel}/capabilities")
    except SpecGuardError as exc:
        errors.append(f"[Capabilities] {exc}")
        return {}, set()
    if not resolved_dir.is_dir():
        errors.append(f"[Capabilities] Missing directory {spec_rel}/capabilities")
        return {}, set()

    root_res = repo_root.resolve()
    caps: Dict[str, Dict[str, Any]] = {}
    contracts: Set[str] = set()

    for cap_file in sorted(resolved_dir.glob("CAP-*.md")):
        try:
            resolved_cap, rel = _ensure_path_inside_root(
                cap_file, repo_root, source=f"{spec_rel}/capabilities/{cap_file.name}"
            )
            raw = resolved_cap.read_text(encoding="utf-8")
            parsed = parse_yaml_subset_frontmatter(raw, source=rel)
        except (OSError, UnicodeDecodeError, SpecGuardError) as exc:
            errors.append(f"[Capabilities] {exc}")
            continue

        fm = parsed.frontmatter
        missing_keys = [k for k in CAP_REQUIRED_FRONTMATTER_KEYS if k not in fm]
        if missing_keys:
            errors.append(f"[Capabilities] {rel}: missing required frontmatter keys {missing_keys}")
            continue

        ok_id, cid = _collect_field(_require_nonempty_str, fm["id"], field="id", source=rel, errors=errors, prefix="[Capabilities]", default="")
        ok_title, title = _collect_field(_require_nonempty_str, fm["title"], field="title", source=rel, errors=errors, prefix="[Capabilities]", default="")
        ok_status, status = _collect_field(_require_nonempty_str, fm["status"], field="status", source=rel, errors=errors, prefix="[Capabilities]", default="")
        ok_owner, owner_node = _collect_field(_require_nonempty_str, fm["owner_node"], field="owner_node", source=rel, errors=errors, prefix="[Capabilities]", default="")
        ok_tier, tier = _collect_field(_require_nonempty_str, fm["tier"], field="tier", source=rel, errors=errors, prefix="[Capabilities]", default="")
        ok_schemas, schema_refs = _collect_field(_require_str_list, fm["schemas"], field="schemas", source=rel, errors=errors, prefix="[Capabilities]", default=[])
        ok_decs, decision_refs = _collect_field(_require_str_list, fm["decisions"], field="decisions", source=rel, errors=errors, prefix="[Capabilities]", default=[])
        ok_contracts, contract_refs = _collect_field(_require_str_list, fm["contracts"], field="contracts", source=rel, errors=errors, prefix="[Capabilities]", default=[])
        ok_issues, source_issues = _collect_field(_normalize_ref_list, fm["source_issues"], field="source_issues", source=rel, errors=errors, prefix="[Capabilities]", default=[])
        ok_prs, source_prs = _collect_field(_normalize_ref_list, fm["source_prs"], field="source_prs", source=rel, errors=errors, prefix="[Capabilities]", default=[])
        if not all([ok_id, ok_title, ok_status, ok_owner, ok_tier, ok_schemas, ok_decs, ok_contracts, ok_issues, ok_prs]):
            for req_h in CAP_REQUIRED_HEADINGS:
                if req_h not in parsed.headings:
                    errors.append(f"[Capabilities] {rel}: missing required body heading {req_h!r}")
            continue

        if cid != cap_file.stem:
            errors.append(f"[Capabilities] {rel}: id {cid!r} must match filename stem {cap_file.stem!r}")
        if cid in caps:
            errors.append(f"[Capabilities] {rel}: duplicate capability id {cid!r}")
            continue
        if tier not in VALID_TIERS:
            errors.append(f"[Capabilities] {rel}: invalid tier {tier!r}; allowed={sorted(VALID_TIERS)}")
        if owner_node not in nodes_by_id:
            errors.append(f"[Capabilities] {rel}: unknown owner_node {owner_node!r}")

        norm_schemas: List[str] = []
        for s_ref in schema_refs:
            try:
                resolved = resolve_inside_root(s_ref, repo_root, field="schemas", source=rel)
            except SpecGuardError as exc:
                errors.append(f"[Capabilities] {exc}")
                continue
            s_rel = resolved.relative_to(root_res).as_posix()
            if not resolved.is_file():
                errors.append(f"[Capabilities] {rel}: referenced schema does not exist: {s_ref!r}")
            elif s_rel not in schemas_by_path:
                errors.append(f"[Capabilities] {rel}: schema {s_ref!r} is not a validated spec schema")
            norm_schemas.append(s_rel)

        norm_contracts: List[str] = []
        for c_ref in contract_refs:
            try:
                resolved = resolve_inside_root(c_ref, repo_root, field="contracts", source=rel)
            except SpecGuardError as exc:
                errors.append(f"[Capabilities] {exc}")
                continue
            c_rel = resolved.relative_to(root_res).as_posix()
            if not resolved.is_file():
                errors.append(f"[Capabilities] {rel}: referenced contract does not exist: {c_ref!r}")
            else:
                contracts.add(c_rel)
            norm_contracts.append(c_rel)

        for req_h in CAP_REQUIRED_HEADINGS:
            if req_h not in parsed.headings:
                errors.append(f"[Capabilities] {rel}: missing required body heading {req_h!r}")

        caps[cid] = {
            "id": cid,
            "path": rel,
            "title": title,
            "status": status,
            "owner_node": owner_node,
            "tier": tier,
            "schemas": sorted(set(norm_schemas)),
            "decisions": sorted(set(decision_refs)),
            "contracts": sorted(set(norm_contracts)),
            "source_issues": sorted(set(source_issues)),
            "source_prs": sorted(set(source_prs)),
        }

    return caps, contracts


def _validate_decision_evidence_refs(
    *,
    did: str,
    rel: str,
    status: str,
    evidence_refs: Sequence[str],
    repo_root: Path,
    ledger_outcomes: Optional[Mapping[str, Set[str]]],
    errors: List[str],
) -> None:
    cited_ledger_runs: List[str] = []
    for ref in evidence_refs:
        if ref.startswith("run:"):
            run_id = ref[len("run:") :].strip()
            if not run_id:
                errors.append(f"[Decisions] {rel}: empty run_id in evidence_ref {ref!r}")
                continue
            cited_ledger_runs.append(run_id)
            if ledger_outcomes is not None and run_id not in ledger_outcomes:
                errors.append(f"[Decisions] {rel}: evidence_ref {ref!r} (run_id={run_id!r}) not found in ledger(s)")
        elif ref.startswith("pr:"):
            val = ref[len("pr:") :].strip()
            if not _ISSUE_OR_PR_REF_RE.match(val):
                errors.append(
                    f"[Decisions] {rel}: invalid pr evidence_ref {ref!r} (expected positive integer or owner/repo#N)"
                )
        elif ref.startswith("issue:"):
            val = ref[len("issue:") :].strip()
            if not (_ISSUE_OR_PR_REF_RE.match(val) or _TICKET_KEY_RE.match(val)):
                errors.append(
                    f"[Decisions] {rel}: invalid issue evidence_ref {ref!r} "
                    "(expected positive integer, owner/repo#N, or ticket key like ENG-142 / bd-a1b2)"
                )
        elif ref.startswith("commit:"):
            sha = ref[len("commit:") :].strip()
            if not _COMMIT_SHA_RE.match(sha):
                errors.append(f"[Decisions] {rel}: invalid commit evidence_ref {ref!r} (expected 7-40 hex chars)")
        elif ref.startswith(("doc:", "test:", "audit:")):
            prefix, rel_target = ref.split(":", 1)
            rel_target = rel_target.strip()
            if not rel_target:
                errors.append(f"[Decisions] {rel}: empty path in {prefix} evidence_ref {ref!r}")
                continue
            try:
                resolved = resolve_inside_root(rel_target, repo_root, field=f"evidence_refs[{prefix}]", source=rel)
            except SpecGuardError as exc:
                errors.append(f"[Decisions] {exc}")
                continue
            if not resolved.is_file():
                errors.append(f"[Decisions] {rel}: {prefix} evidence_ref {ref!r} does not exist on disk")
        else:
            # Bare unprefixed reference defaults to a ledger run_id for backwards compatibility
            cited_ledger_runs.append(ref)
            if ledger_outcomes is not None and ref not in ledger_outcomes:
                errors.append(f"[Decisions] {rel}: evidence_ref {ref!r} not found in ledger run_ids")

    # Semantic outcome check: an accepted decision citing ledger runs cannot rely solely on rejected_dead_end runs
    if status == "accepted" and ledger_outcomes is not None and cited_ledger_runs:
        present_runs = [rid for rid in cited_ledger_runs if rid in ledger_outcomes]
        if present_runs and all(
            ledger_outcomes[rid] and ledger_outcomes[rid] <= {"rejected_dead_end"} for rid in present_runs
        ):
            errors.append(
                f"[Decisions] {rel}: accepted decision {did!r} cites only rejected_dead_end ledger run(s): {present_runs}"
            )


def _validate_tracking_issue(val: Any, *, field: str, source: str) -> str:
    if isinstance(val, bool):
        raise SpecGuardError(f"{source}: Field {field!r} cannot be a boolean")
    if isinstance(val, int):
        if val <= 0:
            raise SpecGuardError(f"{source}: Field {field!r} integer issue ID must be > 0, got {val}")
        return str(val)
    if isinstance(val, str):
        s = val.strip()
        if not s:
            raise SpecGuardError(
                f"{source}: Field {field!r} must be a non-empty issue number, ticket key, or http(s) URL"
            )
        if _ISSUE_OR_PR_REF_RE.match(s):
            return s[1:] if _HASH_DIGITS_RE.match(s) else s
        if _TICKET_KEY_RE.match(s):
            return s
        parsed = urlparse(s)
        if parsed.scheme in ("http", "https") and parsed.netloc and not any(ch.isspace() for ch in s):
            return s
        raise SpecGuardError(
            f"{source}: Field {field!r} must be a positive issue ID, owner/repo#N, "
            f"ticket key (e.g. ENG-142 / bd-a1b2), or http(s) URL, got {val!r}"
        )
    raise SpecGuardError(f"{source}: Field {field!r} must be a positive integer or string, got {type(val).__name__}")


def _validate_blocking_for(val: Any, *, field: str, source: str) -> str:
    s = _require_nonempty_str(val, field=field, source=source)
    if s not in VALID_BLOCKING_FOR:
        raise SpecGuardError(f"{source}: Invalid {field} {s!r}; allowed={sorted(VALID_BLOCKING_FOR)}")
    return s


def _validate_decision_pending_fields(
    fm: Mapping[str, Any],
    *,
    did: str,
    rel: str,
    status: str,
    errors: List[str],
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    extra: Dict[str, Any] = {}
    is_pending = status == "pending_decision"

    if is_pending or ("default_in_code" in fm and fm["default_in_code"] is not None):
        if "default_in_code" not in fm:
            errors.append(f"[Decisions] {rel}: pending_decision requires non-empty 'default_in_code'")
        else:
            ok, val = _collect_field(
                _require_nonempty_str, fm["default_in_code"], field="default_in_code", source=rel, errors=errors, prefix="[Decisions]"
            )
            if ok:
                extra["default_in_code"] = val

    if is_pending or ("blocking_for" in fm and fm["blocking_for"] is not None):
        if "blocking_for" not in fm:
            errors.append(
                f"[Decisions] {rel}: pending_decision requires 'blocking_for' in {sorted(VALID_BLOCKING_FOR)}"
            )
        else:
            ok, val = _collect_field(
                _validate_blocking_for, fm["blocking_for"], field="blocking_for", source=rel, errors=errors, prefix="[Decisions]"
            )
            if ok:
                extra["blocking_for"] = val

    if is_pending or ("options" in fm and fm["options"] is not None):
        if "options" not in fm:
            errors.append(f"[Decisions] {rel}: pending_decision requires non-empty 'options' list")
        else:
            ok, val = _collect_field(
                _require_str_list,
                fm["options"],
                field="options",
                source=rel,
                allow_empty=False,
                errors=errors,
                prefix="[Decisions]",
            )
            if ok:
                extra["options"] = val

    if "tracking_issue" in fm and fm["tracking_issue"] is not None:
        ok, val = _collect_field(
            _validate_tracking_issue, fm["tracking_issue"], field="tracking_issue", source=rel, errors=errors, prefix="[Decisions]"
        )
        if ok:
            extra["tracking_issue"] = val

    open_questions: List[Dict[str, Any]] = []
    if "open_questions" in fm:
        raw_oqs = fm["open_questions"]
        if not isinstance(raw_oqs, list):
            errors.append(f"[Decisions] {rel}: Field 'open_questions' must be a list of objects")
        else:
            seen_oq_ids: Set[str] = set()
            for idx, raw_oq in enumerate(raw_oqs):
                oq_src = f"{rel}:open_questions[{idx}]"
                if not isinstance(raw_oq, dict):
                    errors.append(f"[Decisions] {oq_src}: entry must be a mapping object")
                    continue
                unknown = sorted(set(raw_oq.keys()) - VALID_OPEN_QUESTION_KEYS)
                if unknown:
                    errors.append(f"[Decisions] {oq_src}: unknown key(s) {unknown}")
                    continue

                if "id" in raw_oq:
                    ok_id, oq_id = _collect_field(
                        _require_nonempty_str, raw_oq["id"], field="id", source=oq_src, errors=errors, prefix="[Decisions]", default=""
                    )
                else:
                    ok_id, oq_id = True, f"{did}-OQ{idx + 1}"
                if ok_id and oq_id in seen_oq_ids:
                    errors.append(f"[Decisions] {oq_src}: duplicate open_question id {oq_id!r}")
                    ok_id = False
                elif ok_id:
                    seen_oq_ids.add(oq_id)

                if "question" not in raw_oq:
                    errors.append(f"[Decisions] {oq_src}: missing required field 'question'")
                    ok_q, question = False, ""
                else:
                    ok_q, question = _collect_field(
                        _require_nonempty_str, raw_oq["question"], field="question", source=oq_src, errors=errors, prefix="[Decisions]", default=""
                    )

                if "default_in_code" not in raw_oq:
                    errors.append(f"[Decisions] {oq_src}: missing required field 'default_in_code'")
                    ok_def, default_in_code = False, ""
                else:
                    ok_def, default_in_code = _collect_field(
                        _require_nonempty_str,
                        raw_oq["default_in_code"],
                        field="default_in_code",
                        source=oq_src,
                        errors=errors,
                        prefix="[Decisions]",
                        default="",
                    )

                if "blocking_for" not in raw_oq:
                    errors.append(f"[Decisions] {oq_src}: missing required field 'blocking_for'")
                    ok_blk, blocking_for = False, ""
                else:
                    ok_blk, blocking_for = _collect_field(
                        _validate_blocking_for,
                        raw_oq["blocking_for"],
                        field="blocking_for",
                        source=oq_src,
                        errors=errors,
                        prefix="[Decisions]",
                        default="",
                    )

                if "options" not in raw_oq:
                    errors.append(f"[Decisions] {oq_src}: missing required field 'options'")
                    ok_opts, options = False, []
                else:
                    ok_opts, options = _collect_field(
                        _require_str_list,
                        raw_oq["options"],
                        field="options",
                        source=oq_src,
                        allow_empty=False,
                        errors=errors,
                        prefix="[Decisions]",
                        default=[],
                    )

                tracking_issue: Optional[str] = None
                ok_ti = True
                if "tracking_issue" in raw_oq and raw_oq["tracking_issue"] is not None:
                    ok_ti, tracking_issue = _collect_field(
                        _validate_tracking_issue,
                        raw_oq["tracking_issue"],
                        field="tracking_issue",
                        source=oq_src,
                        errors=errors,
                        prefix="[Decisions]",
                    )

                if all([ok_id, ok_q, ok_def, ok_blk, ok_opts, ok_ti]):
                    oq_entry: Dict[str, Any] = {
                        "id": oq_id,
                        "question": question,
                        "default_in_code": default_in_code,
                        "blocking_for": blocking_for,
                        "options": options,
                    }
                    if tracking_issue is not None:
                        oq_entry["tracking_issue"] = tracking_issue
                    open_questions.append(oq_entry)

    return extra, open_questions


def _validate_decisions(
    spec_path: Path,
    repo_root: Path,
    spec_rel: str,
    ledger_outcomes: Optional[Mapping[str, Set[str]]],
    errors: List[str],
) -> Dict[str, Dict[str, Any]]:
    dec_dir = spec_path / "decisions"
    try:
        resolved_dir, _ = _ensure_path_inside_root(dec_dir, repo_root, source=f"{spec_rel}/decisions")
    except SpecGuardError as exc:
        errors.append(f"[Decisions] {exc}")
        return {}
    if not resolved_dir.is_dir():
        errors.append(f"[Decisions] Missing directory {spec_rel}/decisions")
        return {}

    decs: Dict[str, Dict[str, Any]] = {}
    for dec_file in sorted(resolved_dir.glob("DEC-*.md")):
        try:
            resolved_dec, rel = _ensure_path_inside_root(
                dec_file, repo_root, source=f"{spec_rel}/decisions/{dec_file.name}"
            )
            raw = resolved_dec.read_text(encoding="utf-8")
            parsed = parse_yaml_subset_frontmatter(raw, source=rel)
        except (OSError, UnicodeDecodeError, SpecGuardError) as exc:
            errors.append(f"[Decisions] {exc}")
            continue

        fm = parsed.frontmatter
        missing_keys = [k for k in DEC_REQUIRED_FRONTMATTER_KEYS if k not in fm]
        if missing_keys:
            errors.append(f"[Decisions] {rel}: missing required frontmatter keys {missing_keys}")
            continue

        ok_id, did = _collect_field(_require_nonempty_str, fm["id"], field="id", source=rel, errors=errors, prefix="[Decisions]", default="")
        ok_title, title = _collect_field(_require_nonempty_str, fm["title"], field="title", source=rel, errors=errors, prefix="[Decisions]", default="")
        ok_status, status = _collect_field(_require_nonempty_str, fm["status"], field="status", source=rel, errors=errors, prefix="[Decisions]", default="")
        ok_ev, evidence_refs = _collect_field(_require_str_list, fm["evidence_refs"], field="evidence_refs", source=rel, allow_empty=False, errors=errors, prefix="[Decisions]", default=[])
        ok_rt, reopen_triggers = _collect_field(_require_str_list, fm["reopen_triggers"], field="reopen_triggers", source=rel, allow_empty=False, errors=errors, prefix="[Decisions]", default=[])
        ok_anti, anti_specs = _collect_field(_require_str_list, fm["anti_specs"], field="anti_specs", source=rel, errors=errors, prefix="[Decisions]", default=[])
        ok_caps, cap_refs = _collect_field(_require_str_list, fm["capabilities"], field="capabilities", source=rel, errors=errors, prefix="[Decisions]", default=[])
        ok_issues, source_issues = _collect_field(_normalize_ref_list, fm["source_issues"], field="source_issues", source=rel, errors=errors, prefix="[Decisions]", default=[])
        ok_prs, source_prs = _collect_field(_normalize_ref_list, fm["source_prs"], field="source_prs", source=rel, errors=errors, prefix="[Decisions]", default=[])
        if not all([ok_id, ok_title, ok_status, ok_ev, ok_rt, ok_anti, ok_caps, ok_issues, ok_prs]):
            for req_h in DEC_REQUIRED_HEADINGS:
                if req_h not in parsed.headings:
                    errors.append(f"[Decisions] {rel}: missing required body heading {req_h!r}")
            continue

        if did != dec_file.stem:
            errors.append(f"[Decisions] {rel}: id {did!r} must match filename stem {dec_file.stem!r}")
        if did in decs:
            errors.append(f"[Decisions] {rel}: duplicate decision id {did!r}")
            continue
        if status not in VALID_DECISION_STATUSES:
            errors.append(
                f"[Decisions] {rel}: invalid status {status!r}; allowed={sorted(VALID_DECISION_STATUSES)}"
            )

        _validate_decision_evidence_refs(
            did=did,
            rel=rel,
            status=status,
            evidence_refs=evidence_refs,
            repo_root=repo_root,
            ledger_outcomes=ledger_outcomes,
            errors=errors,
        )

        extra_fields, open_questions = _validate_decision_pending_fields(
            fm,
            did=did,
            rel=rel,
            status=status,
            errors=errors,
        )

        for req_h in DEC_REQUIRED_HEADINGS:
            if req_h not in parsed.headings:
                errors.append(f"[Decisions] {rel}: missing required body heading {req_h!r}")

        dec_entry: Dict[str, Any] = {
            "id": did,
            "path": rel,
            "title": title,
            "status": status,
            "evidence_refs": sorted(set(evidence_refs)),
            "reopen_triggers": list(reopen_triggers),
            "anti_specs": list(anti_specs),
            "capabilities": sorted(set(cap_refs)),
            "source_issues": sorted(set(source_issues)),
            "source_prs": sorted(set(source_prs)),
        }
        dec_entry.update(extra_fields)
        if open_questions:
            dec_entry["open_questions"] = open_questions
        decs[did] = dec_entry

    return decs


def _validate_cross_links(
    nodes_by_id: Mapping[str, Mapping[str, Any]],
    caps: Mapping[str, Mapping[str, Any]],
    decs: Mapping[str, Mapping[str, Any]],
    errors: List[str],
) -> None:
    # Node <-> Capability symmetry
    for nid, node in sorted(nodes_by_id.items()):
        for cid in node["capabilities"]:
            if cid not in caps:
                errors.append(f"[CrossLink] Node {nid!r} references unknown capability {cid!r}")
            elif caps[cid]["owner_node"] != nid:
                errors.append(
                    f"[CrossLink] Node {nid!r} lists capability {cid!r}, "
                    f"but {cid!r} has owner_node={caps[cid]['owner_node']!r}"
                )

    for cid, cap in sorted(caps.items()):
        owner = cap["owner_node"]
        if owner in nodes_by_id and cid not in nodes_by_id[owner]["capabilities"]:
            errors.append(
                f"[CrossLink] Capability {cid!r} declares owner_node={owner!r}, "
                f"but node {owner!r} omits {cid!r} from capabilities"
            )
        for did in cap["decisions"]:
            if did not in decs:
                errors.append(f"[CrossLink] Capability {cid!r} references unknown decision {did!r}")
            elif cid not in decs[did]["capabilities"]:
                errors.append(
                    f"[CrossLink] Capability {cid!r} references decision {did!r}, "
                    f"but {did!r} omits {cid!r} from capabilities"
                )

    for did, dec in sorted(decs.items()):
        for cid in dec["capabilities"]:
            if cid not in caps:
                errors.append(f"[CrossLink] Decision {did!r} references unknown capability {cid!r}")
            elif did not in caps[cid]["decisions"]:
                errors.append(
                    f"[CrossLink] Decision {did!r} references capability {cid!r}, "
                    f"but {cid!r} omits {did!r} from decisions"
                )


def _resolve_ledger_paths(
    root: Path,
    *,
    ledger_path: Optional[Path] = None,
    ledger_paths: Sequence[Path | str] = (),
    verify_ledger: bool = False,
    cfg: Optional[ProjectConfig] = None,
    errors: List[str],
) -> Optional[List[Path]]:
    raw_specs: List[str | Path] = []
    if ledger_path is not None:
        raw_specs.append(ledger_path)
    raw_specs.extend(ledger_paths)

    if not raw_specs and verify_ledger:
        eff_cfg = cfg if cfg is not None else load_config(root)
        if eff_cfg.spec.ledger_paths:
            raw_specs.extend(eff_cfg.spec.ledger_paths)
        else:
            raw_specs.append(eff_cfg.ledger.default_ledger_relpath)

    if not raw_specs:
        return None

    resolved_files: List[Path] = []
    seen: Set[Path] = set()
    for raw in raw_specs:
        raw_str = str(raw)
        if any(ch in raw_str for ch in ("*", "?", "[")):
            pattern = raw_str if os.path.isabs(raw_str) else str(root / raw_str)
            matches = sorted(Path(p).resolve() for p in globlib.glob(pattern, recursive=True) if Path(p).is_file())
            if not matches:
                errors.append(f"[Ledger] Ledger glob pattern matched 0 files: {raw_str!r}")
                continue
            for m in matches:
                if m not in seen:
                    seen.add(m)
                    resolved_files.append(m)
        else:
            cand = Path(raw_str)
            if not cand.is_absolute():
                cand = (root / cand).resolve()
            else:
                cand = cand.resolve()
            if not cand.is_file():
                errors.append(f"[Ledger] Ledger file does not exist: {cand}")
                continue
            if cand not in seen:
                seen.add(cand)
                resolved_files.append(cand)
    return resolved_files


def _load_ledger_outcomes(ledger_files: Sequence[Path], errors: List[str]) -> Dict[str, Set[str]]:
    from rule0.ledger import check_metrics_prf1_consistency, load_ledger_entries

    outcomes: Dict[str, Set[str]] = {}
    for lp in ledger_files:
        if not lp.is_file():
            errors.append(f"[Ledger] Ledger file does not exist: {lp}")
            continue
        try:
            rows = load_ledger_entries(lp)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            errors.append(f"[Ledger] Failed reading ledger {lp}: {exc}")
            continue
        for idx, row in enumerate(rows, start=1):
            rid = str(row["run_id"]).strip()
            out_val = str(row.get("outcome") or row.get("status") or "").strip().lower()
            bucket = outcomes.setdefault(rid, set())
            if out_val:
                bucket.add(out_val)
            errors.extend(
                check_metrics_prf1_consistency(
                    row.get("metrics"),
                    run_id=rid,
                    row_label=f"{lp.name} Row {idx} ({rid})",
                )
            )
    return outcomes


def _build_coverage(
    caps: Mapping[str, Mapping[str, Any]],
    decs: Mapping[str, Mapping[str, Any]],
) -> Dict[str, Any]:
    issue_map: Dict[str, Dict[str, List[str]]] = {}
    pr_map: Dict[str, Dict[str, List[str]]] = {}

    def _record(target: Dict[str, Dict[str, List[str]]], ref: str, kind: str, item_id: str) -> None:
        bucket = target.setdefault(ref, {"capabilities": [], "decisions": []})
        if item_id not in bucket[kind]:
            bucket[kind].append(item_id)

    for cid, cap in sorted(caps.items()):
        for issue_ref in cap["source_issues"]:
            _record(issue_map, issue_ref, "capabilities", cid)
        for pr_ref in cap["source_prs"]:
            _record(pr_map, pr_ref, "capabilities", cid)

    for did, dec in sorted(decs.items()):
        for issue_ref in dec["source_issues"]:
            _record(issue_map, issue_ref, "decisions", did)
        for pr_ref in dec["source_prs"]:
            _record(pr_map, pr_ref, "decisions", did)

    for mapping in (issue_map, pr_map):
        for bucket in mapping.values():
            bucket["capabilities"].sort()
            bucket["decisions"].sort()

    sorted_issues = sorted(issue_map.keys())
    sorted_prs = sorted(pr_map.keys())
    return {
        "source_issues": sorted_issues,
        "source_prs": sorted_prs,
        "issue_count": len(sorted_issues),
        "pr_count": len(sorted_prs),
        "issues": {k: issue_map[k] for k in sorted_issues},
        "prs": {k: pr_map[k] for k in sorted_prs},
    }


def _collect_pending_decisions(decs: Mapping[str, Mapping[str, Any]]) -> List[Dict[str, Any]]:
    pending: List[Dict[str, Any]] = []
    for did in sorted(decs):
        dec = decs[did]
        if dec["status"] == "pending_decision":
            entry: Dict[str, Any] = {
                "kind": "pending_decision",
                "decision_id": did,
                "item_id": did,
                "path": dec["path"],
                "summary": dec["title"],
                "default_in_code": dec.get("default_in_code", ""),
                "blocking_for": dec.get("blocking_for", "none"),
                "options": list(dec.get("options") or ()),
            }
            if dec.get("tracking_issue") is not None:
                entry["tracking_issue"] = dec["tracking_issue"]
            pending.append(entry)
        for oq in dec.get("open_questions") or ():
            oq_entry: Dict[str, Any] = {
                "kind": "open_question",
                "decision_id": did,
                "item_id": oq["id"],
                "path": dec["path"],
                "summary": oq["question"],
                "default_in_code": oq["default_in_code"],
                "blocking_for": oq["blocking_for"],
                "options": list(oq["options"]),
            }
            if oq.get("tracking_issue") is not None:
                oq_entry["tracking_issue"] = oq["tracking_issue"]
            pending.append(oq_entry)
    pending.sort(key=lambda item: (item["decision_id"], item["kind"], item["item_id"]))
    return pending


def validate_spec(
    repo_root: Path,
    *,
    spec_dir: Optional[str] = None,
    ledger_path: Optional[Path] = None,
    ledger_paths: Sequence[Path | str] = (),
    verify_ledger: bool = False,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Validate all 5 layers of `spec/` fail-closed and return structured spec state."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    errors: List[str] = []

    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="CLI")
    except SpecGuardError as exc:
        return {
            "ok": False,
            "errors": [f"[SpecDir] {exc}"],
            "repo_root": root.as_posix(),
            "spec_dir": eff_spec_dir,
        }

    if not spec_path.is_dir():
        return {
            "ok": False,
            "errors": [f"[SpecDir] Spec directory does not exist: {spec_path.relative_to(root).as_posix()}"],
            "repo_root": root.as_posix(),
            "spec_dir": spec_path.relative_to(root).as_posix(),
        }

    spec_rel = spec_path.relative_to(root).as_posix()
    ledger_files = _resolve_ledger_paths(
        root,
        ledger_path=ledger_path,
        ledger_paths=ledger_paths,
        verify_ledger=verify_ledger,
        cfg=cfg,
        errors=errors,
    )
    ledger_outcomes: Optional[Dict[str, Set[str]]] = (
        _load_ledger_outcomes(ledger_files, errors) if ledger_files is not None else None
    )

    nodes_by_id = _validate_system_graph(spec_path, root, spec_rel, errors)
    schemas_by_path = _validate_schemas(spec_path, root, spec_rel, errors)
    caps, contracts = _validate_capabilities(spec_path, root, spec_rel, nodes_by_id, schemas_by_path, errors)
    decs = _validate_decisions(spec_path, root, spec_rel, ledger_outcomes, errors)

    contracts_dir = spec_path / "contracts"
    if contracts_dir.exists() or contracts_dir.is_symlink():
        try:
            resolved_contracts_dir, _ = _ensure_path_inside_root(
                contracts_dir, root, source=f"{spec_rel}/contracts"
            )
            if resolved_contracts_dir.is_dir():
                for cf in sorted(resolved_contracts_dir.iterdir()):
                    if cf.name.startswith("."):
                        continue
                    try:
                        resolved_cf, rel_cf = _ensure_path_inside_root(
                            cf, root, source=f"{spec_rel}/contracts/{cf.name}"
                        )
                    except SpecGuardError as exc:
                        errors.append(f"[Contracts] {exc}")
                        continue
                    if resolved_cf.is_file():
                        contracts.add(rel_cf)
        except SpecGuardError as exc:
            errors.append(f"[Contracts] {exc}")

    _validate_cross_links(nodes_by_id, caps, decs, errors)
    coverage = _build_coverage(caps, decs)
    pending_decisions = _collect_pending_decisions(decs)

    return {
        "ok": not errors,
        "errors": errors,
        "repo_root": root.as_posix(),
        "spec_dir": spec_rel,
        "nodes": {k: nodes_by_id[k] for k in sorted(nodes_by_id)},
        "schemas": {k: schemas_by_path[k] for k in sorted(schemas_by_path)},
        "capabilities": {k: caps[k] for k in sorted(caps)},
        "decisions": {k: decs[k] for k in sorted(decs)},
        "contracts": sorted(contracts),
        "coverage": coverage,
        "pending_decisions": pending_decisions,
    }


def _md_cell(val: str) -> str:
    return val.replace("|", "\\|").replace("\n", " ").strip()


def render_compiled_index(validated: Mapping[str, Any]) -> Tuple[str, str]:
    """Deterministically render `(spec_graph.json, SPEC_INDEX.md)` strings from validated spec state."""
    if not validated.get("ok"):
        raise SpecGuardError("Cannot compile index from invalid spec state")

    nodes = [validated["nodes"][k] for k in sorted(validated["nodes"])]
    schemas = [validated["schemas"][k] for k in sorted(validated["schemas"])]
    capabilities = [validated["capabilities"][k] for k in sorted(validated["capabilities"])]
    decisions = [validated["decisions"][k] for k in sorted(validated["decisions"])]
    contracts = list(validated["contracts"])
    coverage = validated["coverage"]
    pending_decisions = list(validated.get("pending_decisions") or ())

    anti_specs: List[Dict[str, str]] = []
    for dec in decisions:
        for anti in dec["anti_specs"]:
            anti_specs.append({"decision_id": dec["id"], "status": dec["status"], "anti_spec": anti})
    anti_specs.sort(key=lambda item: (item["decision_id"], item["anti_spec"]))

    graph_payload = {
        "schema_version": "1.0",
        "spec_dir": validated["spec_dir"],
        "nodes": nodes,
        "schemas": schemas,
        "capabilities": capabilities,
        "decisions": decisions,
        "contracts": contracts,
        "anti_specs": anti_specs,
        "pending_decisions": pending_decisions,
        "coverage": coverage,
    }
    graph_json = json.dumps(graph_payload, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n"

    lines: List[str] = [
        "# Clean-Room Specification Index",
        "",
        "> Deterministic compiled index generated by `rule0/spec.py --compile-index`. Do not edit by hand.",
        "",
        "## System Nodes",
        "",
        "| ID | Name | Tier | Depends On | Forbidden Deps | Capabilities | Purpose |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for node in nodes:
        lines.append(
            f"| `{_md_cell(node['id'])}` | {_md_cell(node['name'])} | `{_md_cell(node['tier'])}` | "
            f"{_md_cell(', '.join(node['depends_on']) or '-')} | "
            f"{_md_cell(', '.join(node['forbidden_deps']) or '-')} | "
            f"{_md_cell(', '.join(node['capabilities']) or '-')} | {_md_cell(node['purpose'])} |"
        )

    lines.extend(
        [
            "",
            "## Schemas",
            "",
            "| Path | Title | Type | Properties |",
            "| :--- | :--- | :--- | :--- |",
        ]
    )
    for sch in schemas:
        lines.append(
            f"| `{_md_cell(sch['path'])}` | {_md_cell(sch['title'])} | `{_md_cell(sch['type'])}` | "
            f"{_md_cell(', '.join(sch['properties']) or '-')} |"
        )

    lines.extend(
        [
            "",
            "## Capabilities",
            "",
            "| ID | Title | Status | Owner Node | Tier | Schemas | Decisions | Contracts |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for cap in capabilities:
        lines.append(
            f"| `{_md_cell(cap['id'])}` | {_md_cell(cap['title'])} | `{_md_cell(cap['status'])}` | "
            f"`{_md_cell(cap['owner_node'])}` | `{_md_cell(cap['tier'])}` | "
            f"{_md_cell(', '.join(cap['schemas']) or '-')} | "
            f"{_md_cell(', '.join(cap['decisions']) or '-')} | "
            f"{_md_cell(', '.join(cap['contracts']) or '-')} |"
        )

    lines.extend(
        [
            "",
            "## Decisions & Reopen Triggers",
            "",
            "| ID | Title | Status | Capabilities | Evidence Refs | Reopen Triggers |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for dec in decisions:
        lines.append(
            f"| `{_md_cell(dec['id'])}` | {_md_cell(dec['title'])} | `{_md_cell(dec['status'])}` | "
            f"{_md_cell(', '.join(dec['capabilities']) or '-')} | "
            f"{_md_cell(', '.join(dec['evidence_refs']))} | "
            f"{_md_cell('; '.join(dec['reopen_triggers']))} |"
        )

    lines.extend(
        [
            "",
            "## Pending Decisions & Open Questions",
            "",
            "| Decision ID | Kind | Item | Blocking For | Default In Code | Options | Tracking Issue |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for item in pending_decisions:
        tracking = _md_cell(str(item.get("tracking_issue") or "-"))
        item_label = (
            f"{item['item_id']}: {item['summary']}"
            if item["kind"] == "open_question"
            else item["summary"]
        )
        lines.append(
            f"| `{_md_cell(item['decision_id'])}` | `{_md_cell(item['kind'])}` | "
            f"{_md_cell(item_label)} | `{_md_cell(item['blocking_for'])}` | "
            f"{_md_cell(item['default_in_code'])} | "
            f"{_md_cell('; '.join(item['options']))} | {tracking} |"
        )

    lines.extend(
        [
            "",
            "## Anti-Spec Registry",
            "",
            "| Decision ID | Status | Anti-Spec (Do Not Rebuild) |",
            "| :--- | :--- | :--- |",
        ]
    )
    for anti in anti_specs:
        lines.append(
            f"| `{_md_cell(anti['decision_id'])}` | `{_md_cell(anti['status'])}` | "
            f"{_md_cell(anti['anti_spec'])} |"
        )

    lines.extend(
        [
            "",
            "## Historical PR / Issue Reconstruction Traceability",
            "",
            "| Source Type | Ref | Capabilities | Decisions |",
            "| :--- | :--- | :--- | :--- |",
        ]
    )
    for issue_ref in coverage["source_issues"]:
        bucket = coverage["issues"][issue_ref]
        lines.append(
            f"| `issue` | `{_md_cell(issue_ref)}` | "
            f"{_md_cell(', '.join(bucket['capabilities']) or '-')} | "
            f"{_md_cell(', '.join(bucket['decisions']) or '-')} |"
        )
    for pr_ref in coverage["source_prs"]:
        bucket = coverage["prs"][pr_ref]
        lines.append(
            f"| `pr` | `{_md_cell(pr_ref)}` | "
            f"{_md_cell(', '.join(bucket['capabilities']) or '-')} | "
            f"{_md_cell(', '.join(bucket['decisions']) or '-')} |"
        )

    lines.append("")
    return graph_json, "\n".join(lines)


def compile_index(
    repo_root: Path,
    *,
    spec_dir: Optional[str] = None,
    ledger_path: Optional[Path] = None,
    ledger_paths: Sequence[Path | str] = (),
    verify_ledger: bool = False,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Validate `spec/` and deterministically write `spec/spec_graph.json` and `spec/SPEC_INDEX.md`."""
    validated = validate_spec(
        repo_root,
        spec_dir=spec_dir,
        ledger_path=ledger_path,
        ledger_paths=ledger_paths,
        verify_ledger=verify_ledger,
        config=config,
    )
    if not validated["ok"]:
        return {"ok": False, "errors": validated["errors"], "written": []}

    root = Path(repo_root).resolve()
    spec_path = root / validated["spec_dir"]
    graph_json, index_md = render_compiled_index(validated)
    try:
        graph_out, graph_rel = _ensure_path_inside_root(
            spec_path / "spec_graph.json", root, source=f"{validated['spec_dir']}/spec_graph.json"
        )
        index_out, index_rel = _ensure_path_inside_root(
            spec_path / "SPEC_INDEX.md", root, source=f"{validated['spec_dir']}/SPEC_INDEX.md"
        )
    except SpecGuardError as exc:
        return {"ok": False, "errors": [f"[CompileIndex] {exc}"], "written": []}

    graph_out.write_text(graph_json, encoding="utf-8")
    index_out.write_text(index_md, encoding="utf-8")
    return {
        "ok": True,
        "errors": [],
        "written": [graph_rel, index_rel],
    }


def check_index_fresh(
    repo_root: Path,
    *,
    spec_dir: Optional[str] = None,
    ledger_path: Optional[Path] = None,
    ledger_paths: Sequence[Path | str] = (),
    verify_ledger: bool = False,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Fail closed if `spec/spec_graph.json` or `spec/SPEC_INDEX.md` is missing or stale."""
    validated = validate_spec(
        repo_root,
        spec_dir=spec_dir,
        ledger_path=ledger_path,
        ledger_paths=ledger_paths,
        verify_ledger=verify_ledger,
        config=config,
    )
    if not validated["ok"]:
        return {"ok": False, "errors": validated["errors"], "stale_files": []}

    root = Path(repo_root).resolve()
    spec_path = root / validated["spec_dir"]
    expected_json, expected_md = render_compiled_index(validated)

    errors: List[str] = []
    stale: List[str] = []
    for fname, expected in (("spec_graph.json", expected_json), ("SPEC_INDEX.md", expected_md)):
        candidate = spec_path / fname
        fallback_rel = f"{validated['spec_dir']}/{fname}"
        try:
            fpath, rel = _ensure_path_inside_root(candidate, root, source=fallback_rel)
        except SpecGuardError as exc:
            stale.append(fallback_rel)
            errors.append(f"[IndexFreshness] {exc}")
            continue
        if not fpath.is_file():
            stale.append(rel)
            errors.append(f"[IndexFreshness] Missing compiled index file: {rel}")
            continue
        try:
            actual = fpath.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            stale.append(rel)
            errors.append(f"[IndexFreshness] Unreadable compiled index file {rel}: {exc}")
            continue
        if actual != expected:
            stale.append(rel)
            errors.append(f"[IndexFreshness] Stale compiled index file (re-run --compile-index): {rel}")

    return {"ok": not errors, "errors": errors, "stale_files": stale}


def _glob_star_repl(match: re.Match[str]) -> str:
    tok = match.group(0)
    if tok == r"\*\*/":
        return r"(?:[^/]+/)*"
    if tok == r"\*\*":
        return r".*"
    if tok == r"\*":
        return r"[^/]*"
    return r"[^/]"


def match_module_glob(rel_posix: str, pattern: str) -> bool:
    """Match a repo-relative POSIX path against a glob pattern (`**/`, `/**`, `*`, `?`)."""
    norm = rel_posix.replace("\\", "/").lstrip("./")
    pat = pattern.replace("\\", "/").strip().lstrip("./")
    if not pat:
        return False
    if pat.endswith("/**"):
        prefix = pat[:-3].rstrip("/")
        return norm == prefix or norm.startswith(prefix + "/")
    if "**" in pat:
        regex = "^" + re.sub(r"\\\*\\\*/|\\\*\\\*|\\\*|\\\?", _glob_star_repl, re.escape(pat)) + "$"
        return bool(re.match(regex, norm))
    return fnmatch.fnmatch(norm, pat)


def _walk_spec_source_files(
    base_dir: Path,
    skip_dirs: Set[str],
    extensions: Sequence[str] = (".py",),
) -> List[Path]:
    found: List[Path] = []
    if not base_dir.is_dir():
        return found
    ext_set = {ext.lower() for ext in extensions}
    for dirpath, dirnames, filenames in os.walk(base_dir, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if d not in skip_dirs and not (Path(dirpath) / d).is_symlink()
        )
        for fn in sorted(filenames):
            if Path(fn).suffix.lower() in ext_set:
                cand = Path(dirpath) / fn
                if not cand.is_symlink():
                    found.append(cand)
    return found


def _walk_spec_py_files(base_dir: Path, skip_dirs: Set[str]) -> List[Path]:
    return _walk_spec_source_files(base_dir, skip_dirs, (".py",))


def _module_to_candidate_relpaths(
    mod_name: str,
    source_roots: Sequence[str] = (),
) -> Tuple[str, ...]:
    parts = [p for p in mod_name.split(".") if p]
    if not parts:
        return ()
    joined = "/".join(parts)
    candidates: List[str] = [f"{joined}.py", f"{joined}/__init__.py"]
    seen: Set[str] = set(candidates)
    for raw_root in source_roots:
        prefix = str(raw_root or "").replace("\\", "/").strip("/")
        if not prefix or prefix == ".":
            continue
        for cand in (f"{prefix}/{joined}.py", f"{prefix}/{joined}/__init__.py"):
            if cand not in seen:
                seen.add(cand)
                candidates.append(cand)
    return tuple(candidates)


def _resolve_relative_import_module(file_rel_posix: str, level: int, module: Optional[str]) -> str:
    parts = file_rel_posix.replace("\\", "/").split("/")
    if not parts:
        return module or ""
    pkg_parts = parts[:-1]
    if level > 1:
        trim = level - 1
        pkg_parts = pkg_parts[:-trim] if trim <= len(pkg_parts) else []
    if module:
        return ".".join([*pkg_parts, module]) if pkg_parts else module
    return ".".join(pkg_parts)


def audit_spec_graph_imports(
    repo_root: Path,
    *,
    spec_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
) -> List[str]:
    """Enforce `spec/architecture/system_graph.json` `forbidden_deps` against real Python AST imports.

    Nodes with `module_globs` map source files under `config.rule0.scan_dirs` to architectural nodes.
    Any Python import from a file owned by node A into a module owned by node B where B is in A's
    `forbidden_deps` fails closed unless annotated with `# rule0-ok:`.
    """
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    errors: List[str] = []

    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="graph_imports")
    except SpecGuardError as exc:
        return [f"[SpecGraphImports] {exc}"]
    if not spec_path.is_dir():
        return [f"[SpecGraphImports] Spec directory does not exist: {eff_spec_dir}"]

    spec_rel = spec_path.relative_to(root).as_posix()
    nodes_by_id = _validate_system_graph(spec_path, root, spec_rel, errors)
    if errors:
        return errors

    node_globs: Dict[str, Tuple[str, ...]] = {
        nid: tuple(node.get("module_globs") or ())
        for nid, node in nodes_by_id.items()
        if node.get("module_globs")
    }
    if not node_globs:
        return []

    def _matching_nodes(rel_posix: str) -> Set[str]:
        matched: Set[str] = set()
        for nid, globs in node_globs.items():
            if any(match_module_glob(rel_posix, g) for g in globs):
                matched.add(nid)
        return matched

    skip_dirs = set(cfg.rule0.skip_dirs)
    seen: Set[Path] = set()
    py_files: List[Path] = []
    for raw_dir in cfg.rule0.scan_dirs:
        base = (root / raw_dir).resolve()
        if base.is_file() and base.suffix == ".py" and base not in seen:
            seen.add(base)
            py_files.append(base)
        elif base.is_dir():
            for fp in _walk_spec_source_files(base, skip_dirs, (".py",)):
                if fp not in seen:
                    seen.add(fp)
                    py_files.append(fp)

    source_roots: List[str] = []
    for raw_src_root in (*cfg.rule0.strict_src_dirs, *cfg.rule0.scan_dirs):
        norm_root = str(raw_src_root or "").replace("\\", "/").strip("/")
        if norm_root and norm_root != "." and norm_root not in source_roots:
            source_roots.append(norm_root)

    violations: List[str] = []
    for fp in sorted(py_files):
        rel = fp.relative_to(root).as_posix()
        src_nodes = _matching_nodes(rel)
        if not src_nodes:
            continue
        forbidden_targets: Dict[str, Set[str]] = {}
        for sn in src_nodes:
            fdeps = set(nodes_by_id[sn].get("forbidden_deps") or ())
            if fdeps:
                forbidden_targets[sn] = fdeps
        if not forbidden_targets:
            continue

        text = fp.read_text(encoding="utf-8-sig", errors="replace")
        lines = text.splitlines()
        try:
            tree = ast.parse(text, filename=rel)
        except SyntaxError as exc:
            violations.append(f"[SpecGraphImports] SyntaxError in {rel}:{exc.lineno}: {exc.msg}")
            continue

        for node in ast.walk(tree):
            imported_mods: List[Tuple[int, str]] = []
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_mods.append((node.lineno, alias.name))
            elif isinstance(node, ast.ImportFrom):
                lvl = int(getattr(node, "level", 0) or 0)
                base_mod = (
                    _resolve_relative_import_module(rel, lvl, node.module)
                    if lvl > 0
                    else (node.module or "")
                )
                if base_mod:
                    imported_mods.append((node.lineno, base_mod))
                    for alias in node.names:
                        if alias.name != "*":
                            imported_mods.append((node.lineno, f"{base_mod}.{alias.name}"))

            for lineno, mod in imported_mods:
                line_txt = lines[lineno - 1] if 1 <= lineno <= len(lines) else ""
                if _RULE0_OK_RE.search(line_txt):
                    continue
                dst_nodes: Set[str] = set()
                for cand_rel in _module_to_candidate_relpaths(mod, source_roots=source_roots):
                    dst_nodes.update(_matching_nodes(cand_rel))
                if not dst_nodes:
                    continue
                for sn, fdeps in sorted(forbidden_targets.items()):
                    hit_nodes = sorted(dst_nodes & fdeps)
                    for dn in hit_nodes:
                        msg = (
                            f"[SpecForbiddenImport] {rel}:{lineno} (node '{sn}') imports `{mod}` "
                            f"(node '{dn}'), which is forbidden by {spec_rel}/architecture/system_graph.json"
                        )
                        if msg not in violations:
                            violations.append(msg)

    return violations


def audit_spec_module_coverage(
    repo_root: Path,
    *,
    spec_dir: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
    check_ambiguous: Optional[bool] = None,
) -> List[str]:
    """Fail closed when source modules under `rule0.strict_src_dirs` lack `system_graph.json` ownership.

    Every source file matching `spec.source_extensions` (default `[".py"]`) under
    `config.rule0.strict_src_dirs` (excluding `spec.module_coverage_ignore_globs`) must match
    at least one node's `module_globs` in `spec/architecture/system_graph.json`.
    When `check_ambiguous` (or `config.spec.enforce_unique_module_ownership`) is True, modules matching
    more than one node also fail closed with `[SpecAmbiguousModuleOwnership]`.
    """
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir
    errors: List[str] = []

    try:
        spec_path = resolve_inside_root(eff_spec_dir, root, field="spec_dir", source="module_coverage")
    except SpecGuardError as exc:
        return [f"[SpecModuleCoverage] {exc}"]
    if not spec_path.is_dir():
        return [f"[SpecModuleCoverage] Spec directory does not exist: {eff_spec_dir}"]

    spec_rel = spec_path.relative_to(root).as_posix()
    nodes_by_id = _validate_system_graph(spec_path, root, spec_rel, errors)
    if errors:
        return errors

    node_globs: Dict[str, Tuple[str, ...]] = {
        nid: tuple(nodes_by_id[nid].get("module_globs") or ())
        for nid in sorted(nodes_by_id)
        if nodes_by_id[nid].get("module_globs")
    }

    skip_dirs = set(cfg.rule0.skip_dirs)
    source_exts = {ext.lower() for ext in cfg.spec.source_extensions}
    seen: Set[Path] = set()
    source_files: List[Tuple[str, Path]] = []
    for raw_dir in cfg.rule0.strict_src_dirs:
        base = (root / raw_dir).resolve()
        candidates: List[Path] = []
        if base.is_file() and base.suffix.lower() in source_exts:
            candidates.append(base)
        elif base.is_dir():
            candidates.extend(_walk_spec_source_files(base, skip_dirs, cfg.spec.source_extensions))
        for fp in candidates:
            if fp in seen:
                continue
            try:
                rel = fp.relative_to(root).as_posix()
            except ValueError:
                errors.append(f"[SpecModuleCoverage] Source file escapes repo_root: {fp}")
                continue
            seen.add(fp)
            source_files.append((rel, fp))

    if errors:
        return errors

    ignore_globs = cfg.spec.module_coverage_ignore_globs
    eff_check_ambiguous = (
        cfg.spec.enforce_unique_module_ownership if check_ambiguous is None else bool(check_ambiguous)
    )

    source_roots: List[str] = []
    for raw_src_root in (*cfg.rule0.strict_src_dirs, *cfg.rule0.scan_dirs):
        norm_root = str(raw_src_root or "").replace("\\", "/").strip("/")
        if norm_root and norm_root != "." and norm_root not in source_roots:
            source_roots.append(norm_root)

    violations: List[str] = []
    for rel, _fp in sorted(source_files, key=lambda item: item[0]):
        if any(match_module_glob(rel, pat) for pat in ignore_globs):
            continue
        matched_nodes = sorted(
            nid for nid, globs in node_globs.items() if any(match_module_glob(rel, g) for g in globs)
        )
        if not matched_nodes:
            violations.append(
                f"[SpecModuleCoverage] {rel} matches 0 nodes in {spec_rel}/architecture/system_graph.json "
                "(register in a node's module_globs or exclude via spec.module_coverage_ignore_globs)"
            )
        elif eff_check_ambiguous and len(matched_nodes) > 1:
            violations.append(
                f"[SpecAmbiguousModuleOwnership] {rel} matches {len(matched_nodes)} nodes in "
                f"{spec_rel}/architecture/system_graph.json: {matched_nodes}"
            )

    return violations


def _compact_node_summary(node: Mapping[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "id": node["id"],
        "name": node["name"],
        "tier": node["tier"],
        "purpose": node["purpose"],
    }
    if node.get("module_globs"):
        out["module_globs"] = list(node["module_globs"])
    return out


def _resolve_context_target_path(raw_target: str, root: Path) -> str:
    """Resolve a target path strictly inside ``root`` without requiring it to exist on disk."""
    if "\x00" in raw_target:
        raise SpecGuardError(f"Target {raw_target!r} contains NUL byte")
    cand = Path(raw_target)
    if cand.is_absolute() or (len(raw_target) >= 2 and raw_target[1] == ":"):
        resolved = cand.resolve()
        try:
            return resolved.relative_to(root).as_posix()
        except ValueError as exc:
            raise SpecGuardError(f"Target {raw_target!r} escapes repo_root") from exc
    resolved = resolve_inside_root(raw_target, root, field="context_for", source="ContextQuery")
    return resolved.relative_to(root).as_posix()


def query_spec_context(
    repo_root: Path,
    targets: Sequence[str],
    *,
    spec_dir: Optional[str] = None,
    ledger_path: Optional[Path] = None,
    ledger_paths: Sequence[Path | str] = (),
    verify_ledger: bool = False,
    include_bodies: bool = False,
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Return the minimal SDID subgraph relevant to one or more file paths or spec IDs.

    Each target matches (in order): exact node ID, capability ID, decision ID, or a
    repo-relative/in-repo path matched against node `module_globs`, capability path,
    decision path, schema path, or contract path. Fails closed on unknown targets,
    path escapes, or invalid spec state.
    """
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    eff_spec_dir = spec_dir if spec_dir is not None else cfg.spec.spec_dir

    if not targets:
        return {
            "ok": False,
            "errors": ["[ContextQuery] At least one --context-for target is required"],
            "spec_dir": eff_spec_dir,
        }

    validated = validate_spec(
        root,
        spec_dir=eff_spec_dir,
        ledger_path=ledger_path,
        ledger_paths=ledger_paths,
        verify_ledger=verify_ledger,
        config=cfg,
    )
    if not validated["ok"]:
        return {
            "ok": False,
            "errors": validated["errors"],
            "spec_dir": validated["spec_dir"],
        }

    nodes = validated["nodes"]
    caps = validated["capabilities"]
    decs = validated["decisions"]
    schemas = validated["schemas"]
    contracts = set(validated["contracts"])

    caps_by_path = {c["path"]: cid for cid, c in caps.items()}
    decs_by_path = {d["path"]: did for did, d in decs.items()}

    matched_node_ids: Set[str] = set()
    matched_cap_ids: Set[str] = set()
    matched_dec_ids: Set[str] = set()
    resolved_targets: List[Dict[str, Any]] = []
    errors: List[str] = []

    for raw_target in targets:
        target = str(raw_target).strip()
        if not target:
            errors.append("[ContextQuery] Empty --context-for target")
            continue

        if target in nodes:
            matched_node_ids.add(target)
            matched_cap_ids.update(nodes[target]["capabilities"])
            resolved_targets.append({"target": target, "matched_by": "node_id", "matches": [target]})
            continue
        if target in caps:
            matched_cap_ids.add(target)
            matched_node_ids.add(caps[target]["owner_node"])
            resolved_targets.append({"target": target, "matched_by": "capability_id", "matches": [target]})
            continue
        if target in decs:
            matched_dec_ids.add(target)
            for cid in decs[target]["capabilities"]:
                matched_cap_ids.add(cid)
                if cid in caps:
                    matched_node_ids.add(caps[cid]["owner_node"])
            resolved_targets.append({"target": target, "matched_by": "decision_id", "matches": [target]})
            continue

        try:
            rel_posix = _resolve_context_target_path(target, root)
        except SpecGuardError as exc:
            errors.append(f"[ContextQuery] {exc}")
            continue

        path_matched = False
        glob_hits = sorted(
            nid
            for nid, node in nodes.items()
            if any(match_module_glob(rel_posix, g) for g in (node.get("module_globs") or ()))
        )
        if glob_hits:
            path_matched = True
            for nid in glob_hits:
                matched_node_ids.add(nid)
                matched_cap_ids.update(nodes[nid]["capabilities"])
            resolved_targets.append({"target": target, "normalized": rel_posix, "matched_by": "module_glob", "matches": glob_hits})

        if rel_posix in caps_by_path:
            path_matched = True
            cid = caps_by_path[rel_posix]
            matched_cap_ids.add(cid)
            matched_node_ids.add(caps[cid]["owner_node"])
            resolved_targets.append({"target": target, "normalized": rel_posix, "matched_by": "capability_path", "matches": [cid]})

        if rel_posix in decs_by_path:
            path_matched = True
            did = decs_by_path[rel_posix]
            matched_dec_ids.add(did)
            for cid in decs[did]["capabilities"]:
                matched_cap_ids.add(cid)
                if cid in caps:
                    matched_node_ids.add(caps[cid]["owner_node"])
            resolved_targets.append({"target": target, "normalized": rel_posix, "matched_by": "decision_path", "matches": [did]})

        if rel_posix in schemas:
            path_matched = True
            ref_caps = sorted(cid for cid, cap in caps.items() if rel_posix in cap["schemas"])
            for cid in ref_caps:
                matched_cap_ids.add(cid)
                matched_node_ids.add(caps[cid]["owner_node"])
            resolved_targets.append({"target": target, "normalized": rel_posix, "matched_by": "schema_path", "matches": ref_caps})

        if rel_posix in contracts:
            path_matched = True
            ref_caps = sorted(cid for cid, cap in caps.items() if rel_posix in cap["contracts"])
            for cid in ref_caps:
                matched_cap_ids.add(cid)
                matched_node_ids.add(caps[cid]["owner_node"])
            resolved_targets.append({"target": target, "normalized": rel_posix, "matched_by": "contract_path", "matches": ref_caps})

        if not path_matched:
            errors.append(
                f"[ContextQuery] Target {raw_target!r} matched 0 nodes, capabilities, decisions, "
                f"schemas, or contracts in {validated['spec_dir']}"
            )

    if errors:
        return {
            "ok": False,
            "errors": errors,
            "spec_dir": validated["spec_dir"],
            "targets": resolved_targets,
        }

    # Expand decisions, schemas, and contracts strictly from the matched capabilities
    matched_schema_paths: Set[str] = set()
    matched_contract_paths: Set[str] = set()
    for cid in sorted(matched_cap_ids):
        cap = caps.get(cid)
        if not cap:
            continue
        matched_dec_ids.update(cap["decisions"])
        matched_schema_paths.update(cap["schemas"])
        matched_contract_paths.update(cap["contracts"])

    # Also keep directly queried schema/contract paths even if unreferenced by any capability
    for entry in resolved_targets:
        if entry["matched_by"] == "schema_path":
            matched_schema_paths.add(entry["normalized"])
        elif entry["matched_by"] == "contract_path":
            matched_contract_paths.add(entry["normalized"])

    # Neighbor topology around matched nodes
    depends_on_ids: Set[str] = set()
    dependent_ids: Set[str] = set()
    forbidden_ids: Set[str] = set()
    forbidden_by_ids: Set[str] = set()

    for nid in matched_node_ids:
        node = nodes[nid]
        depends_on_ids.update(dep for dep in node["depends_on"] if dep not in matched_node_ids)
        forbidden_ids.update(fdep for fdep in node["forbidden_deps"] if fdep in nodes)
    for other_id, other_node in nodes.items():
        if other_id not in matched_node_ids and any(dep in matched_node_ids for dep in other_node["depends_on"]):
            dependent_ids.add(other_id)
        if any(fdep in matched_node_ids for fdep in other_node["forbidden_deps"]):
            forbidden_by_ids.add(other_id)

    cap_list: List[Dict[str, Any]] = []
    for cid in sorted(matched_cap_ids):
        if cid not in caps:
            continue
        c_copy = dict(caps[cid])
        if include_bodies:
            c_path = resolve_inside_root(c_copy["path"], root, field="capability_path", source="ContextQuery")
            c_copy["body"] = parse_yaml_subset_frontmatter(
                c_path.read_text(encoding="utf-8"), source=c_copy["path"]
            ).body.strip()
        cap_list.append(c_copy)

    dec_list: List[Dict[str, Any]] = []
    for did in sorted(matched_dec_ids):
        if did not in decs:
            continue
        d_copy = dict(decs[did])
        if include_bodies:
            d_path = resolve_inside_root(d_copy["path"], root, field="decision_path", source="ContextQuery")
            d_copy["body"] = parse_yaml_subset_frontmatter(
                d_path.read_text(encoding="utf-8"), source=d_copy["path"]
            ).body.strip()
        dec_list.append(d_copy)

    anti_specs: List[Dict[str, str]] = []
    for d_item in dec_list:
        for anti in d_item["anti_specs"]:
            anti_specs.append({"decision_id": d_item["id"], "status": d_item["status"], "anti_spec": anti})
    anti_specs.sort(key=lambda item: (item["decision_id"], item["anti_spec"]))

    pending_slice = [
        dict(item)
        for item in (validated.get("pending_decisions") or ())
        if item["decision_id"] in matched_dec_ids
    ]

    return {
        "ok": True,
        "errors": [],
        "spec_dir": validated["spec_dir"],
        "targets": resolved_targets,
        "nodes": [dict(nodes[nid]) for nid in sorted(matched_node_ids)],
        "neighbors": {
            "depends_on": [_compact_node_summary(nodes[nid]) for nid in sorted(depends_on_ids)],
            "dependent_nodes": [_compact_node_summary(nodes[nid]) for nid in sorted(dependent_ids)],
            "forbidden_deps": [_compact_node_summary(nodes[nid]) for nid in sorted(forbidden_ids)],
            "forbidden_by": [_compact_node_summary(nodes[nid]) for nid in sorted(forbidden_by_ids)],
        },
        "capabilities": cap_list,
        "decisions": dec_list,
        "schemas": [dict(schemas[sp]) for sp in sorted(matched_schema_paths) if sp in schemas],
        "contracts": sorted(matched_contract_paths),
        "anti_specs": anti_specs,
        "pending_decisions": pending_slice,
    }


def render_context_markdown(ctx: Mapping[str, Any]) -> str:
    """Render a compact, agent-friendly Markdown summary of a `query_spec_context()` slice."""
    target_labels = ", ".join(t["target"] for t in ctx.get("targets", ()))
    lines: List[str] = [f"# SDID Context Slice ({target_labels})", ""]

    nodes = list(ctx.get("nodes") or ())
    neighbors = ctx.get("neighbors") or {}
    lines.append("## Nodes")
    if not nodes:
        lines.append("- None")
    for node in nodes:
        globs = ", ".join(node.get("module_globs") or ()) or "-"
        lines.append(f"- `{node['id']}` (`{node['tier']}`) — {node['purpose']} (globs: `{globs}`)")

    for label, key in (
        ("Depends On", "depends_on"),
        ("Dependent Nodes", "dependent_nodes"),
        ("Forbidden Deps (Do Not Import)", "forbidden_deps"),
        ("Forbidden By", "forbidden_by"),
    ):
        items = list(neighbors.get(key) or ())
        if items:
            formatted = ", ".join(
                f"`{it['id']}`" + (f" (`{', '.join(it['module_globs'])}`)" if it.get("module_globs") else "")
                for it in items
            )
            lines.append(f"- **{label}:** {formatted}")

    lines.extend(["", "## Capabilities"])
    caps = list(ctx.get("capabilities") or ())
    if not caps:
        lines.append("- None")
    for cap in caps:
        lines.append(
            f"- `{cap['id']}` (`{cap['status']}`) — {cap['title']} (`{cap['path']}`)"
        )
        if cap.get("schemas"):
            lines.append(f"  - schemas: {', '.join(f'`{s}`' for s in cap['schemas'])}")
        if cap.get("contracts"):
            lines.append(f"  - contracts: {', '.join(f'`{c}`' for c in cap['contracts'])}")
        if cap.get("body"):
            lines.extend(["", cap["body"], ""])

    lines.extend(["", "## Decisions"])
    decs = list(ctx.get("decisions") or ())
    if not decs:
        lines.append("- None")
    for dec in decs:
        lines.append(f"- `{dec['id']}` (`{dec['status']}`) — {dec['title']} (`{dec['path']}`)")
        if dec.get("reopen_triggers"):
            lines.append(f"  - reopen_triggers: {'; '.join(dec['reopen_triggers'])}")
        if dec.get("evidence_refs"):
            lines.append(f"  - evidence_refs: {', '.join(dec['evidence_refs'])}")
        if dec.get("body"):
            lines.extend(["", dec["body"], ""])

    lines.extend(["", "## Anti-Specs (Do Not Rebuild)"])
    antis = list(ctx.get("anti_specs") or ())
    if not antis:
        lines.append("- None")
    for anti in antis:
        lines.append(f"- `{anti['decision_id']}` (`{anti['status']}`): {anti['anti_spec']}")

    lines.extend(["", "## Pending Decisions & Open Questions"])
    pend = list(ctx.get("pending_decisions") or ())
    if not pend:
        lines.append("- None")
    for item in pend:
        ti = f" [tracking_issue: {item['tracking_issue']}]" if item.get("tracking_issue") else ""
        lines.append(
            f"- `{item['decision_id']}` ({item['kind']}:{item['item_id']}) "
            f"[blocking_for={item['blocking_for']}] {item['summary']} "
            f"| default_in_code: {item['default_in_code']} "
            f"| options: {'; '.join(item['options'])}{ti}"
        )

    schemas = list(ctx.get("schemas") or ())
    contracts = list(ctx.get("contracts") or ())
    if schemas or contracts:
        lines.extend(["", "## Schemas & Contracts"])
        for sch in schemas:
            lines.append(f"- Schema `{sch['path']}` ({sch['title']}, `{sch['type']}`)")
        for ctr in contracts:
            lines.append(f"- Contract `{ctr}`")

    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="rule0 Spec-Driven Iterative Development (SDID) Guard & Index Compiler")
    parser.add_argument("--repo-root", type=str, default=".", help="Target repository root")
    parser.add_argument("--config", type=str, default=None, help="Explicit path to rule0.json")
    parser.add_argument(
        "--spec-dir",
        type=str,
        default=None,
        help="Spec directory relative to --repo-root (default: from rule0.json or 'spec')",
    )
    parser.add_argument("--check", action="store_true", help="Validate all 5 clean-room spec layers fail-closed")
    parser.add_argument("--compile-index", action="store_true", help="Write spec_graph.json and SPEC_INDEX.md")
    parser.add_argument("--check-index-fresh", action="store_true", help="Verify compiled index files match spec/")
    parser.add_argument(
        "--ledger-path",
        action="append",
        default=[],
        help="JSONL experiment ledger path or glob (repeatable)",
    )
    parser.add_argument(
        "--verify-ledger",
        action="store_true",
        help="Auto-discover ledger path(s) from .agents/rule0.json (spec.ledger_paths or ledger.default_ledger_relpath)",
    )
    parser.add_argument(
        "--check-graph-imports",
        action="store_true",
        help="Enforce system_graph.json forbidden_deps against Python AST imports using node module_globs",
    )
    parser.add_argument(
        "--check-module-coverage",
        action="store_true",
        help="Fail closed if any source module under rule0.strict_src_dirs matches 0 nodes in system_graph.json",
    )
    parser.add_argument(
        "--disallow-ambiguous-ownership",
        action="store_true",
        help="With --check-module-coverage, also fail closed if any module matches > 1 node in system_graph.json",
    )
    parser.add_argument("--coverage-report", action="store_true", help="Report reconstructed source_issues/source_prs")
    parser.add_argument(
        "--pending-decisions",
        action="store_true",
        help="List unresolved pending_decision ADRs and open_questions with active defaults and blocking_for",
    )
    parser.add_argument(
        "--fail-on-blocking-decisions",
        choices=("preprod", "release"),
        default=None,
        help="Fail closed (exit 1) if any pending_decision or open_question has blocking_for equal to the given milestone",
    )
    parser.add_argument(
        "--context-for",
        action="append",
        default=[],
        metavar="PATH_OR_ID",
        help="Return minimal SDID subgraph (nodes, capabilities, decisions, anti_specs, open_questions, forbidden_deps) relevant to a file path, node ID, CAP ID, or DEC ID (repeatable)",
    )
    parser.add_argument(
        "--include-bodies",
        action="store_true",
        help="With --context-for, also inline Markdown bodies of matched CAP-* and DEC-* files",
    )
    parser.add_argument("--json", action="store_true", help="Emit structured JSON output")
    args = parser.parse_args(argv)

    if args.disallow_ambiguous_ownership and not args.check_module_coverage:
        parser.error("--disallow-ambiguous-ownership requires --check-module-coverage")

    if args.include_bodies and not args.context_for:
        parser.error("--include-bodies requires --context-for")

    if not any(
        [
            args.check,
            args.compile_index,
            args.check_index_fresh,
            args.coverage_report,
            args.check_graph_imports,
            args.check_module_coverage,
            args.pending_decisions,
            args.fail_on_blocking_decisions is not None,
            bool(args.context_for),
        ]
    ):
        parser.error(
            "Specify at least one action: --check, --compile-index, --check-index-fresh, "
            "--coverage-report, --check-graph-imports, --check-module-coverage, "
            "--pending-decisions, --fail-on-blocking-decisions, or --context-for"
        )

    root = Path(args.repo_root).resolve()
    cfg = load_config(root, config_path=Path(args.config) if args.config else None)
    eff_spec_dir = args.spec_dir if args.spec_dir is not None else cfg.spec.spec_dir
    exit_code = 0
    json_payload: Dict[str, Any] = {"ok": True}

    if args.check or args.coverage_report or args.pending_decisions or args.fail_on_blocking_decisions is not None:
        res = validate_spec(
            root,
            spec_dir=eff_spec_dir,
            ledger_paths=args.ledger_path,
            verify_ledger=args.verify_ledger,
            config=cfg,
        )
        if not res["ok"]:
            exit_code = 1
        if args.check:
            if args.json:
                json_payload["check"] = {
                    "ok": res["ok"],
                    "errors": res["errors"],
                    "counts": {
                        "nodes": len(res.get("nodes", {})),
                        "schemas": len(res.get("schemas", {})),
                        "capabilities": len(res.get("capabilities", {})),
                        "decisions": len(res.get("decisions", {})),
                        "contracts": len(res.get("contracts", [])),
                        "pending_decisions": len(res.get("pending_decisions", [])),
                    },
                }
            else:
                if res["ok"]:
                    print(
                        f"OK: {len(res['nodes'])} nodes, {len(res['schemas'])} schemas, "
                        f"{len(res['capabilities'])} capabilities, {len(res['decisions'])} decisions validated in {res['spec_dir']}"
                    )
                else:
                    for err in res["errors"]:
                        print(f"SPEC VIOLATION: {err}")

        if args.coverage_report:
            cov = res.get("coverage", {"source_issues": [], "source_prs": [], "issue_count": 0, "pr_count": 0})
            if args.json:
                json_payload["coverage_report"] = {"ok": res["ok"], "errors": res["errors"], **cov}
            else:
                if not res["ok"] and not args.check:
                    for err in res["errors"]:
                        print(f"SPEC VIOLATION: {err}")
                print(
                    f"Coverage: {cov['issue_count']} source_issues {cov['source_issues']}, "
                    f"{cov['pr_count']} source_prs {cov['source_prs']}"
                )

        if args.pending_decisions:
            pending = list(res.get("pending_decisions") or ())
            if args.json:
                json_payload["pending_decisions"] = {
                    "ok": res["ok"],
                    "errors": res["errors"],
                    "count": len(pending),
                    "items": pending,
                }
            else:
                if not res["ok"] and not args.check:
                    for err in res["errors"]:
                        print(f"SPEC VIOLATION: {err}")
                if not pending:
                    print("OK: 0 pending decisions or open questions.")
                else:
                    print(f"Pending decisions & open questions ({len(pending)}):")
                    for item in pending:
                        ti = f" [tracking_issue: {item['tracking_issue']}]" if item.get("tracking_issue") else ""
                        print(
                            f"- {item['decision_id']} ({item['kind']}:{item['item_id']}) "
                            f"[blocking_for={item['blocking_for']}] {item['summary']} "
                            f"| default_in_code: {item['default_in_code']} "
                            f"| options: {'; '.join(item['options'])}{ti}"
                        )

        if args.fail_on_blocking_decisions is not None:
            target = args.fail_on_blocking_decisions
            pending = list(res.get("pending_decisions") or ())
            blockers = [item for item in pending if item.get("blocking_for") == target]
            if blockers:
                exit_code = 1
            if args.json:
                json_payload["blocking_decisions"] = {
                    "ok": res["ok"] and not blockers,
                    "blocking_for": target,
                    "count": len(blockers),
                    "items": blockers,
                }
            else:
                if not res["ok"] and not args.check and not args.pending_decisions:
                    for err in res["errors"]:
                        print(f"SPEC VIOLATION: {err}")
                if not blockers:
                    print(f"OK: 0 decisions blocking '{target}'.")
                else:
                    for item in blockers:
                        ti = f" [tracking_issue: {item['tracking_issue']}]" if item.get("tracking_issue") else ""
                        print(
                            f"BLOCKING DECISION ({target}): {item['decision_id']} "
                            f"({item['kind']}:{item['item_id']}) {item['summary']} "
                            f"| default_in_code: {item['default_in_code']}{ti}"
                        )

    if args.compile_index:
        comp = compile_index(
            root,
            spec_dir=eff_spec_dir,
            ledger_paths=args.ledger_path,
            verify_ledger=args.verify_ledger,
            config=cfg,
        )
        if not comp["ok"]:
            exit_code = 1
        if args.json:
            json_payload["compile_index"] = comp
        else:
            if comp["ok"]:
                print(f"Compiled index files: {', '.join(comp['written'])}")
            else:
                for err in comp["errors"]:
                    print(f"SPEC VIOLATION: {err}")

    if args.check_index_fresh:
        fresh = check_index_fresh(
            root,
            spec_dir=eff_spec_dir,
            ledger_paths=args.ledger_path,
            verify_ledger=args.verify_ledger,
            config=cfg,
        )
        if not fresh["ok"]:
            exit_code = 1
        if args.json:
            json_payload["check_index_fresh"] = fresh
        else:
            if fresh["ok"]:
                print("OK: spec_graph.json and SPEC_INDEX.md are fresh.")
            else:
                for err in fresh["errors"]:
                    print(f"INDEX STALE: {err}")

    if args.check_graph_imports:
        gi_violations = audit_spec_graph_imports(root, spec_dir=eff_spec_dir, config=cfg)
        if gi_violations:
            exit_code = 1
        if args.json:
            json_payload["check_graph_imports"] = {"ok": not gi_violations, "violations": gi_violations}
        else:
            if not gi_violations:
                print(f"OK: 0 spec forbidden_deps import violations in {root}")
            else:
                for v in gi_violations:
                    print(f"SPEC VIOLATION: {v}")

    if args.check_module_coverage:
        mc_violations = audit_spec_module_coverage(
            root,
            spec_dir=eff_spec_dir,
            config=cfg,
            check_ambiguous=True if args.disallow_ambiguous_ownership else None,
        )
        if mc_violations:
            exit_code = 1
        if args.json:
            json_payload["check_module_coverage"] = {"ok": not mc_violations, "violations": mc_violations}
        else:
            if not mc_violations:
                print(f"OK: 0 spec module coverage violations in {root}")
            else:
                for v in mc_violations:
                    print(f"SPEC VIOLATION: {v}")

    if args.context_for:
        ctx = query_spec_context(
            root,
            args.context_for,
            spec_dir=eff_spec_dir,
            ledger_paths=args.ledger_path,
            verify_ledger=args.verify_ledger,
            include_bodies=args.include_bodies,
            config=cfg,
        )
        if not ctx["ok"]:
            exit_code = 1
        if args.json:
            json_payload["context_for"] = ctx
        else:
            if ctx["ok"]:
                print(render_context_markdown(ctx))
            else:
                for err in ctx["errors"]:
                    print(f"SPEC VIOLATION: {err}")

    if args.json:
        json_payload["ok"] = exit_code == 0
        print(json.dumps(json_payload, indent=2, ensure_ascii=False, allow_nan=False))

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
