"""Hardened pure-stdlib POSIX shell lexer, wrapper unwrapper, and git/gh CLI helpers for PR guard.

Owned by `guard_engine` (`rule0/_guard_*.py`). Depends strictly on public symbols from
`rule0._guard_gh_leak`.
"""

from __future__ import annotations

from dataclasses import dataclass
import fnmatch
import re
from typing import Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from rule0._guard_gh_leak import (
    exe_stem,
    extract_flag_inline_value,
    normalize_github_repo_slug,
)

GH_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")
_GH_THREE_PART_SLUG_RE = re.compile(r"^([A-Za-z0-9.-]+\.[A-Za-z0-9.-]+)/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)$")
_MAYBE_PR_CMD_RE = re.compile(
    r"(?:\bgh\b.*\b(?:pr|prs|pulls|graphql|search)\b|\bgit\b.*\b(?:fetch|pull)\b)",
    re.IGNORECASE | re.DOTALL,
)
_GIT_REMOTE_FETCH_CFG_RE = re.compile(r"^remote\.[^=]+\.fetch(?:=(.*))?$", re.IGNORECASE)
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_REDIR_PREFIX_RE = re.compile(r"^(?:[0-9]*[<>]{1,2}&?[0-9-]*|&>>?)$")
_REDIR_ATTACHED_RE = re.compile(r"^(?:[0-9]*[<>]{1,2}|&>>?).+$")

_SHELL_WRAPPER_EXES: frozenset[str] = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
_SHELL_LEADING_KEYWORDS: frozenset[str] = frozenset(
    {"do", "then", "else", "elif", "if", "while", "until", "!", "{"}
)
_ENV_VALUE_FLAGS: frozenset[str] = frozenset({"-u", "--unset", "-C", "--chdir", "-P"})
_XARGS_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "-I",
        "-L",
        "-n",
        "-P",
        "-d",
        "-E",
        "-s",
        "-a",
        "-J",
        "-R",
        "-S",
        "--max-args",
        "--max-procs",
        "--delimiter",
        "--arg-file",
        "--max-chars",
        "--max-lines",
    }
)
_XARGS_SHORT_VALUE_CHARS: frozenset[str] = frozenset({"I", "L", "n", "P", "d", "E", "s", "a", "J", "R", "S"})
_TIMEOUT_VALUE_FLAGS: frozenset[str] = frozenset({"-k", "--kill-after", "-s", "--signal"})
_SUDO_VALUE_FLAGS: frozenset[str] = frozenset({"-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-T", "-U"})

_GIT_FETCH_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "-o",
        "--server-option",
        "--depth",
        "--deepen",
        "--shallow-since",
        "--shallow-exclude",
        "--negotiation-tip",
        "--refmap",
        "--upload-pack",
        "-j",
        "--jobs",
        "--filter",
        "--recurse-submodules-default",
        "--submodule-prefix",
        "-s",
        "--strategy",
        "-X",
        "--strategy-option",
    }
)
_GIT_FETCH_SHORT_VALUE_CHARS: frozenset[str] = frozenset({"o", "j", "s", "X"})


def has_shell_dynamic_expr(raw: str, has_subst: bool = False) -> bool:
    return bool(has_subst or "$" in raw or "`" in raw)


def extract_host_and_slug_from_repo_spec(repo_spec: object) -> Tuple[Optional[str], Optional[str]]:
    if not isinstance(repo_spec, str):
        return None, None
    clean = repo_spec.strip()
    if not clean:
        return None, None
    if "://" in clean:
        parsed = urlsplit(clean)
        host = (parsed.hostname or "").strip().lower()
        parts = [p for p in parsed.path.strip("/").split("/") if p]
        if len(parts) >= 2 and host and GH_HOSTNAME_RE.match(host):
            slug = normalize_github_repo_slug(f"{parts[0]}/{parts[1]}")
            if slug:
                return host, slug
        return None, None
    if clean.startswith("git@") and ":" in clean:
        host_part, path_part = clean[4:].split(":", 1)
        host = host_part.strip().lower()
        slug = normalize_github_repo_slug(path_part)
        if slug and host and GH_HOSTNAME_RE.match(host):
            return host, slug
        return None, slug
    m_three = _GH_THREE_PART_SLUG_RE.match(clean)
    if m_three:
        host = m_three.group(1).strip().lower()
        slug = normalize_github_repo_slug(m_three.group(2))
        if slug and GH_HOSTNAME_RE.match(host):
            return host, slug
    return None, normalize_github_repo_slug(clean)


def extract_host_slug_num_from_pr_url(raw: object) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    if not isinstance(raw, str):
        return None, None, None
    clean = raw.strip()
    if not clean.lower().startswith(("http://", "https://")):
        return None, None, None
    parsed = urlsplit(clean)
    host = (parsed.hostname or "").strip().lower()
    if not host or not GH_HOSTNAME_RE.match(host):
        return None, None, None
    parts = [p for p in parsed.path.strip("/").split("/") if p]
    if len(parts) < 4 or parts[2].lower() != "pull" or not parts[3].isdigit() or int(parts[3]) <= 0:
        return None, None, None
    if len(parts) > 4 and parts[4].lower() not in ("files", "commits", "checks"):
        return None, None, None
    slug = normalize_github_repo_slug(f"{parts[0]}/{parts[1]}")
    if not slug:
        return None, None, None
    return host, slug, parts[3]


def strip_quoted_search_phrases(query: str) -> str:
    """Replace standalone quoted phrase literals like `\"author:owner\"` while preserving `author:\"owner\"`."""
    out: List[str] = []
    i = 0
    m = len(query)
    while i < m:
        ch = query[i]
        if ch in ('"', "'") and (i == 0 or query[i - 1].isspace() or query[i - 1] in ("(", ")")):
            quote = ch
            i += 1
            while i < m and query[i] != quote:
                if query[i] == "\\" and i + 1 < m:
                    i += 2
                    continue
                i += 1
            if i < m:
                i += 1
            out.append(" ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def extract_search_qualifiers(query: str, pattern: re.Pattern[str]) -> List[str]:
    cleaned_q = strip_quoted_search_phrases(str(query or ""))
    values: List[str] = []
    for match in pattern.finditer(cleaned_q):
        val = match.group(1).strip().strip("'\"")
        if val:
            values.append(val)
    return values


def skip_gh_global_flags(
    tokens: Sequence[str],
    tok_substs: Sequence[bool],
) -> Tuple[int, Optional[str], Optional[str], bool]:
    """Skip leading `gh` global flags; return `(cmd_idx, raw_repo, hostname, repo_or_host_unverifiable)`."""
    raw_repo: Optional[str] = None
    hostname: Optional[str] = None
    unverifiable = False
    idx = 1
    while idx < len(tokens):
        tok = tokens[idx]
        sub = tok_substs[idx] if idx < len(tok_substs) else False
        if tok in ("-R", "--repo") and idx + 1 < len(tokens):
            raw_repo = tokens[idx + 1]
            next_sub = tok_substs[idx + 1] if idx + 1 < len(tok_substs) else False
            if has_shell_dynamic_expr(raw_repo, sub or next_sub):
                unverifiable = True
            idx += 2
            continue
        inline_repo = extract_flag_inline_value(tok, ("--repo", "-R"))
        if inline_repo is not None:
            raw_repo = inline_repo
            if has_shell_dynamic_expr(raw_repo, sub):
                unverifiable = True
            idx += 1
            continue
        if tok.startswith("-R") and len(tok) > 2:
            raw_repo = tok[2:]
            if has_shell_dynamic_expr(raw_repo, sub):
                unverifiable = True
            idx += 1
            continue
        if tok == "--hostname" and idx + 1 < len(tokens):
            hostname = tokens[idx + 1]
            next_sub = tok_substs[idx + 1] if idx + 1 < len(tok_substs) else False
            if not hostname or has_shell_dynamic_expr(hostname, sub or next_sub):
                unverifiable = True
            idx += 2
            continue
        inline_host = extract_flag_inline_value(tok, ("--hostname",))
        if inline_host is not None:
            hostname = inline_host
            if not hostname or has_shell_dynamic_expr(hostname, sub):
                unverifiable = True
            idx += 1
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        break
    return idx, raw_repo, hostname, unverifiable


def subcommand_requests_help(
    args: Sequence[str],
    value_flags: frozenset[str],
    short_value_chars: frozenset[str],
) -> bool:
    """Return True iff `-h`, `--help`, or `--help=true|1|t` appears as an active flag."""
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            return False
        if tok in ("-h", "--help"):
            return True
        if tok.startswith("--help="):
            val = tok.split("=", 1)[1].strip().lower()
            if val in ("true", "1", "t"):
                return True
            i += 1
            continue
        if tok in value_flags and i + 1 < len(args):
            i += 2
            continue
        if tok.startswith("--"):
            i += 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            chars = tok[1:]
            consumed_next = False
            for j, ch in enumerate(chars):
                if ch == "h":
                    return True
                if ch in short_value_chars:
                    if j == len(chars) - 1 and i + 1 < len(args):
                        consumed_next = True
                    break
            i += 2 if consumed_next else 1
            continue
        i += 1
    return False


def _strip_line_continuations(cmd_line: str) -> str:
    out: List[str] = []
    in_single = False
    in_double = False
    i = 0
    m = len(cmd_line)
    while i < m:
        ch = cmd_line[i]
        if in_single:
            out.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < m:
                if cmd_line[i + 1] == "\n":
                    i += 2
                    continue
                if cmd_line[i + 1] == "\r" and i + 2 < m and cmd_line[i + 2] == "\n":
                    i += 3
                    continue
                out.append(cmd_line[i : i + 2])
                i += 2
                continue
            out.append(ch)
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "\\" and i + 1 < m:
            if cmd_line[i + 1] == "\n":
                i += 2
                continue
            if cmd_line[i + 1] == "\r" and i + 2 < m and cmd_line[i + 2] == "\n":
                i += 3
                continue
            out.append(cmd_line[i : i + 2])
            i += 2
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        out.append(ch)
        i += 1
    return "".join(out)


def _has_unclosed_shell_quotes(cmd_line: str) -> bool:
    in_single = False
    in_double = False
    at_word_start = True
    i = 0
    m = len(cmd_line)
    while i < m:
        ch = cmd_line[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < m:
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "#" and at_word_start:
            while i < m and cmd_line[i] != "\n":
                i += 1
            at_word_start = True
            continue
        if ch == "$" and i + 1 < m and cmd_line[i + 1] == "'":
            i += 2
            closed = False
            while i < m:
                if cmd_line[i] == "\\" and i + 1 < m:
                    i += 2
                    continue
                if cmd_line[i] == "'":
                    closed = True
                    i += 1
                    break
                i += 1
            if not closed:
                return True
            at_word_start = False
            continue
        if ch == "\\" and i + 1 < m:
            i += 2
            at_word_start = False
            continue
        if ch == "'":
            in_single = True
            at_word_start = False
        elif ch == '"':
            in_double = True
            at_word_start = False
        elif ch.isspace() or ch in (";", "|", "&", "(", ")", "\n"):
            at_word_start = True
        else:
            at_word_start = False
        i += 1
    return in_single or in_double


def _extract_embedded_substitutions(cmd_line: str) -> List[str]:
    found: List[str] = []
    in_single = False
    in_double = False
    i = 0
    m = len(cmd_line)
    while i < m:
        ch = cmd_line[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\" and i + 1 < m:
            i += 2
            continue
        if not in_double and ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = not in_double
            i += 1
            continue
        if (ch == "$" and i + 1 < m and cmd_line[i + 1] == "(") or (
            not in_double and ch in ("<", ">") and i + 1 < m and cmd_line[i + 1] == "("
        ):
            if ch == "$" and i + 2 < m and cmd_line[i + 2] == "(":
                i += 3
                continue
            start = i + 2
            depth = 1
            j = start
            sub_s = False
            sub_d = False
            while j < m and depth > 0:
                c = cmd_line[j]
                if sub_s:
                    if c == "'":
                        sub_s = False
                    j += 1
                    continue
                if c == "\\" and j + 1 < m:
                    j += 2
                    continue
                if sub_d:
                    if c == '"':
                        sub_d = False
                    j += 1
                    continue
                if c == "'":
                    sub_s = True
                elif c == '"':
                    sub_d = True
                elif c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                j += 1
            inner = cmd_line[start : j - 1] if depth == 0 else cmd_line[start:]
            if inner.strip():
                found.append(inner)
            i = j
            continue
        if ch == "`":
            start = i + 1
            j = start
            while j < m:
                if cmd_line[j] == "\\" and j + 1 < m:
                    j += 2
                    continue
                if cmd_line[j] == "`":
                    break
                j += 1
            inner = cmd_line[start:j]
            if inner.strip():
                found.append(inner)
            i = j + 1
            continue
        i += 1
    return found


def _split_shell_raw_segments(cmd_line: str) -> List[str]:
    segments: List[str] = []
    cur: List[str] = []
    in_single = False
    in_double = False
    at_word_start = True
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
            if ch == "\\" and i + 1 < m:
                cur.append(cmd_line[i : i + 2])
                i += 2
                continue
            cur.append(ch)
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "#" and at_word_start:
            while i < m and cmd_line[i] != "\n":
                i += 1
            continue
        if ch == "$" and i + 1 < m and cmd_line[i + 1] == "'":
            cur.append("$'")
            i += 2
            while i < m:
                if cmd_line[i] == "\\" and i + 1 < m:
                    cur.append(cmd_line[i : i + 2])
                    i += 2
                    continue
                cur.append(cmd_line[i])
                if cmd_line[i] == "'":
                    i += 1
                    break
                i += 1
            at_word_start = False
            continue
        if ch == "\\" and i + 1 < m:
            cur.append(cmd_line[i : i + 2])
            i += 2
            at_word_start = False
            continue
        if ch == "'":
            in_single = True
            cur.append(ch)
            at_word_start = False
            i += 1
            continue
        if ch == '"':
            in_double = True
            cur.append(ch)
            at_word_start = False
            i += 1
            continue
        if ch in (";", "\n", "|"):
            segments.append("".join(cur))
            cur = []
            at_word_start = True
            if ch == "|" and i + 1 < m and cmd_line[i + 1] == "|":
                i += 2
            else:
                i += 1
            continue
        if ch == "&":
            prev = cmd_line[i - 1] if i > 0 else ""
            nxt = cmd_line[i + 1] if i + 1 < m else ""
            if nxt == "&":
                segments.append("".join(cur))
                cur = []
                at_word_start = True
                i += 2
                continue
            if prev in (">", "<") or nxt == ">":
                cur.append(ch)
                at_word_start = False
                i += 1
                continue
            segments.append("".join(cur))
            cur = []
            at_word_start = True
            i += 1
            continue
        cur.append(ch)
        at_word_start = ch.isspace() or ch in ("(", ")")
        i += 1
    if cur:
        segments.append("".join(cur))
    return segments


def _strip_outer_parens(seg: str) -> str:
    s = seg.strip()
    while s.startswith("("):
        s = s[1:].lstrip()
    if not s:
        return ""
    in_single = False
    in_double = False
    depth = 0
    i = 0
    m = len(s)
    while i < m:
        ch = s[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < m:
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "\\" and i + 1 < m:
            i += 2
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            if depth > 0:
                depth -= 1
            else:
                return s[:i].rstrip()
        i += 1
    return s


def _decode_ansi_c_escape(seg: str, start: int) -> Tuple[str, int]:
    out: List[str] = []
    i = start
    m = len(seg)
    simple_map = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", "'": "'", '"': '"'}
    while i < m:
        ch = seg[i]
        if ch == "'":
            return "".join(out), i + 1
        if ch == "\\" and i + 1 < m:
            nxt = seg[i + 1]
            if nxt in simple_map:
                out.append(simple_map[nxt])
                i += 2
                continue
            if nxt == "x" and i + 3 < m:
                hex_part = seg[i + 2 : i + 4]
                if all(c in "0123456789abcdefABCDEF" for c in hex_part):
                    out.append(chr(int(hex_part, 16)))
                    i += 4
                    continue
            out.append(nxt)
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out), m


def _tokenize_shell_segment_hardened(seg: str) -> Tuple[List[str], List[bool]]:
    tokens: List[str] = []
    cmd_substs: List[bool] = []
    cur: List[str] = []
    has_tok = False
    tok_subst = False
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
            if ch == "\\" and i + 1 < m and seg[i + 1] in ('"', "\\", "$", "`"):
                cur.append(seg[i + 1])
                i += 2
                continue
            if ch == '"':
                in_double = False
                i += 1
                continue
            if ch in ("$", "`"):
                tok_subst = True
            cur.append(ch)
            i += 1
            continue
        if ch.isspace():
            if has_tok:
                tokens.append("".join(cur))
                cmd_substs.append(tok_subst)
                cur = []
                has_tok = False
                tok_subst = False
            i += 1
            continue
        if ch == "$" and i + 1 < m and seg[i + 1] == "'":
            decoded, next_i = _decode_ansi_c_escape(seg, i + 2)
            cur.append(decoded)
            has_tok = True
            i = next_i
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
        if ch == "\\" and i + 1 < m:
            cur.append(seg[i + 1])
            has_tok = True
            i += 2
            continue
        if ch in ("$", "`"):
            tok_subst = True
        cur.append(ch)
        has_tok = True
        i += 1
    if has_tok:
        tokens.append("".join(cur))
        cmd_substs.append(tok_subst)
    return tokens, cmd_substs


def _strip_prefix_wrappers_and_env(
    tokens: Sequence[str],
    tok_substs: Sequence[bool],
) -> Tuple[Dict[str, Optional[str]], List[str], List[bool], Optional[str]]:
    seg_env: Dict[str, Optional[str]] = {}
    idx = 0
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if _REDIR_PREFIX_RE.fullmatch(tok):
            idx += 2 if idx + 1 < n else 1
            continue
        if _REDIR_ATTACHED_RE.fullmatch(tok) and (tok[0] in ("<", ">", "&") or tok[0].isdigit()):
            idx += 1
            continue
        if tok in _SHELL_LEADING_KEYWORDS:
            idx += 1
            continue
        if _ENV_ASSIGN_RE.match(tok):
            k, v = tok.split("=", 1)
            seg_env[k] = v
            idx += 1
            continue

        stem = exe_stem(tok)
        if stem == "env":
            idx += 1
            while idx < n:
                etok = tokens[idx]
                if etok == "--":
                    idx += 1
                    break
                if etok in ("-i", "--ignore-environment"):
                    seg_env["__CLEAR_ENV__"] = None
                    idx += 1
                    continue
                if etok in ("-S", "--split-string") and idx + 1 < n:
                    return seg_env, [], [], tokens[idx + 1]
                val_s = extract_flag_inline_value(etok, ("--split-string", "-S"))
                if val_s is not None:
                    return seg_env, [], [], val_s
                if etok.startswith("-S") and len(etok) > 2:
                    return seg_env, [], [], etok[2:]
                if etok in ("-u", "--unset") and idx + 1 < n:
                    seg_env[tokens[idx + 1]] = None
                    idx += 2
                    continue
                if etok.startswith("--unset="):
                    seg_env[etok.split("=", 1)[1]] = None
                    idx += 1
                    continue
                if etok.startswith("-u") and len(etok) > 2:
                    seg_env[etok[2:]] = None
                    idx += 1
                    continue
                if etok in _ENV_VALUE_FLAGS and idx + 1 < n:
                    idx += 2
                    continue
                if etok.startswith("-"):
                    idx += 1
                    continue
                if _ENV_ASSIGN_RE.match(etok):
                    k, v = etok.split("=", 1)
                    seg_env[k] = v
                    idx += 1
                    continue
                break
            continue

        if stem in ("command", "time", "nohup"):
            idx += 1
            while idx < n and tokens[idx].startswith("-") and tokens[idx] != "--":
                idx += 1
            if idx < n and tokens[idx] == "--":
                idx += 1
            continue

        if stem == "exec":
            idx += 1
            while idx < n and tokens[idx].startswith("-") and tokens[idx] != "--":
                idx += 2 if (tokens[idx] == "-a" and idx + 1 < n) else 1
            if idx < n and tokens[idx] == "--":
                idx += 1
            continue

        if stem == "nice":
            idx += 1
            while idx < n and tokens[idx].startswith("-") and tokens[idx] != "--":
                idx += 2 if (tokens[idx] in ("-n", "--adjustment") and idx + 1 < n) else 1
            if idx < n and tokens[idx] == "--":
                idx += 1
            continue

        if stem == "timeout":
            idx += 1
            while idx < n and tokens[idx].startswith("-") and tokens[idx] != "--":
                idx += 2 if (tokens[idx] in _TIMEOUT_VALUE_FLAGS and idx + 1 < n) else 1
            if idx < n and tokens[idx] == "--":
                idx += 1
            if idx < n:
                idx += 1
            continue

        if stem == "sudo":
            idx += 1
            while idx < n and tokens[idx].startswith("-") and tokens[idx] != "--":
                idx += 2 if (tokens[idx] in _SUDO_VALUE_FLAGS and idx + 1 < n) else 1
            if idx < n and tokens[idx] == "--":
                idx += 1
            continue

        break

    rem_toks = list(tokens[idx:])
    rem_subs = list(tok_substs[idx:])
    if rem_toks and rem_toks[-1] == "}":
        rem_toks = rem_toks[:-1]
        rem_subs = rem_subs[:-1]
    return seg_env, rem_toks, rem_subs, None


def _extract_shell_wrapper_script(
    tokens: Sequence[str],
    tok_substs: Sequence[bool],
) -> Optional[Tuple[str, bool]]:
    if not tokens:
        return None
    exe = exe_stem(tokens[0])
    if exe == "eval":
        args = tokens[1:]
        arg_substs = tok_substs[1:]
        if args and args[0] == "--":
            args = args[1:]
            arg_substs = arg_substs[1:]
        if not args:
            return None
        return " ".join(args), any(arg_substs)

    if exe in _SHELL_WRAPPER_EXES:
        i = 1
        while i < len(tokens):
            tok = tokens[i]
            if tok == "--":
                return None
            if tok in ("-o", "+o", "-O", "+O", "--rcfile", "--init-file") and i + 1 < len(tokens):
                i += 2
                continue
            if tok == "-c" or (tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]):
                if i + 1 < len(tokens):
                    sub = tok_substs[i + 1] if i + 1 < len(tok_substs) else False
                    return tokens[i + 1], sub
                return None
            if tok.startswith(("-", "+")):
                i += 1
                continue
            return None
    return None


def _unwrap_xargs_command(
    tokens: Sequence[str],
    tok_substs: Sequence[bool],
) -> Optional[Tuple[List[str], List[bool]]]:
    if not tokens or exe_stem(tokens[0]) != "xargs":
        return None
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--":
            i += 1
            break
        if tok in _XARGS_VALUE_FLAGS and i + 1 < len(tokens):
            i += 2
            continue
        if tok.startswith("--"):
            i += 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            chars = tok[1:]
            consumed_next = False
            for j, ch in enumerate(chars):
                if ch in _XARGS_SHORT_VALUE_CHARS:
                    if j == len(chars) - 1 and i + 1 < len(tokens):
                        consumed_next = True
                    break
            i += 2 if consumed_next else 1
            continue
        break
    if i >= len(tokens):
        return None
    return list(tokens[i:]), list(tok_substs[i:])


def iter_unwrapped_segments(
    cmd_line: str,
    *,
    depth: int = 0,
    max_depth: int = 4,
    inherited_xargs: bool = False,
) -> List[Tuple[Dict[str, Optional[str]], List[str], List[bool], bool, Optional[str]]]:
    """Flatten chained shell segments, unwrapping line continuations, substitutions, wrappers & `xargs`."""
    normalized = _strip_line_continuations(cmd_line)
    if _has_unclosed_shell_quotes(normalized) and _MAYBE_PR_CMD_RE.search(normalized):
        return [
            (
                {},
                [],
                [],
                inherited_xargs,
                "[PublicPrAuthorGuard] Blocked malformed shell command with unclosed quotes referencing a PR command.",
            )
        ]

    out: List[Tuple[Dict[str, Optional[str]], List[str], List[bool], bool, Optional[str]]] = []

    def _process_token_list(
        seg_env: Dict[str, Optional[str]],
        toks: List[str],
        subs: List[bool],
        cur_xargs: bool,
    ) -> None:
        wrap_env, rem_toks, rem_subs, env_split_script = _strip_prefix_wrappers_and_env(toks, subs)
        merged_env = {**seg_env, **wrap_env}
        if env_split_script is not None:
            if depth >= max_depth and _MAYBE_PR_CMD_RE.search(env_split_script):
                out.append(
                    (
                        merged_env,
                        [],
                        [],
                        cur_xargs,
                        "[PublicPrAuthorGuard] Blocked deeply nested `env -S` wrapper referencing a PR command.",
                    )
                )
                return
            if depth < max_depth:
                for n_env, n_toks, n_subs, n_xargs, n_err in iter_unwrapped_segments(
                    env_split_script, depth=depth + 1, max_depth=max_depth, inherited_xargs=cur_xargs
                ):
                    out.append(({**merged_env, **n_env}, n_toks, n_subs, n_xargs or cur_xargs, n_err))
            return

        if not rem_toks:
            if merged_env:
                out.append((merged_env, [], [], cur_xargs, None))
            return

        wrapped = _extract_shell_wrapper_script(rem_toks, rem_subs)
        if wrapped is not None:
            script, has_sub = wrapped
            if depth >= max_depth and _MAYBE_PR_CMD_RE.search(script):
                out.append(
                    (
                        merged_env,
                        [],
                        [],
                        cur_xargs,
                        "[PublicPrAuthorGuard] Blocked deeply nested shell wrapper referencing a PR command.",
                    )
                )
                return
            if has_sub and _MAYBE_PR_CMD_RE.search(script):
                out.append(
                    (
                        merged_env,
                        [],
                        [],
                        cur_xargs,
                        "[PublicPrAuthorGuard] Blocked shell wrapper with command substitution referencing a PR command.",
                    )
                )
                return
            if depth < max_depth:
                for n_env, n_toks, n_subs, n_xargs, n_err in iter_unwrapped_segments(
                    script, depth=depth + 1, max_depth=max_depth, inherited_xargs=cur_xargs
                ):
                    out.append(({**merged_env, **n_env}, n_toks, n_subs, n_xargs or cur_xargs, n_err))
            return

        xargs_inner = _unwrap_xargs_command(rem_toks, rem_subs)
        if xargs_inner is not None:
            inner_toks, inner_subs = xargs_inner
            _process_token_list(merged_env, inner_toks, inner_subs, True)
            return

        out.append((merged_env, rem_toks, rem_subs, cur_xargs, None))

    for raw_seg in _split_shell_raw_segments(normalized):
        seg = _strip_outer_parens(raw_seg)
        if not seg:
            continue
        toks, subs = _tokenize_shell_segment_hardened(seg)
        if toks:
            _process_token_list({}, toks, subs, inherited_xargs)
        if depth < max_depth:
            for inner_sub in _extract_embedded_substitutions(seg):
                if _MAYBE_PR_CMD_RE.search(inner_sub):
                    out.extend(
                        iter_unwrapped_segments(
                            inner_sub,
                            depth=depth + 1,
                            max_depth=max_depth,
                            inherited_xargs=inherited_xargs,
                        )
                    )
    return out


def extract_git_global_fetch_configs(
    tokens: Sequence[str],
    tok_substs: Sequence[bool],
) -> Tuple[List[Tuple[str, bool]], bool]:
    """Inspect `git -c` / `--config-env` before subcommand for `remote.*.fetch` overrides."""
    fetch_specs: List[Tuple[str, bool]] = []
    has_unverifiable_cfg = False
    idx = 1
    while idx < len(tokens):
        tok = tokens[idx]
        sub = tok_substs[idx] if idx < len(tok_substs) else False
        if tok == "-c" and idx + 1 < len(tokens):
            val = tokens[idx + 1]
            v_sub = sub or (tok_substs[idx + 1] if idx + 1 < len(tok_substs) else False)
            if has_shell_dynamic_expr(val, v_sub):
                if "fetch" in val.lower() or "remote" in val.lower() or "pull" in val.lower():
                    has_unverifiable_cfg = True
            else:
                m = _GIT_REMOTE_FETCH_CFG_RE.match(val)
                if m and m.group(1):
                    fetch_specs.append((m.group(1).strip(), v_sub))
            idx += 2
            continue
        if tok.startswith("-c") and len(tok) > 2:
            val = tok[2:]
            if has_shell_dynamic_expr(val, sub):
                has_unverifiable_cfg = True
            else:
                m = _GIT_REMOTE_FETCH_CFG_RE.match(val)
                if m and m.group(1):
                    fetch_specs.append((m.group(1).strip(), sub))
            idx += 1
            continue
        if tok == "--config-env" and idx + 1 < len(tokens):
            if "fetch" in tokens[idx + 1].lower() or "remote" in tokens[idx + 1].lower():
                has_unverifiable_cfg = True
            idx += 2
            continue
        if tok.startswith("--config-env="):
            if "fetch" in tok.lower() or "remote" in tok.lower():
                has_unverifiable_cfg = True
            idx += 1
            continue
        if tok in ("-C", "--git-dir", "--work-tree", "--namespace") and idx + 1 < len(tokens):  # rule0-worktree-local-gitdir
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        break
    return fetch_specs, has_unverifiable_cfg


def _is_pull_capable_source_refspec(raw_refspec: str) -> bool:
    src_ref = raw_refspec.split(":", 1)[0].lstrip("+").strip()
    if not src_ref:
        return False
    low = src_ref.lower()
    if low.startswith(("pull/", "refs/pull/")):
        return True
    if any(ch in src_ref for ch in ("*", "?", "[")):
        return fnmatch.fnmatchcase("refs/pull/1/head", src_ref) or fnmatch.fnmatchcase("pull/1/head", src_ref)
    return False


@dataclass(frozen=True)
class ParsedGitFetchPull:
    remote_arg: Optional[str]
    remote_subst: bool
    pull_refspecs: Tuple[Tuple[str, bool], ...]
    has_pull_refmap: bool
    has_stdin_flag: bool


def parse_git_fetch_pull_refs(
    sub_args: Sequence[str],
    sub_substs: Sequence[bool],
    extra_cfg_refspecs: Sequence[Tuple[str, bool]] = (),
) -> Optional[ParsedGitFetchPull]:
    """Parse `git fetch`/`pull` flags (including short clusters), `--stdin`, `--refmap`, and PR refspecs."""
    positionals: List[Tuple[str, bool]] = []
    has_pull_refmap = False
    has_stdin_flag = False
    i = 0
    after_double_dash = False
    while i < len(sub_args):
        tok = sub_args[i]
        tok_sub = sub_substs[i] if i < len(sub_substs) else False
        if not after_double_dash and tok == "--":
            after_double_dash = True
            i += 1
            continue
        if not after_double_dash and tok.startswith("-"):
            if tok == "--stdin":
                has_stdin_flag = True
                i += 1
                continue
            if tok == "--refmap" and i + 1 < len(sub_args):
                rm_val = sub_args[i + 1]
                rm_sub = tok_sub or (sub_substs[i + 1] if i + 1 < len(sub_substs) else False)
                if has_shell_dynamic_expr(rm_val, rm_sub) or _is_pull_capable_source_refspec(rm_val):
                    has_pull_refmap = True
                i += 2
                continue
            val_rm = extract_flag_inline_value(tok, ("--refmap",))
            if val_rm is not None:
                if has_shell_dynamic_expr(val_rm, tok_sub) or _is_pull_capable_source_refspec(val_rm):
                    has_pull_refmap = True
                i += 1
                continue
            if tok in _GIT_FETCH_VALUE_FLAGS and i + 1 < len(sub_args):
                i += 2
                continue
            if tok.startswith("--"):
                i += 1
                continue
            if len(tok) > 1:
                chars = tok[1:]
                consumed_next = False
                for j, ch in enumerate(chars):
                    if ch in _GIT_FETCH_SHORT_VALUE_CHARS:
                        if j == len(chars) - 1 and i + 1 < len(sub_args):
                            consumed_next = True
                        break
                i += 2 if consumed_next else 1
                continue
            i += 1
            continue
        positionals.append((tok, tok_sub))
        i += 1

    pull_refspecs: List[Tuple[str, bool]] = []
    for cfg_ref, cfg_sub in extra_cfg_refspecs:
        if has_shell_dynamic_expr(cfg_ref, cfg_sub) or _is_pull_capable_source_refspec(cfg_ref):
            pull_refspecs.append((cfg_ref, cfg_sub))

    remote_arg: Optional[str] = None
    remote_subst = False
    if positionals:
        first_tok, first_sub = positionals[0]
        if _is_pull_capable_source_refspec(first_tok):
            pull_refspecs.append((first_tok, first_sub))
            ref_candidates = positionals[1:]
        else:
            remote_arg = first_tok
            remote_subst = first_sub
            ref_candidates = positionals[1:]
        for cand_tok, cand_sub in ref_candidates:
            if _is_pull_capable_source_refspec(cand_tok) or (
                has_shell_dynamic_expr(cand_tok, cand_sub) and "pull" in cand_tok.lower()
            ):
                pull_refspecs.append((cand_tok, cand_sub))

    if not pull_refspecs and not has_pull_refmap and not has_stdin_flag:
        return None
    return ParsedGitFetchPull(
        remote_arg=remote_arg,
        remote_subst=remote_subst,
        pull_refspecs=tuple(pull_refspecs),
        has_pull_refmap=has_pull_refmap,
        has_stdin_flag=has_stdin_flag,
    )
