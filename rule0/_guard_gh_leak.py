"""Shell command tokenization, `gh` write parsing, and cross-repo leak guard (`rule0.guard`).

Pure Python standard library; depends only on `rule0.config`.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import subprocess
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

from rule0.config import ProjectConfig, load_config

VisibilityResolver = Callable[[str], Optional[str]]

_SHELL_LEADING_KEYWORDS: frozenset[str] = frozenset({"do", "then", "else", "elif", "command", "env", "{"})
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_ENV_VALUE_FLAGS: frozenset[str] = frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string", "-P"})
_WIN_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:[/\\]")


def _strip_subshell_parens(seg: str) -> str:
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
            if ch == "\\" and i + 1 < m and s[i + 1] in ('"', "\\", "$", "`"):
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "\\" and i + 1 < m and s[i + 1] in ('"', "'", "\\", "(", ")"):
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


def _tokenize_shell_segment_meta(seg: str) -> Tuple[List[str], List[bool]]:
    tokens: List[str] = []
    cmd_substs: List[bool] = []
    cur: List[str] = []
    has_tok = False
    tok_cmd_subst = False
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
            if (ch == "$" and i + 1 < m and seg[i + 1] == "(") or ch == "`":
                tok_cmd_subst = True
            cur.append(ch)
            i += 1
            continue
        if ch.isspace():
            if has_tok:
                tokens.append("".join(cur))
                cmd_substs.append(tok_cmd_subst)
                cur = []
                has_tok = False
                tok_cmd_subst = False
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
        if ch == "\\" and i + 1 < m and seg[i + 1] in ('"', "'", " ", "$", "`"):
            cur.append(seg[i + 1])
            has_tok = True
            i += 2
            continue
        if (ch == "$" and i + 1 < m and seg[i + 1] == "(") or ch == "`":
            tok_cmd_subst = True
        cur.append(ch)
        has_tok = True
        i += 1
    if has_tok:
        tokens.append("".join(cur))
        cmd_substs.append(tok_cmd_subst)
    return tokens, cmd_substs


def split_shell_commands_with_env(
    cmd_line: str,
) -> List[Tuple[Dict[str, Optional[str]], List[str], List[bool]]]:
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
            if ch == "\\" and i + 1 < m and cmd_line[i + 1] in ('"', "\\", "$", "`"):
                cur.append(cmd_line[i : i + 2])
                i += 2
                continue
            cur.append(ch)
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "\\" and i + 1 < m and cmd_line[i + 1] in ('"', "'", "\\", ";", "|", "&"):
            cur.append(cmd_line[i : i + 2])
            i += 2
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

    out: List[Tuple[Dict[str, Optional[str]], List[str], List[bool]]] = []
    for raw_seg in segments:
        seg = _strip_subshell_parens(raw_seg)
        if not seg:
            continue
        toks, substs = _tokenize_shell_segment_meta(seg)
        seg_env: Dict[str, Optional[str]] = {}
        idx = 0
        while idx < len(toks):
            tok = toks[idx]
            if tok == "env":
                idx += 1
                while idx < len(toks):
                    etok = toks[idx]
                    if etok == "--":
                        idx += 1
                        break
                    if etok in ("-i", "--ignore-environment"):
                        seg_env["__CLEAR_ENV__"] = None
                        idx += 1
                        continue
                    if etok in ("-u", "--unset") and idx + 1 < len(toks):
                        seg_env[toks[idx + 1]] = None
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
                    if etok in _ENV_VALUE_FLAGS and idx + 1 < len(toks):
                        idx += 2
                        continue
                    if etok.startswith("-"):
                        idx += 1
                        continue
                    break
                continue
            if tok in _SHELL_LEADING_KEYWORDS or tok == "&":
                idx += 1
                continue
            if _ENV_ASSIGN_RE.match(tok):
                k, v = tok.split("=", 1)
                seg_env[k] = v
                idx += 1
                continue
            break
        rem_toks = toks[idx:]
        rem_substs = substs[idx:]
        if rem_toks and rem_toks[-1] == "}":
            rem_toks = rem_toks[:-1]
            rem_substs = rem_substs[:-1]
        if rem_toks or seg_env:
            out.append((seg_env, rem_toks, rem_substs))
    return out


def split_shell_commands(cmd_line: str) -> List[List[str]]:
    return [toks for _env, toks, _substs in split_shell_commands_with_env(cmd_line) if toks]


def exe_stem(raw_token: str) -> str:
    cleaned = raw_token.strip().strip("\"'")
    base = re.split(r"[/\\]", cleaned)[-1].lower()
    return base[:-4] if base.endswith(".exe") else base


def resolve_cmd_dir(base_dir: Path, raw_arg: str) -> Path:
    if _WIN_DRIVE_PREFIX_RE.match(raw_arg) or raw_arg.startswith(("/", "\\")):
        cand = Path(raw_arg)
    else:
        cand = base_dir / raw_arg
    return cand.resolve() if cand.exists() else Path(os.path.abspath(str(cand)))


def advance_shell_cwd(tokens: Sequence[str], cur_dir: Path) -> Optional[Path]:
    exe = exe_stem(tokens[0])
    if exe not in ("cd", "pushd"):
        return None
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--":
            i += 1
            break
        if tok in ("-L", "-P", "-e", "-@"):
            i += 1
            continue
        break
    if i >= len(tokens):
        return None
    target = tokens[i].strip()
    if not target or target == "-" or target == "~" or target.startswith("~/"):
        return None
    return resolve_cmd_dir(cur_dir, target)


_GH_WRITE_NOUNS: frozenset[str] = frozenset({"issue", "pr"})
_GH_WRITE_ACTIONS: frozenset[str] = frozenset({"create", "edit", "comment"})
_GH_WRITE_OTHER_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "-l",
        "--label",
        "--add-label",
        "--remove-label",
        "-a",
        "--assignee",
        "--add-assignee",
        "--remove-assignee",
        "-m",
        "--milestone",
        "--remove-milestone",
        "-p",
        "--project",
        "--add-project",
        "--remove-project",
        "-B",
        "--base",
        "-H",
        "--head",
        "-r",
        "--reviewer",
        "--add-reviewer",
        "--remove-reviewer",
        "-T",
        "--template",
        "--recover",
        "--hostname",
    }
)
_GH_WRITE_OTHER_SHORT_VALUE_CHARS: frozenset[str] = frozenset({"l", "a", "m", "p", "B", "H", "r", "T"})
_GH_FILL_LONG_FLAGS: frozenset[str] = frozenset({"--fill", "--fill-first", "--fill-verbose"})
_GH_API_OTHER_VALUE_FLAGS: frozenset[str] = frozenset(
    {"-H", "--header", "-q", "--jq", "-t", "--template", "--cache", "--hostname", "-p", "--preview"}
)
_GH_API_OTHER_SHORT_VALUE_CHARS: frozenset[str] = frozenset({"H", "q", "t", "p"})
_GH_API_MUTATING_METHODS: frozenset[str] = frozenset({"POST", "PATCH", "PUT"})
_GH_API_WRITE_ENDPOINT_RE = re.compile(
    r"^(?:https?://[^/\s]+/)?/?repos/([^/\s]+)/([^/\s]+)/(?:issues|pulls)(?:[/?].*)?$",
    re.IGNORECASE,
)
_GH_GRAPHQL_MUTATION_RE = re.compile(
    r"\b(?:createIssue|updateIssue|addComment|createPullRequest|updatePullRequest)\b"
)


@dataclass(frozen=True)
class _ParsedGhWrite:
    command_label: str
    target_slug: Optional[str]
    inline_texts: Tuple[str, ...]
    body_files: Tuple[str, ...]
    uses_fill: bool = False
    has_cmd_subst: bool = False
    allow_unknown_target: bool = False
_SLUG_PART_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_GH_URL_TARGET_RE = re.compile(
    r"^https?://[^/\s]+/([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)/(?:issues|pull|pulls)/\d+(?:[/?#].*)?$",
    re.IGNORECASE,
)
_CONCRETE_SPEC_ID_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:DEC|CAP|CONTRACT|HAZ)-\d+(?:-[A-Za-z0-9]+)*(?![A-Za-z0-9_-])"
)
_COMMON_NON_MODULE_EXTS: frozenset[str] = frozenset(
    {
        "py",
        "pyi",
        "md",
        "txt",
        "json",
        "jsonl",
        "yml",
        "yaml",
        "toml",
        "cfg",
        "ini",
        "sh",
        "ps1",
        "ts",
        "tsx",
        "js",
        "jsx",
        "css",
        "html",
        "sql",
        "csv",
        "xml",
    }
)
_EDIT_HISTORY_CAVEAT = (
    "Edit-history caveat: editing a public GitHub issue/PR afterward leaves prior revisions visible "
    "unless each revision is deleted in the web UI or the issue/PR is deleted and recreated."
)


def normalize_github_repo_slug(raw: str) -> Optional[str]:
    cleaned = raw.strip().strip("\"'")
    if not cleaned:
        return None
    if cleaned.startswith("git@") and ":" in cleaned:
        cleaned = cleaned.split(":", 1)[1]
    elif "://" in cleaned:
        cleaned = cleaned.split("://", 1)[1]
        if "/" not in cleaned:
            return None
        cleaned = cleaned.split("/", 1)[1]
    parts = [p for p in cleaned.strip("/").split("/") if p]
    if len(parts) >= 3 and "." in parts[0]:
        parts = parts[1:]
    if len(parts) < 2:
        return None
    owner = parts[0]
    repo = parts[1].removesuffix(".git")
    if not owner or not repo or owner in (".", "..") or repo in (".", ".."):
        return None
    if not _SLUG_PART_RE.match(owner) or not _SLUG_PART_RE.match(repo):
        return None
    return f"{owner}/{repo}"


def extract_flag_inline_value(tok: str, names: Sequence[str]) -> Optional[str]:
    for name in names:
        prefix = f"{name}="
        if tok.startswith(prefix):
            return tok[len(prefix) :]
    return None


def _record_gh_api_field(
    raw_val: str,
    *,
    is_typed: bool,
    tok_has_subst: bool,
    inline_texts: List[str],
    body_files: List[str],
) -> bool:
    if is_typed and "=" in raw_val:
        _k, v = raw_val.split("=", 1)
        if v.startswith("@"):
            body_files.append(v[1:])
            return tok_has_subst
        inline_texts.append(v)
        return tok_has_subst
    if "=" in raw_val:
        _k, v = raw_val.split("=", 1)
        inline_texts.append(v)
        return tok_has_subst
    inline_texts.append(raw_val)
    return tok_has_subst


def _parse_gh_api_write_cmd(
    sub_args: Sequence[str],
    sub_substs: Sequence[bool],
    *,
    raw_repo: Optional[str],
    cur_dir: Path,
) -> Optional[_ParsedGhWrite]:
    method: Optional[str] = None
    saw_body_arg = False
    inline_texts: List[str] = []
    body_files: List[str] = []
    positionals: List[str] = []
    has_cmd_subst = False

    i = 0
    while i < len(sub_args):
        tok = sub_args[i]
        tok_sub = sub_substs[i] if i < len(sub_substs) else False
        if tok == "--":
            positionals.extend(sub_args[i + 1 :])
            break
        if tok in ("-X", "--method") and i + 1 < len(sub_args):
            method = sub_args[i + 1].strip().upper()
            i += 2
            continue
        val_m = extract_flag_inline_value(tok, ("--method", "-X"))
        if val_m is not None:
            method = val_m.strip().upper()
            i += 1
            continue
        if tok in ("-f", "--raw-field", "-F", "--field") and i + 1 < len(sub_args):
            saw_body_arg = True
            next_sub = sub_substs[i + 1] if i + 1 < len(sub_substs) else False
            if _record_gh_api_field(
                sub_args[i + 1],
                is_typed=tok in ("-F", "--field"),
                tok_has_subst=next_sub,
                inline_texts=inline_texts,
                body_files=body_files,
            ):
                has_cmd_subst = True
            i += 2
            continue
        val_raw_f = extract_flag_inline_value(tok, ("--raw-field", "-f"))
        if val_raw_f is not None:
            saw_body_arg = True
            if _record_gh_api_field(
                val_raw_f,
                is_typed=False,
                tok_has_subst=tok_sub,
                inline_texts=inline_texts,
                body_files=body_files,
            ):
                has_cmd_subst = True
            i += 1
            continue
        val_typed_f = extract_flag_inline_value(tok, ("--field", "-F"))
        if val_typed_f is not None:
            saw_body_arg = True
            if _record_gh_api_field(
                val_typed_f,
                is_typed=True,
                tok_has_subst=tok_sub,
                inline_texts=inline_texts,
                body_files=body_files,
            ):
                has_cmd_subst = True
            i += 1
            continue
        if tok == "--input" and i + 1 < len(sub_args):
            saw_body_arg = True
            body_files.append(sub_args[i + 1])
            if i + 1 < len(sub_substs) and sub_substs[i + 1]:
                has_cmd_subst = True
            i += 2
            continue
        val_in = extract_flag_inline_value(tok, ("--input",))
        if val_in is not None:
            saw_body_arg = True
            body_files.append(val_in)
            if tok_sub:
                has_cmd_subst = True
            i += 1
            continue
        if tok in _GH_API_OTHER_VALUE_FLAGS and i + 1 < len(sub_args):
            i += 2
            continue
        if tok.startswith("--"):
            i += 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            chars = tok[1:]
            consumed_next = False
            for j, ch in enumerate(chars):
                rest = chars[j + 1 :]
                if ch in ("X", "f", "F"):
                    if rest:
                        val = rest[1:] if rest.startswith("=") else rest
                        val_sub = tok_sub
                    elif i + 1 < len(sub_args):
                        val = sub_args[i + 1]
                        val_sub = sub_substs[i + 1] if i + 1 < len(sub_substs) else False
                        consumed_next = True
                    else:
                        val = ""
                        val_sub = False
                    if ch == "X":
                        method = val.strip().upper()
                    else:
                        saw_body_arg = True
                        if _record_gh_api_field(
                            val,
                            is_typed=(ch == "F"),
                            tok_has_subst=val_sub,
                            inline_texts=inline_texts,
                            body_files=body_files,
                        ):
                            has_cmd_subst = True
                    break
                if ch in _GH_API_OTHER_SHORT_VALUE_CHARS:
                    if not rest and i + 1 < len(sub_args):
                        consumed_next = True
                    break
            i += 2 if consumed_next else 1
            continue
        positionals.append(tok)
        i += 1

    if not positionals:
        return None
    endpoint = positionals[0].strip()
    ep_lower = endpoint.lstrip("/").lower()

    if ep_lower == "graphql":
        eff_method = method or ("POST" if saw_body_arg else "GET")
        if eff_method not in _GH_API_MUTATING_METHODS:
            return None
        is_gql_mutation = any(_GH_GRAPHQL_MUTATION_RE.search(t) for t in inline_texts)
        if not is_gql_mutation and body_files:
            for raw_bf in body_files:
                bf_clean = raw_bf.strip()
                if not bf_clean or bf_clean == "-":
                    is_gql_mutation = True
                    break
                bf_path = resolve_cmd_dir(cur_dir, bf_clean)
                if not bf_path.is_file():
                    is_gql_mutation = True
                    break
                try:
                    if _GH_GRAPHQL_MUTATION_RE.search(bf_path.read_text(encoding="utf-8", errors="replace")):
                        is_gql_mutation = True
                        break
                except OSError:
                    is_gql_mutation = True
                    break
        if not is_gql_mutation and not has_cmd_subst:
            return None
        target_slug = (
            (normalize_github_repo_slug(raw_repo) or raw_repo.strip())
            if raw_repo is not None and raw_repo.strip()
            else None
        )
        return _ParsedGhWrite(
            command_label="gh api graphql",
            target_slug=target_slug,
            inline_texts=tuple(inline_texts),
            body_files=tuple(body_files),
            has_cmd_subst=has_cmd_subst,
            allow_unknown_target=True,
        )

    m = _GH_API_WRITE_ENDPOINT_RE.match(endpoint)
    if not m:
        return None
    eff_method = method or ("POST" if saw_body_arg else "GET")
    if eff_method not in _GH_API_MUTATING_METHODS:
        return None
    ep_owner, ep_repo = m.group(1), m.group(2)
    if ep_owner.startswith("{") or ep_repo.startswith("{"):
        target_slug = (
            (normalize_github_repo_slug(raw_repo) or raw_repo.strip())
            if raw_repo is not None and raw_repo.strip()
            else None
        )
    else:
        target_slug = normalize_github_repo_slug(f"{ep_owner}/{ep_repo}") or f"{ep_owner}/{ep_repo}"
    return _ParsedGhWrite(
        command_label="gh api",
        target_slug=target_slug,
        inline_texts=tuple(inline_texts),
        body_files=tuple(body_files),
        has_cmd_subst=has_cmd_subst,
    )


def parse_gh_write_cmd(
    tokens: Sequence[str],
    token_substs: Optional[Sequence[bool]] = None,
    *,
    cur_dir: Optional[Path] = None,
) -> Optional[_ParsedGhWrite]:
    """Parse ``gh [<global flags>] (issue|pr) (create|edit|comment) ...`` and ``gh api`` writes."""
    substs = token_substs if token_substs is not None else [False] * len(tokens)
    raw_repo: Optional[str] = None
    gh_idx = 1
    while gh_idx < len(tokens):
        gtok = tokens[gh_idx]
        if gtok in ("-R", "--repo") and gh_idx + 1 < len(tokens):
            raw_repo = tokens[gh_idx + 1]
            gh_idx += 2
            continue
        inline_repo = extract_flag_inline_value(gtok, ("--repo", "-R"))
        if inline_repo is not None:
            raw_repo = inline_repo
            gh_idx += 1
            continue
        if gtok.startswith("-R") and len(gtok) > 2:
            raw_repo = gtok[2:]
            gh_idx += 1
            continue
        if gtok == "--hostname" and gh_idx + 1 < len(tokens):
            gh_idx += 2
            continue
        if gtok.startswith("-"):
            gh_idx += 1
            continue
        break

    if gh_idx >= len(tokens):
        return None
    noun = tokens[gh_idx]
    if noun == "api":
        return _parse_gh_api_write_cmd(
            tokens[gh_idx + 1 :],
            substs[gh_idx + 1 :],
            raw_repo=raw_repo,
            cur_dir=cur_dir if cur_dir is not None else Path("."),
        )
    if gh_idx + 1 >= len(tokens):
        return None
    action = tokens[gh_idx + 1]
    if noun not in _GH_WRITE_NOUNS or action not in _GH_WRITE_ACTIONS:
        return None

    inline_texts: List[str] = []
    body_files: List[str] = []
    positionals: List[str] = []
    uses_fill = False
    has_cmd_subst = False
    sub_args = tokens[gh_idx + 2 :]
    sub_substs = substs[gh_idx + 2 :]
    i = 0
    while i < len(sub_args):
        tok = sub_args[i]
        tok_sub = sub_substs[i] if i < len(sub_substs) else False
        if tok == "--":
            positionals.extend(sub_args[i + 1 :])
            break
        if tok in ("-R", "--repo") and i + 1 < len(sub_args):
            raw_repo = sub_args[i + 1]
            i += 2
            continue
        val_repo = extract_flag_inline_value(tok, ("--repo", "-R"))
        if val_repo is not None:
            raw_repo = val_repo
            i += 1
            continue
        if tok in ("-t", "--title", "-b", "--body", "--notes") and i + 1 < len(sub_args):
            inline_texts.append(sub_args[i + 1])
            if i + 1 < len(sub_substs) and sub_substs[i + 1]:
                has_cmd_subst = True
            i += 2
            continue
        val_text = extract_flag_inline_value(tok, ("--title", "-t", "--body", "-b", "--notes"))
        if val_text is not None:
            inline_texts.append(val_text)
            if tok_sub:
                has_cmd_subst = True
            i += 1
            continue
        if tok in ("-F", "--body-file") and i + 1 < len(sub_args):
            body_files.append(sub_args[i + 1])
            if i + 1 < len(sub_substs) and sub_substs[i + 1]:
                has_cmd_subst = True
            i += 2
            continue
        val_bf = extract_flag_inline_value(tok, ("--body-file", "-F"))
        if val_bf is not None:
            body_files.append(val_bf)
            if tok_sub:
                has_cmd_subst = True
            i += 1
            continue
        if noun == "pr" and action == "create":
            if tok in _GH_FILL_LONG_FLAGS:
                uses_fill = True
                i += 1
                continue
            val_fill = extract_flag_inline_value(tok, tuple(_GH_FILL_LONG_FLAGS))
            if val_fill is not None:
                if val_fill.strip().lower() not in ("false", "0", "no"):
                    uses_fill = True
                i += 1
                continue
        if tok in _GH_WRITE_OTHER_VALUE_FLAGS and i + 1 < len(sub_args):
            i += 2
            continue
        if tok.startswith("--"):
            i += 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            chars = tok[1:]
            consumed_next = False
            for j, ch in enumerate(chars):
                rest = chars[j + 1 :]
                if ch == "R":
                    if rest:
                        raw_repo = rest[1:] if rest.startswith("=") else rest
                    elif i + 1 < len(sub_args):
                        raw_repo = sub_args[i + 1]
                        consumed_next = True
                    break
                if ch in ("t", "b"):
                    if rest:
                        inline_texts.append(rest[1:] if rest.startswith("=") else rest)
                        if tok_sub:
                            has_cmd_subst = True
                    elif i + 1 < len(sub_args):
                        inline_texts.append(sub_args[i + 1])
                        if i + 1 < len(sub_substs) and sub_substs[i + 1]:
                            has_cmd_subst = True
                        consumed_next = True
                    break
                if ch == "F":
                    if rest:
                        body_files.append(rest[1:] if rest.startswith("=") else rest)
                        if tok_sub:
                            has_cmd_subst = True
                    elif i + 1 < len(sub_args):
                        body_files.append(sub_args[i + 1])
                        if i + 1 < len(sub_substs) and sub_substs[i + 1]:
                            has_cmd_subst = True
                        consumed_next = True
                    break
                if ch == "f" and noun == "pr" and action == "create":
                    uses_fill = True
                    continue
                if ch in _GH_WRITE_OTHER_SHORT_VALUE_CHARS:
                    if not rest and i + 1 < len(sub_args):
                        consumed_next = True
                    break
            i += 2 if consumed_next else 1
            continue
        positionals.append(tok)
        i += 1

    target_slug: Optional[str] = None
    if raw_repo is not None and raw_repo.strip():
        target_slug = normalize_github_repo_slug(raw_repo) or raw_repo.strip()
    elif action in ("edit", "comment"):
        for pos in positionals:
            url_m = _GH_URL_TARGET_RE.match(pos.strip())
            if url_m:
                target_slug = f"{url_m.group(1)}/{url_m.group(2)}"
                break

    return _ParsedGhWrite(
        command_label=f"gh {noun} {action}",
        target_slug=target_slug,
        inline_texts=tuple(inline_texts),
        body_files=tuple(body_files),
        uses_fill=uses_fill,
        has_cmd_subst=has_cmd_subst,
    )


def resolve_origin_github_repo(worktree_dir: Path) -> Optional[str]:
    if not worktree_dir.exists():
        return None
    try:
        proc = subprocess.run(
            ["git", "-C", str(worktree_dir), "remote", "get-url", "origin"],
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
    return normalize_github_repo_slug(proc.stdout.strip())


def _find_cross_repo_leak_matches(
    text: str,
    *,
    source_slug: Optional[str],
    cfg: ProjectConfig,
    base_dir: Path,
) -> List[str]:
    findings: List[str] = []
    seen: Set[str] = set()

    def _add(label: str) -> None:
        key = label.lower()
        if key not in seen:
            seen.add(key)
            findings.append(label)

    repo_part = ""
    if source_slug:
        url_re = re.compile(
            rf"https?://[^/\s]+/{re.escape(source_slug)}(?:/[^\s)\]`\"'<>]*)?",
            re.IGNORECASE,
        )
        for m in url_re.finditer(text):
            _add(f"private repo URL '{m.group(0)}'")
        slug_re = re.compile(
            rf"(?<![A-Za-z0-9._-]){re.escape(source_slug)}(?![A-Za-z0-9._-])",
            re.IGNORECASE,
        )
        if slug_re.search(text):
            _add(f"source repo slug '{source_slug}'")
        if "/" in source_slug:
            repo_part = source_slug.split("/", 1)[1]
            if repo_part:
                name_re = re.compile(
                    rf"(?<![A-Za-z0-9_-]){re.escape(repo_part)}(?![A-Za-z0-9_-])",
                    re.IGNORECASE,
                )
                if name_re.search(text):
                    _add(f"source repo name '{repo_part}'")

    cfg_repo_name = cfg.repo_name.strip()
    if (
        cfg_repo_name
        and cfg_repo_name.lower() != repo_part.lower()
        and (cfg_repo_name != base_dir.name or not repo_part)
    ):
        cfg_name_re = re.compile(
            rf"(?<![A-Za-z0-9_-]){re.escape(cfg_repo_name)}(?![A-Za-z0-9_-])",
            re.IGNORECASE,
        )
        if cfg_name_re.search(text):
            _add(f"source repo name '{cfg_repo_name}'")

    raw_dirs: List[str] = []
    seen_dirs: Set[str] = set()
    for raw_d in (*cfg.rule0.strict_src_dirs, *cfg.rule0.scan_dirs):
        norm_d = raw_d.strip().replace("\\", "/")
        while norm_d.startswith("./"):
            norm_d = norm_d[2:]
        norm_d = norm_d.lstrip("/").rstrip("/")
        if norm_d and norm_d != "." and norm_d not in seen_dirs:
            seen_dirs.add(norm_d)
            raw_dirs.append(norm_d)
    raw_dirs.sort(key=len, reverse=True)

    for norm_d in raw_dirs:
        dir_parts = norm_d.split("/")
        d_pat = r"[/\\]".join(re.escape(p) for p in dir_parts)
        path_re = re.compile(
            rf"(?<![A-Za-z0-9_./\\-])(?:\.[/\\])?{d_pat}[/\\]"
            r"(?:(?:[A-Za-z0-9_.-]+[/\\])*[A-Za-z0-9_-]+\.[A-Za-z0-9]{1,10}"
            r"|[A-Za-z0-9_-]+[/\\][A-Za-z0-9_.-]+(?:[/\\][A-Za-z0-9_.-]+)*)(?![A-Za-z0-9_])"
        )
        for m in path_re.finditer(text):
            _add(f"local path '{m.group(0)}'")

        dot_pat = r"\.".join(re.escape(p) for p in dir_parts)
        mod_re = re.compile(
            rf"(?<![A-Za-z0-9_./\\-]){dot_pat}\.([A-Za-z_][A-Za-z0-9_]*)((?:\.[A-Za-z_][A-Za-z0-9_]*)*)(?![A-Za-z0-9_])"
        )
        for m in mod_re.finditer(text):
            first_sub = m.group(1)
            rest_sub = m.group(2)
            if not rest_sub and first_sub.lower() in _COMMON_NON_MODULE_EXTS:
                continue
            _add(f"local module '{m.group(0)}'")

    for m in _CONCRETE_SPEC_ID_RE.finditer(text):
        _add(f"spec ID '{m.group(0)}'")

    for raw_tok in cfg.rule0.private_repo_tokens:
        tok = raw_tok.strip()
        if not tok:
            continue
        left = r"(?<![A-Za-z0-9])" if tok[0].isalnum() else ""
        right = r"(?![A-Za-z0-9])" if tok[-1].isalnum() else ""
        tok_re = re.compile(f"{left}{re.escape(tok)}{right}", re.IGNORECASE)
        if tok_re.search(text):
            _add(f"private token '{tok}'")

    return findings


def check_cross_repo_gh_leak_guard_impl(
    cmd_line: str,
    worktree_dir: Path,
    *,
    default_visibility_resolver: VisibilityResolver,
    config: Optional[ProjectConfig] = None,
    visibility_resolver: Optional[VisibilityResolver] = None,
    source_root: Optional[Path] = None,
) -> Optional[str]:
    """Fail-closed ``PreToolUse`` guard against leaking private repo details to public issues/PRs."""
    base_dir = Path(os.path.abspath(str(worktree_dir)))
    if base_dir.exists():
        base_dir = base_dir.resolve()
    if source_root is not None:
        source_base_dir = Path(os.path.abspath(str(source_root)))
        if source_base_dir.exists():
            source_base_dir = source_base_dir.resolve()
    else:
        source_base_dir = base_dir

    cfg = config if config is not None else load_config(source_base_dir)
    if not cfg.rule0.enforce_cross_repo_leak_guard:
        return None

    resolver = visibility_resolver if visibility_resolver is not None else default_visibility_resolver
    vis_cache: Dict[str, str] = {}

    def _get_vis(slug: Optional[str]) -> str:
        if not slug:
            return "UNKNOWN"
        key = slug.lower()
        if key not in vis_cache:
            raw_v = resolver(slug)
            norm = raw_v.strip().upper() if isinstance(raw_v, str) and raw_v.strip() else ""
            vis_cache[key] = norm if norm in ("PUBLIC", "PRIVATE", "INTERNAL") else "UNKNOWN"
        return vis_cache[key]

    configured_source = normalize_github_repo_slug(cfg.github_repo) if cfg.github_repo else None
    origin_cache: Dict[Path, Optional[str]] = {}
    shell_vars: Dict[str, str] = {}
    exported_gh_repo: Optional[str] = None
    gh_repo_unset = False

    def _get_origin(d: Path) -> Optional[str]:
        if d not in origin_cache:
            origin_cache[d] = resolve_origin_github_repo(d)
        return origin_cache[d]

    cur_dir = base_dir
    for seg_env, tokens, tok_substs in split_shell_commands_with_env(cmd_line):
        if not tokens:
            for k, v in seg_env.items():
                if v is not None:
                    shell_vars[k] = v
                    if k == "GH_REPO" and (
                        exported_gh_repo is not None or (not gh_repo_unset and bool(os.environ.get("GH_REPO")))
                    ):
                        exported_gh_repo = v
            continue
        exe = exe_stem(tokens[0])
        if exe == "export":
            for arg in tokens[1:]:
                if arg == "--" or arg.startswith("-"):
                    continue
                if "=" in arg:
                    k, v = arg.split("=", 1)
                    shell_vars[k] = v
                    if k == "GH_REPO":
                        exported_gh_repo = v
                        gh_repo_unset = False
                elif arg == "GH_REPO" and "GH_REPO" in shell_vars:
                    exported_gh_repo = shell_vars["GH_REPO"]
                    gh_repo_unset = False
            continue
        if exe == "unset":
            for arg in tokens[1:]:
                if arg == "GH_REPO":
                    shell_vars.pop("GH_REPO", None)
                    exported_gh_repo = None
                    gh_repo_unset = True
            continue
        next_dir = advance_shell_cwd(tokens, cur_dir)
        if next_dir is not None:
            cur_dir = next_dir
            continue
        if exe != "gh":
            continue
        parsed = parse_gh_write_cmd(tokens, tok_substs, cur_dir=cur_dir)
        if parsed is None:
            continue

        target_slug = parsed.target_slug
        if target_slug is None:
            raw_env_repo: Optional[str]
            if "GH_REPO" in seg_env:
                raw_env_repo = seg_env["GH_REPO"]
            elif "__CLEAR_ENV__" in seg_env:
                raw_env_repo = None
            elif exported_gh_repo is not None:
                raw_env_repo = exported_gh_repo
            elif not gh_repo_unset:
                raw_env_repo = os.environ.get("GH_REPO")
            else:
                raw_env_repo = None
            if raw_env_repo and raw_env_repo.strip():
                target_slug = normalize_github_repo_slug(raw_env_repo) or raw_env_repo.strip()

        if target_slug is None and not parsed.allow_unknown_target:
            target_slug = _get_origin(cur_dir)
        if target_slug is None and not parsed.allow_unknown_target:
            continue

        source_slug = configured_source if configured_source is not None else _get_origin(source_base_dir)

        if source_slug is not None and target_slug is not None and target_slug.lower() == source_slug.lower():
            continue

        source_vis = _get_vis(source_slug)
        if source_vis == "PUBLIC":
            continue
        target_vis = _get_vis(target_slug)
        if target_vis == "PRIVATE":
            continue

        source_label = source_slug or cfg.repo_name or source_base_dir.name
        target_label = target_slug or "graphql (unspecified repo)"

        if parsed.uses_fill:
            return (
                f"[CrossRepoLeakGuard] Blocked cross-repo `{parsed.command_label}` targeting "
                f"`{target_label}` ({target_vis}) from `{source_label}` ({source_vis}): "
                "`--fill` / `-f` auto-populates title/body from commit messages which may leak private identifiers; "
                "failing closed. Pass sanitized `--title` and `--body` (or readable `--body-file`) explicitly, "
                f"or obtain explicit human sign-off. {_EDIT_HISTORY_CAVEAT}"
            )

        if parsed.has_cmd_subst:
            return (
                f"[CrossRepoLeakGuard] Blocked cross-repo `{parsed.command_label}` targeting "
                f"`{target_label}` ({target_vis}) from `{source_label}` ({source_vis}): "
                "cannot statically inspect shell command substitution (`$(...)` or backticks) in title/body/fields; "
                "failing closed. Write sanitized text with abstract placeholders (e.g., `DEC-*`, `CAP-*`) to a "
                "readable file or pass literal `--body` directly, or obtain explicit human sign-off. "
                f"{_EDIT_HISTORY_CAVEAT}"
            )

        texts_to_scan: List[str] = list(parsed.inline_texts)

        for raw_bf in parsed.body_files:
            bf_clean = raw_bf.strip()
            if not bf_clean or bf_clean == "-":
                return (
                    f"[CrossRepoLeakGuard] Blocked cross-repo `{parsed.command_label}` targeting "
                    f"`{target_label}` ({target_vis}) from `{source_label}` ({source_vis}): "
                    f"cannot inspect body file `{raw_bf}` (stdin/empty path); failing closed. "
                    "Write sanitized text with abstract placeholders (e.g., `DEC-*`, `CAP-*`) to a readable "
                    "file or pass `--body` directly, or obtain explicit human sign-off. "
                    f"{_EDIT_HISTORY_CAVEAT}"
                )
            bf_path = resolve_cmd_dir(cur_dir, bf_clean)
            if not bf_path.is_file():
                return (
                    f"[CrossRepoLeakGuard] Blocked cross-repo `{parsed.command_label}` targeting "
                    f"`{target_label}` ({target_vis}) from `{source_label}` ({source_vis}): "
                    f"cannot inspect body file `{raw_bf}` (file not found or unreadable); failing closed. "
                    "Write sanitized text with abstract placeholders (e.g., `DEC-*`, `CAP-*`) to a readable "
                    "file or pass `--body` directly, or obtain explicit human sign-off. "
                    f"{_EDIT_HISTORY_CAVEAT}"
                )
            try:
                texts_to_scan.append(bf_path.read_text(encoding="utf-8", errors="replace"))
            except OSError as exc:
                return (
                    f"[CrossRepoLeakGuard] Blocked cross-repo `{parsed.command_label}` targeting "
                    f"`{target_label}` ({target_vis}) from `{source_label}` ({source_vis}): "
                    f"cannot inspect body file `{raw_bf}` ({exc}); failing closed. "
                    "Write sanitized text with abstract placeholders (e.g., `DEC-*`, `CAP-*`) to a readable "
                    "file or pass `--body` directly, or obtain explicit human sign-off. "
                    f"{_EDIT_HISTORY_CAVEAT}"
                )

        combined = "\n".join(texts_to_scan)
        if not combined.strip():
            continue
        findings = _find_cross_repo_leak_matches(
            combined,
            source_slug=source_slug,
            cfg=cfg,
            base_dir=source_base_dir,
        )
        if findings:
            shown = ", ".join(findings[:8])
            if len(findings) > 8:
                shown += f", ... (+{len(findings) - 8} more)"
            return (
                f"[CrossRepoLeakGuard] Blocked cross-repo `{parsed.command_label}` targeting "
                f"`{target_label}` ({target_vis}) from `{source_label}` ({source_vis}): "
                f"detected potential private identifier(s): {shown}. "
                "Generalize to abstract placeholders (e.g., `DEC-*`, `CAP-*`, `CONTRACT-*`, `HAZ-*`) "
                "or obtain explicit human sign-off before posting. "
                f"{_EDIT_HISTORY_CAVEAT}"
            )

    return None
