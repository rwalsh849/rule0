"""Fail-closed `PreToolUse` Pull Request author, fork-isolation & head-SHA trust guard (pure stdlib).

Owned by `guard_engine` (`rule0/_guard_*.py`). Depends strictly on `rule0.config` and
public symbols from sibling `rule0._guard_*` helpers.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import parse_qs, unquote, urlsplit

from rule0._guard_gh_leak import (
    VisibilityResolver,
    advance_shell_cwd,
    exe_stem,
    extract_flag_inline_value,
    normalize_github_repo_slug,
    resolve_cmd_dir,
    resolve_origin_github_repo,
)
from rule0._guard_hooks import (
    CHECKOUT_PATHSPEC_FLAGS,
    extract_first_positional,
    parse_git_prefix,
    resolve_gh_repo_visibility,
)
from rule0._guard_issue_claim import DEFAULT_GH_QUERY_TIMEOUT_S
from rule0._guard_pr_shell import (
    GH_HOSTNAME_RE,
    extract_git_global_fetch_configs,
    extract_host_and_slug_from_repo_spec,
    extract_host_slug_num_from_pr_url,
    extract_search_qualifiers,
    has_shell_dynamic_expr,
    iter_unwrapped_segments,
    parse_git_fetch_pull_refs,
    skip_gh_global_flags,
    strip_quoted_search_phrases,
    subcommand_requests_help,
)
from rule0.config import ProjectConfig, find_config_path, load_config

PrMetadataFetcher = Callable[[str, str], Tuple[Optional[Dict[str, Any]], Optional[str]]]

_GH_PR_VIEW_JSON_FIELDS = "author,isCrossRepository,headRepositoryOwner,headRefOid,url"
_HEX_40_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_SEARCH_AUTHOR_QUAL_RE = re.compile(r'(?:^|\s)author:("[^"]*"|\'[^\']*\'|[^\s()]+)', re.IGNORECASE)
_SEARCH_REPO_QUAL_RE = re.compile(r'(?:^|\s)repo:("[^"]*"|\'[^\']*\'|[^\s()]+)', re.IGNORECASE)
_SEARCH_SCOPE_WIDEN_RE = re.compile(r"(?:^|\s)(?:org|user|owner|is:public):", re.IGNORECASE)
_SEARCH_BOOL_OR_RE = re.compile(r"(?:^|[\s()])OR(?:$|[\s()])")
_SEARCH_BOOL_NOT_RE = re.compile(r"(?:^|[\s()])NOT(?:$|[\s()])")
_GIT_PULL_NUM_REF_RE = re.compile(r"^(?:refs/)?pull/(\d+)(?:/(?:head|merge))?$")
_GH_API_PULLS_PATH_RE = re.compile(
    r"^/?(?:api/v3/)?repos/([^/\s]+)/([^/\s]+)/pulls(?:/([^?\s#]*))?$",
    re.IGNORECASE,
)
_GH_API_ANY_PULLS_RE = re.compile(r"(?:^|/)pulls(?:/|$|\?|#)", re.IGNORECASE)
_GH_API_GRAPHQL_PATH_RE = re.compile(r"(?:^|/)graphql(?:$|[?#])", re.IGNORECASE)
_GH_API_SEARCH_ISSUES_PATH_RE = re.compile(r"(?:^|/)search/issues(?:$|[?#])", re.IGNORECASE)
_GH_GRAPHQL_PR_RE = re.compile(
    r"\b(?:pullRequests?|issueOrPullRequest|mergePullRequest|enablePullRequestAutoMerge|"
    r"enqueuePullRequest|addPullRequestReview|markPullRequestReadyForReview|updatePullRequestBranch)\b",
    re.IGNORECASE,
)

_GH_PR_LIST_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "-a", "--assignee", "-A", "--author", "--app", "-B", "--base", "-H", "--head",
        "-q", "--jq", "--json", "-l", "--label", "-L", "--limit", "-S", "--search",
        "-s", "--state", "-t", "--template", "-R", "--repo", "--hostname",
    }
)
_GH_PR_LIST_SHORT_VALUE_CHARS: frozenset[str] = frozenset({"a", "A", "B", "H", "q", "l", "L", "S", "s", "t", "R"})

_GH_SEARCH_PRS_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "--app", "--assignee", "--author", "-B", "--base", "--checks", "--closed",
        "--commenter", "--comments", "--created", "-H", "--head", "--interactions",
        "--involves", "-q", "--jq", "--json", "--label", "--language", "-L", "--limit",
        "--match", "--mentions", "--merged-at", "--milestone", "--order", "--owner",
        "--project", "--reactions", "-R", "--repo", "--review", "--review-requested",
        "--reviewed-by", "--sort", "--state", "--team-mentions", "-t", "--template",
        "--updated", "--visibility", "--hostname",
    }
)
_GH_SEARCH_PRS_SHORT_VALUE_CHARS: frozenset[str] = frozenset({"B", "H", "q", "L", "R", "t"})

_GH_PR_SUBCMD_VALUE_FLAGS: Dict[str, Tuple[frozenset[str], frozenset[str]]] = {
    "view": (frozenset({"-q", "--jq", "--json", "-t", "--template", "-R", "--repo", "--hostname"}), frozenset({"q", "t", "R"})),
    "diff": (frozenset({"--color", "-e", "--exclude", "-R", "--repo", "--hostname"}), frozenset({"e", "R"})),
    "checks": (frozenset({"-i", "--interval", "-q", "--jq", "--json", "-t", "--template", "-R", "--repo", "--hostname"}), frozenset({"i", "q", "t", "R"})),
    "checkout": (frozenset({"-b", "--branch", "--worktree", "-R", "--repo", "--hostname"}), frozenset({"b", "R"})),
    "co": (frozenset({"-b", "--branch", "--worktree", "-R", "--repo", "--hostname"}), frozenset({"b", "R"})),
    "merge": (
        frozenset({"-A", "--author-email", "-b", "--body", "-F", "--body-file", "--match-head-commit", "-t", "--subject", "-R", "--repo", "--hostname"}),
        frozenset({"A", "b", "F", "t", "R"}),
    ),
    "review": (frozenset({"-b", "--body", "-F", "--body-file", "-R", "--repo", "--hostname"}), frozenset({"b", "F", "R"})),
    "edit": (
        frozenset({
            "--add-assignee", "--add-label", "--add-project", "--add-reviewer",
            "-B", "--base", "-b", "--body", "-F", "--body-file", "-m", "--milestone",
            "--remove-assignee", "--remove-label", "--remove-project", "--remove-reviewer",
            "-t", "--title", "-R", "--repo", "--hostname",
        }),
        frozenset({"B", "b", "F", "m", "t", "R"}),
    ),
    "ready": (frozenset({"-R", "--repo", "--hostname"}), frozenset({"R"})),
    "update-branch": (frozenset({"-R", "--repo", "--hostname"}), frozenset({"R"})),
}

_GH_API_OTHER_VALUE_FLAGS: frozenset[str] = frozenset(
    {"-H", "--header", "-q", "--jq", "-t", "--template", "--cache", "--hostname", "-p", "--preview"}
)
_GH_API_OTHER_SHORT_VALUE_CHARS: frozenset[str] = frozenset({"H", "q", "t", "p"})


def _non_interactive_env() -> Dict[str, str]:
    env = os.environ.copy()
    env.setdefault("GIT_TERMINAL_PROMPT", "0")
    env.setdefault("GH_PROMPT_DISABLED", "1")
    return env


def _normalize_author_token(raw: str) -> str:
    cleaned = str(raw or "").strip().strip("'\"")
    if not cleaned:
        return ""
    lowered = cleaned.lower()
    return "@me" if lowered == "@me" else lowered.lstrip("@")


def _trusted_pr_author_set(
    repo_slug: str,
    trusted_authors: Sequence[str] = (),
    *,
    include_me: bool = True,
) -> Set[str]:
    allowed: Set[str] = {"@me"} if include_me else set()
    norm_slug = normalize_github_repo_slug(repo_slug) if repo_slug else None
    if norm_slug and "/" in norm_slug:
        owner = norm_slug.split("/", 1)[0].strip().lower()
        if owner:
            allowed.add(owner)
    for raw in trusted_authors:
        norm = _normalize_author_token(raw)
        if not norm:
            continue
        allowed.add(norm)
        if norm.endswith("[bot]") and len(norm) > 5:
            allowed.add(f"app/{norm[:-5]}")
        elif norm.startswith("app/") and len(norm) > 4:
            allowed.add(f"{norm[4:]}[bot]")
    return allowed


def _is_trusted_app_filter(app_name: str, trusted_authors: Sequence[str]) -> bool:
    clean_app = _normalize_author_token(app_name)
    if not clean_app:
        return False
    allowed = _trusted_pr_author_set("", trusted_authors, include_me=False)
    return bool(allowed & {f"app/{clean_app}", f"{clean_app}[bot]"})


def _normalize_github_pr_payload(payload: Mapping[str, Any]) -> Dict[str, Any]:
    """Normalize GitHub GraphQL (`gh pr view`) and REST (`gh api .../pulls/<N>`) PR payloads."""
    out: Dict[str, Any] = dict(payload)
    if out.get("author") is None and "user" in out:
        out["author"] = out["user"]
    if "html_url" in out and (
        not isinstance(out.get("url"), str) or extract_host_slug_num_from_pr_url(out.get("url"))[1] is None
    ):
        out["url"] = out["html_url"]

    head = out.get("head")
    base = out.get("base")
    if isinstance(head, Mapping):
        if "headRefOid" not in out and isinstance(head.get("sha"), str):
            out["headRefOid"] = head["sha"]
        head_repo = head.get("repo")
        base_repo = base.get("repo") if isinstance(base, Mapping) else None
        if "headRepositoryOwner" not in out and isinstance(head_repo, Mapping):
            owner_obj = head_repo.get("owner")
            if isinstance(owner_obj, Mapping):
                out["headRepositoryOwner"] = owner_obj
        if "isCrossRepository" not in out:
            if head_repo is None and "repo" in head:
                out["isCrossRepository"] = True
            elif isinstance(head_repo, Mapping) and isinstance(base_repo, Mapping):
                head_full = head_repo.get("full_name")
                base_full = base_repo.get("full_name")
                if (
                    isinstance(head_full, str)
                    and head_full.strip()
                    and isinstance(base_full, str)
                    and base_full.strip()
                ):
                    out["isCrossRepository"] = head_full.strip().lower() != base_full.strip().lower()
    return out


def extract_pr_head_sha(pr_data: Mapping[str, Any]) -> Optional[str]:
    """Extract a validated 40-character hexadecimal head commit SHA from PR metadata, or ``None``."""
    norm = _normalize_github_pr_payload(pr_data)
    raw = norm.get("headRefOid")
    if isinstance(raw, str):
        clean = raw.strip()
        if _HEX_40_SHA_RE.fullmatch(clean):
            return clean.lower()
    return None


def is_trusted_pr_metadata(
    pr_data: Mapping[str, Any],
    *,
    repo_slug: str = "",
    trusted_authors: Sequence[str] = (),
    require_same_repo: bool = True,
) -> Tuple[bool, str]:
    """Verify PR metadata fail-closed: trusted author + same-repo head (`isCrossRepository == false`)."""
    if not isinstance(pr_data, Mapping):
        return False, "missing or non-object PR metadata"

    norm = _normalize_github_pr_payload(pr_data)
    eff_slug = normalize_github_repo_slug(repo_slug) if repo_slug else None
    if not eff_slug:
        _, url_slug, _ = extract_host_slug_num_from_pr_url(norm.get("url"))
        eff_slug = url_slug
    if not eff_slug:
        base = norm.get("base")
        if isinstance(base, Mapping) and isinstance(base.get("repo"), Mapping):
            raw_full = base["repo"].get("full_name")
            if isinstance(raw_full, str):
                eff_slug = normalize_github_repo_slug(raw_full)
    if not eff_slug or "/" not in eff_slug:
        return False, "unable to determine target repository owner for PR trust verification"

    repo_owner = eff_slug.split("/", 1)[0].strip().lower()
    raw_author = norm.get("author")
    author_login = ""
    if isinstance(raw_author, Mapping):
        raw_login = raw_author.get("login")
        if isinstance(raw_login, str):
            author_login = raw_login.strip()
    elif isinstance(raw_author, str):
        author_login = raw_author.strip()
    norm_author = _normalize_author_token(author_login)
    if not norm_author:
        return False, "missing or malformed PR author.login metadata"

    allowed = _trusted_pr_author_set(eff_slug, trusted_authors, include_me=False)
    if norm_author not in allowed:
        return (
            False,
            f"PR authored by untrusted account `{author_login}` "
            f"(expected repository owner `{repo_owner}` or an entry in `rule0.trusted_pr_authors`)",
        )

    if require_same_repo:
        raw_cross = norm.get("isCrossRepository")
        if type(raw_cross) is not bool:
            return False, "missing or malformed `isCrossRepository` metadata"
        if raw_cross:
            return False, "cross-repository fork PR (`isCrossRepository=true`) is blocked on public repositories"

        raw_head_owner = norm.get("headRepositoryOwner")
        head_owner_login = ""
        if isinstance(raw_head_owner, Mapping):
            raw_ho = raw_head_owner.get("login")
            if isinstance(raw_ho, str):
                head_owner_login = raw_ho.strip()
        elif isinstance(raw_head_owner, str):
            head_owner_login = raw_head_owner.strip()
        norm_head_owner = _normalize_author_token(head_owner_login)
        if not norm_head_owner:
            return False, "missing or malformed `headRepositoryOwner.login` metadata"
        if norm_head_owner != repo_owner:
            return (
                False,
                f"cross-repository fork PR: `headRepositoryOwner` `{head_owner_login}` != "
                f"repository owner `{repo_owner}`",
            )

    return True, author_login


def fetch_github_pr_via_gh(
    pr_selector: str,
    repo_slug: str = "",
    *,
    hostname: Optional[str] = None,
    timeout_s: float = DEFAULT_GH_QUERY_TIMEOUT_S,
    cwd: Optional[Path] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Query live PR metadata via `gh pr view --json`, returning `(payload, error)` fail-closed."""
    if shutil.which("gh") is None:
        return None, "`gh` CLI is not available to verify PR authorship and head-repository metadata"

    cmd = ["gh", "pr", "view", "--json", _GH_PR_VIEW_JSON_FIELDS]
    clean_slug = str(repo_slug or "").strip()
    clean_host = hostname.strip().lower() if isinstance(hostname, str) and hostname.strip() else ""
    if clean_slug:
        if clean_host and clean_host != "github.com" and GH_HOSTNAME_RE.match(clean_host):
            cmd.extend(["-R", f"{clean_host}/{clean_slug}"])
        else:
            cmd.extend(["-R", clean_slug])

    clean_sel = str(pr_selector or "").strip()
    if clean_sel:
        cmd.extend(["--", clean_sel])

    run_cwd = str(cwd) if (cwd is not None and Path(cwd).is_dir()) else None
    try:
        proc = subprocess.run(
            cmd,
            cwd=run_cwd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=timeout_s,
            env=_non_interactive_env(),
        )
    except subprocess.TimeoutExpired:
        return None, f"timed out querying GitHub PR metadata after {timeout_s:.0f}s"
    except OSError as exc:
        return None, f"unable to invoke `gh` for PR metadata verification ({exc})"

    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        return None, f"`gh pr view` failed ({detail or proc.returncode})"

    try:
        raw_payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"malformed JSON from `gh pr view`: {exc}") from exc
    if not isinstance(raw_payload, dict):
        raise RuntimeError("unexpected non-object JSON from `gh pr view`")
    return _normalize_github_pr_payload(raw_payload), None


def _resolve_git_remote_host_and_slug(repo_dir: Path, remote_arg: str) -> Tuple[Optional[str], Optional[str]]:
    clean = str(remote_arg or "").strip()
    if not clean:
        return None, None
    if "://" in clean or (clean.startswith("git@") and ":" in clean):
        return extract_host_and_slug_from_repo_spec(clean)
    if not repo_dir.exists():
        return None, None
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_dir), "remote", "get-url", clean],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=5.0,
            env=_non_interactive_env(),
        )
    except (OSError, subprocess.TimeoutExpired):
        return None, None
    if proc.returncode != 0:
        return None, None
    return extract_host_and_slug_from_repo_spec(proc.stdout.strip())


@dataclass(frozen=True)
class _ParsedPrListQuery:
    is_search_prs: bool
    command_label: str
    target_specs: Tuple[Tuple[Optional[str], Optional[str]], ...]
    author_filters: Tuple[str, ...]
    app_filters: Tuple[str, ...]
    has_unverifiable_author: bool
    has_unverifiable_repo: bool
    has_search_bool_bypass: bool
    has_global_scope_widen: bool


@dataclass(frozen=True)
class _ParsedPrTargetCmd:
    subcmd: str
    command_label: str
    selector: str
    selector_unverifiable: bool
    raw_repo: Optional[str]
    hostname: Optional[str]
    repo_unverifiable: bool
    match_head_commits: Tuple[str, ...]
    match_head_unverifiable: bool
    disable_auto: bool


@dataclass(frozen=True)
class _ParsedGhApiPrCmd:
    kind: str
    command_label: str
    target_slug: Optional[str]
    hostname: Optional[str]
    pr_number: Optional[str]
    merge_shas: Tuple[str, ...]
    merge_sha_unverifiable: bool
    require_merge_sha: bool = False
    ignore_repo_visibility: bool = False
    detail: str = ""


def _parse_gh_pr_list_or_search(
    tokens: Sequence[str],
    tok_substs: Sequence[bool],
) -> Optional[_ParsedPrListQuery]:
    cmd_idx, raw_repo, hostname, repo_unverifiable = skip_gh_global_flags(tokens, tok_substs)
    if cmd_idx + 1 >= len(tokens):
        return None
    sub1, sub2 = tokens[cmd_idx], tokens[cmd_idx + 1]
    is_pr_list = sub1 == "pr" and sub2 in ("list", "ls")
    is_search_prs = sub1 == "search" and sub2 == "prs"
    if not (is_pr_list or is_search_prs):
        return None

    sub_args = tokens[cmd_idx + 2 :]
    sub_substs = tok_substs[cmd_idx + 2 :]
    value_flags = _GH_PR_LIST_VALUE_FLAGS if is_pr_list else _GH_SEARCH_PRS_VALUE_FLAGS
    short_val_chars = _GH_PR_LIST_SHORT_VALUE_CHARS if is_pr_list else _GH_SEARCH_PRS_SHORT_VALUE_CHARS
    if subcommand_requests_help(sub_args, value_flags, short_val_chars):
        return None

    target_specs: List[Tuple[Optional[str], Optional[str]]] = []
    if raw_repo:
        r_host, r_slug = extract_host_and_slug_from_repo_spec(raw_repo)
        target_specs.append((hostname or r_host, r_slug or raw_repo.strip()))

    author_filters: List[str] = []
    app_filters: List[str] = []
    has_unverifiable_author = False
    has_search_bool_bypass = False
    has_global_scope_widen = False

    def _record_repo(val: Optional[str], val_sub: bool) -> None:
        nonlocal repo_unverifiable
        if not val or has_shell_dynamic_expr(val, val_sub):
            repo_unverifiable = True
            return
        r_host, r_slug = extract_host_and_slug_from_repo_spec(val)
        target_specs.append((hostname or r_host, r_slug or val.strip()))

    def _record_author(val: Optional[str], val_sub: bool) -> None:
        nonlocal has_unverifiable_author
        if not val or has_shell_dynamic_expr(val, val_sub):
            has_unverifiable_author = True
        else:
            author_filters.append(val)

    def _record_app(val: Optional[str], val_sub: bool) -> None:
        nonlocal has_unverifiable_author
        if not val or has_shell_dynamic_expr(val, val_sub):
            has_unverifiable_author = True
        else:
            app_filters.append(val)

    def _record_search_text(val: str, val_sub: bool) -> None:
        nonlocal has_unverifiable_author, has_search_bool_bypass, has_global_scope_widen
        if has_shell_dynamic_expr(val, val_sub):
            has_unverifiable_author = True
            return
        unquoted_q = strip_quoted_search_phrases(val)
        if _SEARCH_BOOL_OR_RE.search(unquoted_q) or _SEARCH_BOOL_NOT_RE.search(unquoted_q):
            has_search_bool_bypass = True
        author_filters.extend(extract_search_qualifiers(val, _SEARCH_AUTHOR_QUAL_RE))
        if is_search_prs:
            if _SEARCH_SCOPE_WIDEN_RE.search(unquoted_q):
                has_global_scope_widen = True
            for raw_r in extract_search_qualifiers(val, _SEARCH_REPO_QUAL_RE):
                _record_repo(raw_r, False)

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
            if tok.startswith("--"):
                if "=" in tok:
                    flag, val = tok.split("=", 1)
                    val_sub = tok_sub
                elif tok in value_flags and i + 1 < len(sub_args):
                    flag = tok
                    i += 1
                    val = sub_args[i]
                    val_sub = tok_sub or (sub_substs[i] if i < len(sub_substs) else False)
                else:
                    flag, val, val_sub = tok, None, tok_sub
                if flag == "--repo":
                    _record_repo(val, val_sub)
                elif flag == "--hostname":
                    if not val or has_shell_dynamic_expr(val, val_sub):
                        repo_unverifiable = True
                    else:
                        hostname = val
                elif flag == "--author":
                    _record_author(val, val_sub)
                elif flag == "--app":
                    _record_app(val, val_sub)
                elif is_search_prs and flag in ("--owner", "--visibility"):
                    has_global_scope_widen = True
                elif is_pr_list and flag == "--search" and val is not None:
                    _record_search_text(val, val_sub)
                i += 1
                continue
            if len(tok) > 1:
                chars = tok[1:]
                consumed_next = False
                for j, ch in enumerate(chars):
                    rest = chars[j + 1 :]
                    if ch in short_val_chars:
                        if rest:
                            val = rest[1:] if rest.startswith("=") else rest
                            val_sub = tok_sub
                        elif i + 1 < len(sub_args):
                            val = sub_args[i + 1]
                            val_sub = tok_sub or (sub_substs[i + 1] if i + 1 < len(sub_substs) else False)
                            consumed_next = True
                        else:
                            val, val_sub = "", tok_sub
                        if ch == "R":
                            _record_repo(val, val_sub)
                        elif ch == "A" and is_pr_list:
                            _record_author(val, val_sub)
                        elif ch == "S" and is_pr_list:
                            _record_search_text(val, val_sub)
                        break
                i += 2 if consumed_next else 1
                continue
        if is_search_prs:
            _record_search_text(tok, tok_sub)
        i += 1

    return _ParsedPrListQuery(
        is_search_prs=is_search_prs,
        command_label="gh pr list" if is_pr_list else "gh search prs",
        target_specs=tuple(target_specs),
        author_filters=tuple(author_filters),
        app_filters=tuple(app_filters),
        has_unverifiable_author=has_unverifiable_author,
        has_unverifiable_repo=repo_unverifiable,
        has_search_bool_bypass=has_search_bool_bypass,
        has_global_scope_widen=has_global_scope_widen,
    )


def _parse_gh_pr_target_cmd(
    tokens: Sequence[str],
    tok_substs: Sequence[bool],
) -> Optional[_ParsedPrTargetCmd]:
    cmd_idx, raw_repo, hostname, repo_unverifiable = skip_gh_global_flags(tokens, tok_substs)
    if cmd_idx + 1 >= len(tokens) or tokens[cmd_idx] != "pr":
        return None
    subcmd = tokens[cmd_idx + 1]
    if subcmd not in _GH_PR_SUBCMD_VALUE_FLAGS:
        return None

    value_flags, short_val_chars = _GH_PR_SUBCMD_VALUE_FLAGS[subcmd]
    sub_args = tokens[cmd_idx + 2 :]
    sub_substs = tok_substs[cmd_idx + 2 :]
    if subcommand_requests_help(sub_args, value_flags, short_val_chars):
        return None

    positionals: List[Tuple[str, bool]] = []
    match_head_commits: List[str] = []
    match_head_unverifiable = False
    disable_auto = False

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
            if tok.startswith("--"):
                if "=" in tok:
                    flag, val = tok.split("=", 1)
                    val_sub = tok_sub
                elif tok in value_flags and i + 1 < len(sub_args):
                    flag = tok
                    i += 1
                    val = sub_args[i]
                    val_sub = tok_sub or (sub_substs[i] if i < len(sub_substs) else False)
                else:
                    flag, val, val_sub = tok, None, tok_sub
                if flag == "--repo":
                    raw_repo = val
                    if not val or has_shell_dynamic_expr(val, val_sub):
                        repo_unverifiable = True
                elif flag == "--hostname":
                    hostname = val
                    if not val or has_shell_dynamic_expr(val, val_sub):
                        repo_unverifiable = True
                elif flag == "--match-head-commit":
                    if not val or has_shell_dynamic_expr(val, val_sub):
                        match_head_unverifiable = True
                    else:
                        match_head_commits.append(val.strip())
                elif flag == "--disable-auto" and (val is None or val.strip().lower() in ("true", "1", "t")):
                    disable_auto = True
                i += 1
                continue
            if len(tok) > 1:
                chars = tok[1:]
                consumed_next = False
                for j, ch in enumerate(chars):
                    rest = chars[j + 1 :]
                    if ch in short_val_chars:
                        if rest:
                            val = rest[1:] if rest.startswith("=") else rest
                            val_sub = tok_sub
                        elif i + 1 < len(sub_args):
                            val = sub_args[i + 1]
                            val_sub = tok_sub or (sub_substs[i + 1] if i + 1 < len(sub_substs) else False)
                            consumed_next = True
                        else:
                            val, val_sub = "", tok_sub
                        if ch == "R":
                            raw_repo = val
                            if not val or has_shell_dynamic_expr(val, val_sub):
                                repo_unverifiable = True
                        break
                i += 2 if consumed_next else 1
                continue
        positionals.append((tok, tok_sub))
        i += 1

    selector = ""
    selector_unverifiable = False
    if positionals:
        selector, sel_sub = positionals[0]
        if has_shell_dynamic_expr(selector, sel_sub) or len(positionals) > 1:
            selector_unverifiable = True

    canonical_sub = "checkout" if subcmd == "co" else subcmd
    return _ParsedPrTargetCmd(
        subcmd=canonical_sub,
        command_label=f"gh pr {canonical_sub}",
        selector=selector.strip(),
        selector_unverifiable=selector_unverifiable,
        raw_repo=raw_repo,
        hostname=hostname,
        repo_unverifiable=repo_unverifiable,
        match_head_commits=tuple(match_head_commits),
        match_head_unverifiable=match_head_unverifiable,
        disable_auto=disable_auto,
    )


def _parse_gh_api_pr_cmd(
    tokens: Sequence[str],
    tok_substs: Sequence[bool],
    *,
    cur_dir: Path,
) -> Optional[_ParsedGhApiPrCmd]:
    cmd_idx, raw_repo, hostname, repo_unverifiable = skip_gh_global_flags(tokens, tok_substs)
    if cmd_idx >= len(tokens) or tokens[cmd_idx] != "api":
        return None
    sub_args = tokens[cmd_idx + 1 :]
    sub_substs = tok_substs[cmd_idx + 1 :]
    if subcommand_requests_help(
        sub_args,
        _GH_API_OTHER_VALUE_FLAGS | {"-X", "--method", "-f", "--raw-field", "-F", "--field", "--input"},
        _GH_API_OTHER_SHORT_VALUE_CHARS | {"X", "f", "F"},
    ):
        return None

    method: Optional[str] = None
    saw_body_arg = False
    has_input_flag = False
    inline_fields: List[Tuple[str, str, bool]] = []
    body_files: List[Tuple[str, bool]] = []
    positionals: List[Tuple[str, bool]] = []

    def _record_field(raw_val: str, is_typed: bool, val_sub: bool) -> None:
        nonlocal saw_body_arg
        saw_body_arg = True
        if "=" in raw_val:
            k, v = raw_val.split("=", 1)
            if is_typed and v.startswith("@"):
                body_files.append((v[1:], val_sub))
                inline_fields.append((k.strip(), v, True))
                return
            inline_fields.append((k.strip(), v, val_sub))
        else:
            inline_fields.append(("", raw_val, val_sub))

    i = 0
    while i < len(sub_args):
        tok = sub_args[i]
        tok_sub = sub_substs[i] if i < len(sub_substs) else False
        if tok == "--":
            for j in range(i + 1, len(sub_args)):
                positionals.append((sub_args[j], sub_substs[j] if j < len(sub_substs) else False))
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
            next_sub = tok_sub or (sub_substs[i + 1] if i + 1 < len(sub_substs) else False)
            _record_field(sub_args[i + 1], tok in ("-F", "--field"), next_sub)
            i += 2
            continue
        val_rf = extract_flag_inline_value(tok, ("--raw-field", "-f"))
        if val_rf is not None:
            _record_field(val_rf, False, tok_sub)
            i += 1
            continue
        val_tf = extract_flag_inline_value(tok, ("--field", "-F"))
        if val_tf is not None:
            _record_field(val_tf, True, tok_sub)
            i += 1
            continue
        if tok == "--input" and i + 1 < len(sub_args):
            saw_body_arg = True
            has_input_flag = True
            next_sub = tok_sub or (sub_substs[i + 1] if i + 1 < len(sub_substs) else False)
            body_files.append((sub_args[i + 1], next_sub))
            i += 2
            continue
        val_in = extract_flag_inline_value(tok, ("--input",))
        if val_in is not None:
            saw_body_arg = True
            has_input_flag = True
            body_files.append((val_in, tok_sub))
            i += 1
            continue
        if tok == "--hostname" and i + 1 < len(sub_args):
            hostname = sub_args[i + 1]
            next_sub = tok_sub or (sub_substs[i + 1] if i + 1 < len(sub_substs) else False)
            if not hostname or has_shell_dynamic_expr(hostname, next_sub):
                repo_unverifiable = True
            i += 2
            continue
        val_h = extract_flag_inline_value(tok, ("--hostname",))
        if val_h is not None:
            hostname = val_h
            if not hostname or has_shell_dynamic_expr(hostname, tok_sub):
                repo_unverifiable = True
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
                        val_sub = tok_sub or (sub_substs[i + 1] if i + 1 < len(sub_substs) else False)
                        consumed_next = True
                    else:
                        val, val_sub = "", tok_sub
                    if ch == "X":
                        method = val.strip().upper()
                    else:
                        _record_field(val, ch == "F", val_sub)
                    break
                if ch in _GH_API_OTHER_SHORT_VALUE_CHARS:
                    if not rest and i + 1 < len(sub_args):
                        consumed_next = True
                    break
            i += 2 if consumed_next else 1
            continue
        positionals.append((tok, tok_sub))
        i += 1

    if not positionals:
        return None
    endpoint, ep_sub = positionals[0]
    ep_clean = endpoint.strip()
    ep_host: Optional[str] = None
    ep_path = ep_clean
    ep_query = ""
    if "://" in ep_clean:
        parsed_u = urlsplit(ep_clean)
        ep_host = (parsed_u.hostname or "").strip().lower() or None
        ep_path = parsed_u.path
        ep_query = parsed_u.query
    elif "?" in ep_clean:
        ep_path, ep_query = ep_clean.split("?", 1)

    decoded_path = unquote(ep_path)
    has_suspicious_encoding = "%25" in ep_path.lower() or "%2f" in ep_path.lower()

    if _GH_API_GRAPHQL_PATH_RE.search(decoded_path):
        texts: List[str] = []
        for _k, v, v_sub in inline_fields:
            if not v.startswith("@") and v_sub:
                return _ParsedGhApiPrCmd(
                    kind="graphql",
                    command_label="gh api graphql",
                    target_slug=None,
                    hostname=hostname or ep_host,
                    pr_number=None,
                    merge_shas=(),
                    merge_sha_unverifiable=True,
                    ignore_repo_visibility=True,
                    detail="cannot statically verify dynamic `$VAR`/`$(...)` GraphQL payload",
                )
            texts.append(v)
        for raw_bf, bf_sub in body_files:
            bf_clean = raw_bf.strip()
            if not bf_clean or bf_clean == "-" or has_shell_dynamic_expr(bf_clean, bf_sub):
                return _ParsedGhApiPrCmd(
                    kind="graphql",
                    command_label="gh api graphql",
                    target_slug=None,
                    hostname=hostname or ep_host,
                    pr_number=None,
                    merge_shas=(),
                    merge_sha_unverifiable=True,
                    ignore_repo_visibility=True,
                    detail="cannot statically verify GraphQL payload from stdin or dynamic file path",
                )
            bf_path = resolve_cmd_dir(cur_dir, bf_clean)
            if not bf_path.is_file():
                return _ParsedGhApiPrCmd(
                    kind="graphql",
                    command_label="gh api graphql",
                    target_slug=None,
                    hostname=hostname or ep_host,
                    pr_number=None,
                    merge_shas=(),
                    merge_sha_unverifiable=True,
                    ignore_repo_visibility=True,
                    detail=f"GraphQL input file `{bf_clean}` does not exist for static PR-guard inspection",
                )
            try:
                texts.append(bf_path.read_text(encoding="utf-8", errors="replace"))
            except OSError as exc:
                return _ParsedGhApiPrCmd(
                    kind="graphql",
                    command_label="gh api graphql",
                    target_slug=None,
                    hostname=hostname or ep_host,
                    pr_number=None,
                    merge_shas=(),
                    merge_sha_unverifiable=True,
                    ignore_repo_visibility=True,
                    detail=f"unable to read GraphQL input file `{bf_clean}` ({exc})",
                )
        if any(_GH_GRAPHQL_PR_RE.search(t) for t in texts):
            return _ParsedGhApiPrCmd(
                kind="graphql",
                command_label="gh api graphql",
                target_slug=None,
                hostname=hostname or ep_host,
                pr_number=None,
                merge_shas=(),
                merge_sha_unverifiable=False,
                ignore_repo_visibility=True,
                detail="Direct GraphQL PR queries/mutations bypass `PublicPrAuthorGuard`; use `gh pr list --author @me`, `gh pr view`, or `gh pr merge --match-head-commit <sha>`.",
            )
        return None

    if _GH_API_SEARCH_ISSUES_PATH_RE.search(decoded_path):
        q_vals: List[str] = list(parse_qs(ep_query).get("q", [])) if ep_query else []
        for k, v, v_sub in inline_fields:
            if k == "q":
                if has_shell_dynamic_expr(v, v_sub):
                    return _ParsedGhApiPrCmd(
                        kind="ambiguous",
                        command_label="gh api search/issues",
                        target_slug=None,
                        hostname=hostname or ep_host,
                        pr_number=None,
                        merge_shas=(),
                        merge_sha_unverifiable=True,
                        ignore_repo_visibility=True,
                        detail="cannot statically verify dynamic `q` parameter in `gh api search/issues`",
                    )
                q_vals.append(v)
        joined_q = " ".join(q_vals)
        if re.search(r"\b(?:is|type):pr\b", joined_q, re.IGNORECASE) or (
            joined_q and not re.search(r"\b(?:is|type):issue\b", joined_q, re.IGNORECASE)
        ):
            return _ParsedGhApiPrCmd(
                kind="list",
                command_label="gh api search/issues",
                target_slug=None,
                hostname=hostname or ep_host,
                pr_number=None,
                merge_shas=(),
                merge_sha_unverifiable=False,
                ignore_repo_visibility=True,
                detail="REST `search/issues` PR query bypasses `PublicPrAuthorGuard`; use `gh pr list --author @me` or `gh search prs --author @me`",
            )
        return None

    if not _GH_API_ANY_PULLS_RE.search(decoded_path):
        return None

    if has_shell_dynamic_expr(ep_clean, ep_sub) or repo_unverifiable or has_suspicious_encoding:
        return _ParsedGhApiPrCmd(
            kind="ambiguous",
            command_label="gh api",
            target_slug=None,
            hostname=hostname or ep_host,
            pr_number=None,
            merge_shas=(),
            merge_sha_unverifiable=True,
            detail="cannot statically verify shell substitution, variable expansion, or encoded slashes in `gh api` PR endpoint",
        )

    m = _GH_API_PULLS_PATH_RE.match(decoded_path)
    if not m:
        return _ParsedGhApiPrCmd(
            kind="ambiguous",
            command_label="gh api",
            target_slug=None,
            hostname=hostname or ep_host,
            pr_number=None,
            merge_shas=(),
            merge_sha_unverifiable=True,
            detail=f"unrecognized or ambiguous PR API endpoint `{ep_clean}`",
        )

    ep_owner, ep_repo, raw_subpath = m.group(1), m.group(2), m.group(3) or ""
    if ep_owner.startswith("{") or ep_repo.startswith("{"):
        spec_host, spec_slug = extract_host_and_slug_from_repo_spec(raw_repo)
        target_slug = spec_slug
        eff_host = hostname or ep_host or spec_host
    else:
        target_slug = normalize_github_repo_slug(f"{ep_owner}/{ep_repo}")
        eff_host = hostname or ep_host

    eff_method = method or ("POST" if saw_body_arg else "GET")
    sub_parts = [p for p in raw_subpath.split("/") if p]
    if not sub_parts:
        if eff_method == "POST":
            return None
        return _ParsedGhApiPrCmd(
            kind="list",
            command_label="gh api .../pulls",
            target_slug=target_slug,
            hostname=eff_host,
            pr_number=None,
            merge_shas=(),
            merge_sha_unverifiable=False,
            detail="REST `/pulls` list endpoint cannot filter by trusted author; use `gh pr list --author @me` instead",
        )

    first_seg = sub_parts[0]
    if not first_seg.isdigit() or int(first_seg) <= 0:
        return _ParsedGhApiPrCmd(
            kind="ambiguous",
            command_label="gh api .../pulls",
            target_slug=target_slug,
            hostname=eff_host,
            pr_number=None,
            merge_shas=(),
            merge_sha_unverifiable=True,
            detail=f"unverified `/pulls/{first_seg}` endpoint cannot prove trusted PR authorship",
        )

    is_merge_path = len(sub_parts) >= 2 and sub_parts[1].lower() == "merge"
    require_sha = is_merge_path and eff_method != "GET"
    merge_shas: List[str] = []
    merge_sha_unverifiable = has_input_flag if require_sha else False
    if require_sha:
        for k, v, v_sub in inline_fields:
            if k == "sha":
                if not v or has_shell_dynamic_expr(v, v_sub):
                    merge_sha_unverifiable = True
                else:
                    merge_shas.append(v.strip())

    return _ParsedGhApiPrCmd(
        kind="merge" if require_sha else "single",
        command_label="gh api .../pulls/<N>/merge" if is_merge_path else "gh api .../pulls/<N>",
        target_slug=target_slug,
        hostname=eff_host,
        pr_number=first_seg,
        merge_shas=tuple(merge_shas),
        merge_sha_unverifiable=merge_sha_unverifiable,
        require_merge_sha=require_sha,
    )


class _PrGuardRunner:
    """Stateful single-command evaluator for `check_public_pr_author_guard`."""

    def __init__(
        self,
        *,
        base_dir: Path,
        source_base_dir: Path,
        cfg: ProjectConfig,
        resolver: VisibilityResolver,
        pr_fetcher: Optional[PrMetadataFetcher],
    ) -> None:
        self.base_dir = base_dir
        self.source_base_dir = source_base_dir
        self.cfg = cfg
        self.resolver = resolver
        self.pr_fetcher = pr_fetcher
        self.configured_source = normalize_github_repo_slug(cfg.github_repo) if cfg.github_repo else None
        self.vis_cache: Dict[Tuple[str, str], str] = {}
        self.pr_cache: Dict[Tuple[str, str, str], Tuple[Optional[Dict[str, Any]], Optional[str]]] = {}
        self.origin_cache: Dict[Path, Optional[str]] = {}
        self.inline_branches: Dict[Path, str] = {}
        self.shell_vars: Dict[str, str] = {}
        self.exported_gh_repo: Optional[str] = None
        self.gh_repo_unset = False

    def get_vis(self, slug: Optional[str], *, hostname: Optional[str] = None) -> str:
        if not slug:
            return "UNKNOWN"
        clean_host = hostname.strip().lower() if isinstance(hostname, str) and hostname.strip() else ""
        if clean_host == "github.com":
            clean_host = ""
        key = (clean_host, slug.lower())
        if key not in self.vis_cache:
            probe = f"{clean_host}/{slug}" if clean_host else slug
            raw_v = self.resolver(probe)
            norm = raw_v.strip().upper() if isinstance(raw_v, str) and raw_v.strip() else ""
            self.vis_cache[key] = norm if norm in ("PUBLIC", "PRIVATE", "INTERNAL") else "UNKNOWN"
        return self.vis_cache[key]

    def is_confirmed_non_public(self, slug: Optional[str], *, hostname: Optional[str] = None) -> bool:
        return self.get_vis(slug, hostname=hostname) in ("PRIVATE", "INTERNAL")

    def get_origin(self, d: Path) -> Optional[str]:
        if d not in self.origin_cache:
            self.origin_cache[d] = resolve_origin_github_repo(d)
        return self.origin_cache[d]

    def resolve_seg_cfg(self, d: Path) -> Tuple[ProjectConfig, bool]:
        if d != self.base_dir and d != self.source_base_dir and d.exists():
            cfg_path = find_config_path(d)
            if cfg_path is not None:
                return load_config(d, config_path=cfg_path), True
        return self.cfg, False

    def effective_cfg_for_target(
        self,
        seg_cfg: ProjectConfig,
        from_other_dir: bool,
        target_slug: Optional[str],
    ) -> ProjectConfig:
        if (
            from_other_dir
            and not seg_cfg.rule0.enforce_public_pr_author_guard
            and self.cfg.rule0.enforce_public_pr_author_guard
        ):
            seg_slug = normalize_github_repo_slug(seg_cfg.github_repo) if seg_cfg.github_repo else None
            if (
                target_slug is None
                or (self.configured_source and target_slug.lower() == self.configured_source.lower())
                or (seg_slug is None or target_slug.lower() != seg_slug.lower())
            ):
                return self.cfg
        return seg_cfg

    def resolve_env_or_fallback_slug(
        self,
        seg_env: Mapping[str, Optional[str]],
        seg_cfg: ProjectConfig,
        from_other_dir: bool,
        d: Path,
    ) -> Tuple[Optional[str], Optional[str]]:
        raw_env_repo: Optional[str]
        if "GH_REPO" in seg_env:
            raw_env_repo = seg_env["GH_REPO"]
        elif "__CLEAR_ENV__" in seg_env:
            raw_env_repo = None
        elif self.exported_gh_repo is not None:
            raw_env_repo = self.exported_gh_repo
        elif not self.gh_repo_unset:
            raw_env_repo = os.environ.get("GH_REPO")
        else:
            raw_env_repo = None
        if raw_env_repo and raw_env_repo.strip():
            env_host, env_slug = extract_host_and_slug_from_repo_spec(raw_env_repo)
            return env_host, (env_slug or raw_env_repo.strip())

        if d != self.base_dir and d != self.source_base_dir:
            other_cfg_slug = (
                normalize_github_repo_slug(seg_cfg.github_repo)
                if (from_other_dir and seg_cfg.github_repo)
                else None
            )
            return None, (other_cfg_slug or self.get_origin(d))

        fallback = (
            (normalize_github_repo_slug(seg_cfg.github_repo) if seg_cfg.github_repo else None)
            or self.configured_source
            or self.get_origin(d)
        )
        return None, fallback

    def fetch_pr(
        self,
        selector: str,
        slug: str,
        *,
        hostname: Optional[str] = None,
        cwd: Path,
    ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        cache_key = (slug.lower(), (hostname or "").lower(), selector)
        if cache_key not in self.pr_cache:
            try:
                if self.pr_fetcher is not None:
                    self.pr_cache[cache_key] = self.pr_fetcher(selector, slug)
                else:
                    self.pr_cache[cache_key] = fetch_github_pr_via_gh(
                        selector, slug, hostname=hostname, cwd=cwd
                    )
            except RuntimeError as exc:
                self.pr_cache[cache_key] = (None, str(exc))
        return self.pr_cache[cache_key]

    def verify_pr_and_merge_sha(
        self,
        *,
        command_label: str,
        selector: str,
        target_slug: Optional[str],
        hostname: Optional[str],
        seg_cfg: ProjectConfig,
        cwd: Path,
        require_merge_sha: bool,
        merge_shas: Sequence[str] = (),
        merge_sha_unverifiable: bool = False,
        sha_flag_label: str = "--match-head-commit <40-hex-sha>",
    ) -> Optional[str]:
        vis = self.get_vis(target_slug, hostname=hostname)
        if vis in ("PRIVATE", "INTERNAL"):
            return None
        repo_label = target_slug or "<unresolvable-repo>"

        provided_sha = ""
        if require_merge_sha:
            if merge_sha_unverifiable:
                return (
                    f"[PublicPrAuthorGuard] Blocked `{command_label}` targeting {vis} repository "
                    f"`{repo_label}`: cannot statically verify {sha_flag_label}; pass a literal "
                    "40-character hex commit SHA matching PR `headRefOid`."
                )
            if len(merge_shas) != 1 or not _HEX_40_SHA_RE.fullmatch(merge_shas[0]):
                return (
                    f"[PublicPrAuthorGuard] Blocked `{command_label}` targeting {vis} repository "
                    f"`{repo_label}`: missing or invalid {sha_flag_label} (must be a single full "
                    "40-character hexadecimal commit SHA to prevent TOCTOU force-push races)."
                )
            provided_sha = merge_shas[0].lower()

        pr_data, fetch_err = self.fetch_pr(selector, target_slug or "", hostname=hostname, cwd=cwd)
        if fetch_err or pr_data is None:
            return (
                f"[PublicPrAuthorGuard] Blocked `{command_label}` targeting {vis} repository "
                f"`{repo_label}`: failed to verify PR metadata fail-closed ({fetch_err or 'no PR metadata returned'})."
            )

        trusted_ok, trust_detail = is_trusted_pr_metadata(
            pr_data,
            repo_slug=target_slug or "",
            trusted_authors=seg_cfg.rule0.trusted_pr_authors,
            require_same_repo=True,
        )
        if not trusted_ok:
            return (
                f"[PublicPrAuthorGuard] Blocked `{command_label}` targeting {vis} repository "
                f"`{repo_label}`: {trust_detail}."
            )

        if require_merge_sha:
            live_sha = extract_pr_head_sha(pr_data)
            if not live_sha:
                return (
                    f"[PublicPrAuthorGuard] Blocked `{command_label}` targeting {vis} repository "
                    f"`{repo_label}`: missing or malformed `headRefOid` in PR metadata; cannot verify "
                    f"{sha_flag_label}."
                )
            if provided_sha != live_sha:
                return (
                    f"[PublicPrAuthorGuard] Blocked `{command_label}` targeting {vis} repository "
                    f"`{repo_label}`: head commit SHA mismatch (`{provided_sha}` != live `headRefOid` "
                    f"`{live_sha}`; possible TOCTOU force-push race)."
                )
        return None

    def handle_git_segment(
        self,
        seg_env: Mapping[str, Optional[str]],
        tokens: Sequence[str],
        tok_substs: Sequence[bool],
        cur_dir: Path,
        from_xargs: bool,
    ) -> Optional[str]:
        seg_dir, subcmd, sub_args = parse_git_prefix(tokens, cur_dir)
        if subcmd is None:
            return None
        if subcmd in ("checkout", "switch"):
            create_flags = ("-b", "-B") if subcmd == "checkout" else ("-c", "-C")
            target_br: Optional[str] = None
            for j, arg in enumerate(sub_args):
                if arg in create_flags and j + 1 < len(sub_args):
                    target_br = sub_args[j + 1]
                    break
            if target_br is None and "--" not in sub_args and not any(a in CHECKOUT_PATHSPEC_FLAGS for a in sub_args):
                target_br = extract_first_positional(sub_args, frozenset())
            if target_br:
                self.inline_branches[seg_dir] = target_br
            return None
        if subcmd not in ("fetch", "pull"):
            return None

        seg_cfg, from_other = self.resolve_seg_cfg(seg_dir)
        if from_xargs:
            eff_cfg = self.effective_cfg_for_target(seg_cfg, from_other, None)
            if eff_cfg.rule0.enforce_public_pr_author_guard:
                return (
                    f"[PublicPrAuthorGuard] Blocked `xargs git {subcmd}`: "
                    "dynamic stdin remotes/refspecs cannot be statically verified against untrusted PR refs."
                )
            return None

        cfg_refspecs, has_unverifiable_cfg = extract_git_global_fetch_configs(tokens, tok_substs)
        prefix_consumed = len(tokens) - len(sub_args)
        parsed_fetch = parse_git_fetch_pull_refs(sub_args, tok_substs[prefix_consumed:], extra_cfg_refspecs=cfg_refspecs)
        if parsed_fetch is None and not has_unverifiable_cfg:
            return None

        target_host: Optional[str] = None
        target_slug: Optional[str] = None
        remote_arg = parsed_fetch.remote_arg if parsed_fetch is not None else None
        remote_sub = parsed_fetch.remote_subst if parsed_fetch is not None else False
        if remote_arg:
            if has_shell_dynamic_expr(remote_arg, remote_sub):
                return (
                    f"[PublicPrAuthorGuard] Blocked `git {subcmd}` PR ref fetch: "
                    "cannot statically verify dynamic remote expression."
                )
            target_host, target_slug = _resolve_git_remote_host_and_slug(seg_dir, remote_arg)
            if not target_slug and remote_arg == "origin":
                target_host, target_slug = self.resolve_env_or_fallback_slug(seg_env, seg_cfg, from_other, seg_dir)
        else:
            target_host, target_slug = self.resolve_env_or_fallback_slug(seg_env, seg_cfg, from_other, seg_dir)

        eff_cfg = self.effective_cfg_for_target(seg_cfg, from_other, target_slug)
        if not eff_cfg.rule0.enforce_public_pr_author_guard:
            return None
        if self.is_confirmed_non_public(target_slug, hostname=target_host):
            return None

        vis = self.get_vis(target_slug, hostname=target_host)
        repo_label = target_slug or "<unresolvable-repo>"
        if has_unverifiable_cfg:
            return (
                f"[PublicPrAuthorGuard] Blocked `git -c ... {subcmd}` on {vis} repository `{repo_label}`: "
                "cannot statically verify dynamic `remote.*.fetch` config override."
            )
        if parsed_fetch is None:
            return (
                f"[PublicPrAuthorGuard] Blocked `git {subcmd}` on {vis} repository `{repo_label}`: "
                "unable to parse PR fetch refspecs."
            )
        if parsed_fetch.has_stdin_flag:
            return (
                f"[PublicPrAuthorGuard] Blocked `git {subcmd} --stdin` on {vis} repository `{repo_label}`: "
                "stdin refspecs cannot be statically verified against untrusted PR refs."
            )
        if parsed_fetch.has_pull_refmap:
            return (
                f"[PublicPrAuthorGuard] Blocked `git {subcmd} --refmap` targeting PR refs on "
                f"{vis} repository `{repo_label}`: wildcard/dynamic PR refmaps bypass PR author verification."
            )

        for raw_refspec, ref_sub in parsed_fetch.pull_refspecs:
            if has_shell_dynamic_expr(raw_refspec, ref_sub):
                return (
                    f"[PublicPrAuthorGuard] Blocked `git {subcmd}` PR refspec `{raw_refspec}` on "
                    f"{vis} repository `{repo_label}`: dynamic/substituted PR refspecs fail closed."
                )
            src_ref = raw_refspec.split(":", 1)[0].lstrip("+").strip()
            m_num = _GIT_PULL_NUM_REF_RE.fullmatch(src_ref)
            if not m_num or int(m_num.group(1)) <= 0:
                return (
                    f"[PublicPrAuthorGuard] Blocked `git {subcmd}` PR refspec `{raw_refspec}` on "
                    f"{vis} repository `{repo_label}`: wildcard or non-numeric PR refspecs fail closed."
                )
            pr_err = self.verify_pr_and_merge_sha(
                command_label=f"git {subcmd} {src_ref}",
                selector=m_num.group(1),
                target_slug=target_slug,
                hostname=target_host,
                seg_cfg=eff_cfg,
                cwd=seg_dir,
                require_merge_sha=False,
            )
            if pr_err:
                return pr_err
        return None

    def handle_gh_pr_list(
        self,
        parsed_list: _ParsedPrListQuery,
        seg_env: Mapping[str, Optional[str]],
        seg_cfg: ProjectConfig,
        from_other: bool,
        cur_dir: Path,
    ) -> Optional[str]:
        if parsed_list.has_unverifiable_repo:
            eff_cfg = self.effective_cfg_for_target(seg_cfg, from_other, None)
            if not eff_cfg.rule0.enforce_public_pr_author_guard:
                return None
            return (
                f"[PublicPrAuthorGuard] Blocked `{parsed_list.command_label}`: "
                "cannot statically verify shell substitution/variable expansion in `--repo`/`-R`/`--hostname`."
            )

        target_specs: List[Tuple[Optional[str], Optional[str]]] = list(parsed_list.target_specs)
        if parsed_list.is_search_prs:
            if not target_specs or parsed_list.has_global_scope_widen:
                target_specs.append((None, None))
        elif not target_specs:
            target_specs.append(self.resolve_env_or_fallback_slug(seg_env, seg_cfg, from_other, cur_dir))

        for target_host, target_slug in target_specs:
            eff_cfg = self.effective_cfg_for_target(seg_cfg, from_other, target_slug)
            if not eff_cfg.rule0.enforce_public_pr_author_guard:
                continue
            if self.is_confirmed_non_public(target_slug, hostname=target_host):
                continue
            vis = self.get_vis(target_slug, hostname=target_host)
            repo_label = target_slug or "<global/unresolvable-repo>"
            owner_hint = target_slug.split("/", 1)[0] if (target_slug and "/" in target_slug) else ""
            fix_hint = f"`--author @me` (or `--author {owner_hint}`)" if owner_hint else "`--author @me`"

            if parsed_list.has_unverifiable_author:
                return (
                    f"[PublicPrAuthorGuard] Blocked `{parsed_list.command_label}` targeting {vis} "
                    f"repository `{repo_label}`: cannot statically verify shell substitution/variable "
                    f"expansion in `--author`/`--app`/`--search`; pass a literal trusted filter such as {fix_hint}."
                )
            if parsed_list.has_search_bool_bypass:
                return (
                    f"[PublicPrAuthorGuard] Blocked `{parsed_list.command_label}` targeting {vis} "
                    f"repository `{repo_label}`: boolean `OR`/`NOT` in search query can bypass author filtering; "
                    f"pass {fix_hint} without `OR`/`NOT`."
                )
            if not parsed_list.author_filters and not parsed_list.app_filters:
                return (
                    f"[PublicPrAuthorGuard] Blocked unfiltered `{parsed_list.command_label}` targeting "
                    f"{vis} repository `{repo_label}`: pass {fix_hint} so untrusted external/fork PRs "
                    "are not pulled into agent context. To allow additional authors, add them to "
                    "`rule0.trusted_pr_authors` in `.agents/rule0.json`."
                )
            trusted = _trusted_pr_author_set(
                target_slug or "", eff_cfg.rule0.trusted_pr_authors, include_me=True
            )
            untrusted_authors = [
                raw for raw in parsed_list.author_filters if _normalize_author_token(raw) not in trusted
            ]
            untrusted_apps = [
                raw for raw in parsed_list.app_filters if not _is_trusted_app_filter(raw, eff_cfg.rule0.trusted_pr_authors)
            ]
            if untrusted_authors or untrusted_apps:
                bad_vals = untrusted_authors + [f"app/{a}" for a in untrusted_apps]
                return (
                    f"[PublicPrAuthorGuard] Blocked `{parsed_list.command_label}` targeting {vis} "
                    f"repository `{repo_label}` with untrusted author filter(s) {bad_vals}: only `@me`, "
                    f"repository owner `{owner_hint or 'OWNER'}`, or `rule0.trusted_pr_authors` are permitted."
                )
        return None

    def handle_gh_pr_target(
        self,
        parsed_target: _ParsedPrTargetCmd,
        seg_env: Mapping[str, Optional[str]],
        seg_cfg: ProjectConfig,
        from_other: bool,
        cur_dir: Path,
    ) -> Optional[str]:
        if parsed_target.repo_unverifiable:
            eff_cfg = self.effective_cfg_for_target(seg_cfg, from_other, None)
            if not eff_cfg.rule0.enforce_public_pr_author_guard:
                return None
            return (
                f"[PublicPrAuthorGuard] Blocked `{parsed_target.command_label}`: "
                "cannot statically verify shell substitution/variable expansion in `--repo`/`-R`/`--hostname`."
            )
        if parsed_target.selector_unverifiable:
            eff_cfg = self.effective_cfg_for_target(seg_cfg, from_other, None)
            if not eff_cfg.rule0.enforce_public_pr_author_guard:
                return None
            return (
                f"[PublicPrAuthorGuard] Blocked `{parsed_target.command_label}`: "
                "cannot statically verify dynamic, substituted, or ambiguous PR selector."
            )

        url_host, url_slug, url_num = extract_host_slug_num_from_pr_url(parsed_target.selector)
        if "://" in parsed_target.selector and url_slug is None:
            eff_cfg = self.effective_cfg_for_target(seg_cfg, from_other, None)
            if not eff_cfg.rule0.enforce_public_pr_author_guard:
                return None
            return (
                f"[PublicPrAuthorGuard] Blocked `{parsed_target.command_label}`: "
                f"unparseable PR URL `{parsed_target.selector}` cannot be verified fail-closed."
            )

        spec_host, spec_slug = extract_host_and_slug_from_repo_spec(parsed_target.raw_repo)
        if url_slug and spec_slug and url_slug.lower() != spec_slug.lower():
            return (
                f"[PublicPrAuthorGuard] Blocked `{parsed_target.command_label}`: conflicting repository "
                f"targets between `--repo {spec_slug}` and PR URL `{url_slug}`."
            )

        if url_slug:
            target_host, target_slug = parsed_target.hostname or url_host, url_slug
        elif spec_slug:
            target_host, target_slug = parsed_target.hostname or spec_host, spec_slug
        else:
            env_host, env_slug = self.resolve_env_or_fallback_slug(seg_env, seg_cfg, from_other, cur_dir)
            target_host, target_slug = parsed_target.hostname or env_host, env_slug

        eff_cfg = self.effective_cfg_for_target(seg_cfg, from_other, target_slug)
        if not eff_cfg.rule0.enforce_public_pr_author_guard:
            return None
        if self.is_confirmed_non_public(target_slug, hostname=target_host):
            return None

        eff_selector = url_num or parsed_target.selector.lstrip("#")
        if not eff_selector:
            if parsed_target.subcmd == "checkout":
                return (
                    f"[PublicPrAuthorGuard] Blocked selector-less `{parsed_target.command_label}` on "
                    f"{self.get_vis(target_slug, hostname=target_host)} repository "
                    f"`{target_slug or '<unresolvable-repo>'}`: interactive PR selection can expose and "
                    "check out untrusted fork PRs; pass an explicit PR number."
                )
            eff_selector = self.inline_branches.get(cur_dir, "")

        require_sha = parsed_target.subcmd == "merge" and not parsed_target.disable_auto
        return self.verify_pr_and_merge_sha(
            command_label=parsed_target.command_label,
            selector=eff_selector,
            target_slug=target_slug,
            hostname=target_host,
            seg_cfg=eff_cfg,
            cwd=cur_dir,
            require_merge_sha=require_sha,
            merge_shas=parsed_target.match_head_commits,
            merge_sha_unverifiable=parsed_target.match_head_unverifiable,
        )

    def handle_gh_api(
        self,
        parsed_api: _ParsedGhApiPrCmd,
        seg_env: Mapping[str, Optional[str]],
        seg_cfg: ProjectConfig,
        from_other: bool,
        cur_dir: Path,
    ) -> Optional[str]:
        if parsed_api.ignore_repo_visibility:
            eff_cfg = self.effective_cfg_for_target(seg_cfg, from_other, None)
            if not eff_cfg.rule0.enforce_public_pr_author_guard:
                return None
            return f"[PublicPrAuthorGuard] Blocked `{parsed_api.command_label}`: {parsed_api.detail}."

        if parsed_api.target_slug:
            target_host, target_slug = parsed_api.hostname, parsed_api.target_slug
        else:
            env_host, env_slug = self.resolve_env_or_fallback_slug(seg_env, seg_cfg, from_other, cur_dir)
            target_host, target_slug = parsed_api.hostname or env_host, env_slug

        eff_cfg = self.effective_cfg_for_target(seg_cfg, from_other, target_slug)
        if not eff_cfg.rule0.enforce_public_pr_author_guard:
            return None
        if self.is_confirmed_non_public(target_slug, hostname=target_host):
            return None

        vis = self.get_vis(target_slug, hostname=target_host)
        repo_label = target_slug or "<unresolvable-repo>"
        if parsed_api.kind in ("list", "graphql", "ambiguous"):
            return (
                f"[PublicPrAuthorGuard] Blocked `{parsed_api.command_label}` targeting {vis} "
                f"repository `{repo_label}`: {parsed_api.detail}."
            )
        return self.verify_pr_and_merge_sha(
            command_label=parsed_api.command_label,
            selector=parsed_api.pr_number or "",
            target_slug=target_slug,
            hostname=target_host,
            seg_cfg=eff_cfg,
            cwd=cur_dir,
            require_merge_sha=parsed_api.require_merge_sha,
            merge_shas=parsed_api.merge_shas,
            merge_sha_unverifiable=parsed_api.merge_sha_unverifiable,
            sha_flag_label="REST `-f sha=<40-hex-sha>`",
        )

    def evaluate(self, cmd_line: str) -> Optional[str]:
        cur_dir = self.base_dir
        for seg_env, tokens, tok_substs, from_xargs, fail_err in iter_unwrapped_segments(cmd_line):
            if fail_err:
                return fail_err
            if not tokens:
                for k, v in seg_env.items():
                    if v is not None:
                        self.shell_vars[k] = v
                        if k == "GH_REPO" and (
                            self.exported_gh_repo is not None
                            or (not self.gh_repo_unset and bool(os.environ.get("GH_REPO")))
                        ):
                            self.exported_gh_repo = v
                continue

            exe = exe_stem(tokens[0])
            if exe == "export":
                for arg in tokens[1:]:
                    if arg == "--" or arg.startswith("-"):
                        continue
                    if "=" in arg:
                        k, v = arg.split("=", 1)
                        self.shell_vars[k] = v
                        if k == "GH_REPO":
                            self.exported_gh_repo = v
                            self.gh_repo_unset = False
                    elif arg == "GH_REPO" and "GH_REPO" in self.shell_vars:
                        self.exported_gh_repo = self.shell_vars["GH_REPO"]
                        self.gh_repo_unset = False
                continue
            if exe == "unset":
                for arg in tokens[1:]:
                    if arg == "GH_REPO":
                        self.shell_vars.pop("GH_REPO", None)
                        self.exported_gh_repo = None
                        self.gh_repo_unset = True
                continue
            next_dir = advance_shell_cwd(tokens, cur_dir)
            if next_dir is not None:
                cur_dir = next_dir
                continue

            if exe == "git":
                err = self.handle_git_segment(seg_env, tokens, tok_substs, cur_dir, from_xargs)
                if err:
                    return err
                continue

            if exe != "gh":
                continue

            seg_cfg, from_other = self.resolve_seg_cfg(cur_dir)
            if from_xargs:
                cmd_idx, _rr, _rh, _ru = skip_gh_global_flags(tokens, tok_substs)
                if cmd_idx < len(tokens) and tokens[cmd_idx] in ("pr", "search", "api"):
                    eff_cfg = self.effective_cfg_for_target(seg_cfg, from_other, None)
                    if eff_cfg.rule0.enforce_public_pr_author_guard:
                        return (
                            f"[PublicPrAuthorGuard] Blocked `xargs gh {tokens[cmd_idx]}`: "
                            "dynamic stdin arguments/flags cannot be statically verified."
                        )
                continue

            parsed_list = _parse_gh_pr_list_or_search(tokens, tok_substs)
            if parsed_list is not None:
                err = self.handle_gh_pr_list(parsed_list, seg_env, seg_cfg, from_other, cur_dir)
                if err:
                    return err
                continue

            parsed_target = _parse_gh_pr_target_cmd(tokens, tok_substs)
            if parsed_target is not None:
                err = self.handle_gh_pr_target(parsed_target, seg_env, seg_cfg, from_other, cur_dir)
                if err:
                    return err
                continue

            parsed_api = _parse_gh_api_pr_cmd(tokens, tok_substs, cur_dir=cur_dir)
            if parsed_api is not None:
                err = self.handle_gh_api(parsed_api, seg_env, seg_cfg, from_other, cur_dir)
                if err:
                    return err

        return None


def check_public_pr_author_guard(
    cmd_line: str,
    worktree_dir: Path,
    *,
    config: Optional[ProjectConfig] = None,
    visibility_resolver: Optional[VisibilityResolver] = None,
    pr_fetcher: Optional[PrMetadataFetcher] = None,
    source_root: Optional[Path] = None,
) -> Optional[str]:
    """Fail-closed ``PreToolUse`` guard protecting PUBLIC/unverifiable repos against untrusted/fork PRs."""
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
    if not cfg.rule0.enforce_public_pr_author_guard:
        return None

    runner = _PrGuardRunner(
        base_dir=base_dir,
        source_base_dir=source_base_dir,
        cfg=cfg,
        resolver=visibility_resolver if visibility_resolver is not None else resolve_gh_repo_visibility,
        pr_fetcher=pr_fetcher,
    )
    return runner.evaluate(cmd_line)
