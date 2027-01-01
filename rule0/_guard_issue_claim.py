"""Opt-in fail-closed pre-push & `PreToolUse` GitHub issue-claim gate (pure stdlib).

Owned by `guard_engine` (`rule0/_guard_*.py`). Depends strictly on `rule0.config` and
sibling `rule0._guard_*` helpers (zero imports from `queue_tracker` or `train_engine`).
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

from rule0._guard_gh_leak import (
    VisibilityResolver,
    advance_shell_cwd,
    exe_stem,
    normalize_github_repo_slug,
    resolve_cmd_dir,
    resolve_origin_github_repo,
    split_shell_commands,
    split_shell_commands_with_env,
)
from rule0._guard_hooks import (
    CHECKOUT_PATHSPEC_FLAGS,
    extract_first_positional,
    parse_git_prefix,
    parse_git_push_args,
    resolve_gh_repo_visibility,
    resolve_git_branch,
    resolve_upstream_default_ref,
)
from rule0.config import ProjectConfig, find_config_path, load_config

IssueFetcher = Callable[[int, str], Tuple[Optional[Dict[str, Any]], Optional[str]]]

ZERO_SHA = "0" * 40
_BLOCKING_CLAIM_LABELS = frozenset({"blocked", "needs-decision"})
_NON_FEATURE_BRANCH_PREFIXES: Tuple[str, ...] = ("integrate/", "batch/", "release/", "dependabot/")

_FENCE_OPEN_RE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})")
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
_NON_ISSUE_GH_MD_LINK_RE = re.compile(
    r"\[[^\]\r\n]*\]\(https?://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/(?!issues/\d+\b)[^)\r\n]*\)",
    re.IGNORECASE,
)
_FOREIGN_GH_ISSUE_MD_LINK_RE = re.compile(
    r"\[[^\]\r\n]*\]\(https?://github\.com/(?P<repo>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/issues/\d+(?:[/?#][^)\r\n]*)?\)",
    re.IGNORECASE,
)

_BRANCH_EXPLICIT_ISSUE_RE = re.compile(r"(?:^|[/\-_])issue[-_/]?(\d+)(?=$|[/\-_])", re.IGNORECASE)
_BRANCH_HASH_ISSUE_RE = re.compile(r"#(\d+)\b")
_BRANCH_LEADING_NUM_RE = re.compile(r"/(\d+)(?:[-_]|$)")
_BRANCH_LEADING_DATE_OR_YEAR_RE = re.compile(r"/20\d{2}(?:[-_](?:\d{2}|q[1-4])(?:[-_]|$))", re.IGNORECASE)
_BRANCH_TRAILING_NUM_RE = re.compile(r"[-_](\d+)$")
_BRANCH_SEMVER_TAIL_RE = re.compile(r"(?:^|[/\-_])v\d+(?:[-_.]\d+){1,2}$|(?:^|[/\-_])\d+[-_.]\d+[-_.]\d+$", re.IGNORECASE)
_BRANCH_DATE_TAIL_RE = re.compile(r"(?:^|[/\-_])20\d{2}[-_]\d{2}[-_]\d{2}$")

_COMMIT_ISSUE_KEYWORD_PREFIX = r"\b(?:refs?|part\s+of|close[sd]?|fix(?:e[sd])?|resolve[sd]?)\s*:?\s*"
_ISSUE_TARGET_NUMERIC_PATTERN = (
    r"(?:"
    r"\[[^\]\r\n]*\]\(https?://github\.com/(?P<md_url_repo>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/issues/(?P<md_url_num>\d+)(?:[/?#][^)\r\n]*)?\)"
    r"|https?://github\.com/(?P<url_repo>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/issues/(?P<url_num>\d+)\b"
    r"|(?P<qual_repo>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)#(?P<qual_num>\d+)\b"
    r"|(?<![A-Za-z0-9_.-/])#(?P<local_num>\d+)\b"
    r")"
)
_COMMIT_ISSUE_RE = re.compile(_COMMIT_ISSUE_KEYWORD_PREFIX + _ISSUE_TARGET_NUMERIC_PATTERN, re.IGNORECASE)

_GH_OFFLINE_PATTERNS: Tuple[str, ...] = (
    "could not resolve host",
    "dial tcp",
    "network is unreachable",
    "connection timed out",
    "connection refused",
    "temporary failure in name resolution",
    "no such host",
    "tls handshake timeout",
    "i/o timeout",
    "error connecting to",
    "failed to connect",
    "offline",
    "not logged into any github hosts",
    "gh auth login",
    "authentication failed",
    "no token",
)
_GH_REPO_NOT_FOUND_PATTERNS: Tuple[str, ...] = (
    "could not resolve to a repository",
    "repository not found",
)
_GH_ISSUE_NOT_FOUND_PATTERNS: Tuple[str, ...] = (
    "could not resolve to an issue",
    "issue not found",
)

_GH_ISSUE_VIEW_JSON_FIELDS = "state,labels,title,url,author"
_GH_ISSUE_OR_PR_URL_RE = re.compile(
    r"^https?://([A-Za-z0-9.-]+)/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/(?:issues|pull)/\d+(?:[/?#].*)?$",
    re.IGNORECASE,
)
_GH_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")
_GH_HOST_SLUG_URL_RE = re.compile(r"^https?://([A-Za-z0-9.-]+)/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(?:[/?#].*)?$", re.IGNORECASE)
_GH_THREE_PART_SLUG_RE = re.compile(r"^([A-Za-z0-9.-]+\.[A-Za-z0-9.-]+)/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)$")

DEFAULT_GH_QUERY_TIMEOUT_S = 8.0


def _non_interactive_env() -> Dict[str, str]:
    env = os.environ.copy()
    env.setdefault("GIT_TERMINAL_PROMPT", "0")
    env.setdefault("GH_PROMPT_DISABLED", "1")
    return env


def _is_non_feature_branch(
    branch: str,
    *,
    default_branch: Optional[str] = None,
    integration_branch: Optional[str] = None,
) -> bool:
    clean = str(branch or "").strip().removeprefix("refs/heads/").strip()
    if not clean or clean in ("HEAD", "@", "(detached)", "main", "master"):
        return True
    if default_branch:
        def_clean = default_branch.strip().removeprefix("origin/").removeprefix("refs/heads/").strip()
        if def_clean and clean == def_clean:
            return True
    if integration_branch:
        int_clean = integration_branch.strip().removeprefix("origin/").removeprefix("refs/heads/").strip()
        if int_clean and clean == int_clean:
            return True
    return clean.startswith(_NON_FEATURE_BRANCH_PREFIXES)


def extract_branch_issue_numbers(branch: str) -> List[int]:
    """Extract referenced GitHub issue numbers from a feature branch name."""
    clean = str(branch or "").strip().removeprefix("refs/heads/").strip()
    if not clean or _is_non_feature_branch(clean):
        return []

    ordered: List[int] = []
    seen: Set[int] = set()

    def _add(raw_num: str) -> None:
        num = int(raw_num)
        if num > 0 and num not in seen:
            seen.add(num)
            ordered.append(num)

    for m in _BRANCH_EXPLICIT_ISSUE_RE.finditer(clean):
        _add(m.group(1))
    for m in _BRANCH_HASH_ISSUE_RE.finditer(clean):
        _add(m.group(1))
    if not _BRANCH_LEADING_DATE_OR_YEAR_RE.search(clean):
        for m in _BRANCH_LEADING_NUM_RE.finditer(clean):
            _add(m.group(1))

    if not _BRANCH_SEMVER_TAIL_RE.search(clean) and not _BRANCH_DATE_TAIL_RE.search(clean):
        tail_m = _BRANCH_TRAILING_NUM_RE.search(clean)
        if tail_m:
            _add(tail_m.group(1))

    return ordered


def _strip_fenced_blocks_linewise(text: str) -> str:
    norm = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    out_lines: List[str] = []
    fence_char: Optional[str] = None
    fence_len = 0
    for line in norm.splitlines():
        if fence_char is None:
            m_open = _FENCE_OPEN_RE.match(line)
            if m_open:
                tok = m_open.group(1)
                fence_char = tok[0]
                fence_len = len(tok)
                continue
            out_lines.append(line)
        else:
            stripped = line.lstrip(" \t")
            if (
                stripped
                and stripped[0] == fence_char
                and len(stripped) - len(stripped.lstrip(fence_char)) >= fence_len
                and not stripped.lstrip(fence_char).strip()
            ):
                fence_char = None
                fence_len = 0
    return "\n".join(out_lines)


def _strip_commit_noise(text: str, *, github_repo: str = "") -> str:
    without_fences = _strip_fenced_blocks_linewise(text)
    without_comments = _HTML_COMMENT_RE.sub("", without_fences)
    without_inline = _INLINE_CODE_RE.sub("", without_comments)
    without_non_issue_links = _NON_ISSUE_GH_MD_LINK_RE.sub("", without_inline)
    clean_repo = str(github_repo or "").strip().lower()
    if clean_repo:
        def _drop_foreign_issue_link(match: re.Match[str]) -> str:
            ref_repo = (match.group("repo") or "").strip().lower()
            return "" if ref_repo != clean_repo else match.group(0)

        return _FOREIGN_GH_ISSUE_MD_LINK_RE.sub(_drop_foreign_issue_link, without_non_issue_links)
    return without_non_issue_links


def extract_commit_issue_numbers(text: str, *, github_repo: str = "") -> List[int]:
    """Extract issue numbers from `Refs|Part of|Closes|Fixes|Resolves #<N>` commit text."""
    stripped = _strip_commit_noise(text, github_repo=github_repo)
    clean_repo = str(github_repo or "").strip().lower()
    ordered: List[int] = []
    seen: Set[int] = set()
    for match in _COMMIT_ISSUE_RE.finditer(stripped):
        md_url_num = match.group("md_url_num")
        url_num = match.group("url_num")
        qual_num = match.group("qual_num")
        local_num = match.group("local_num")
        candidate: Optional[int] = None
        if md_url_num is not None:
            ref_repo = (match.group("md_url_repo") or "").strip().lower()
            if not clean_repo or ref_repo == clean_repo:
                candidate = int(md_url_num)
        elif url_num is not None:
            ref_repo = (match.group("url_repo") or "").strip().lower()
            if not clean_repo or ref_repo == clean_repo:
                candidate = int(url_num)
        elif qual_num is not None:
            ref_repo = (match.group("qual_repo") or "").strip().lower()
            if not clean_repo or ref_repo == clean_repo:
                candidate = int(qual_num)
        elif local_num is not None:
            candidate = int(local_num)
        if candidate is not None and candidate > 0 and candidate not in seen:
            seen.add(candidate)
            ordered.append(candidate)
    return ordered


def _run_git_ro(repo_root: Path, args: Sequence[str], *, timeout: float = 10.0) -> Optional[subprocess.CompletedProcess[str]]:
    if not repo_root.exists():
        return None
    try:
        return subprocess.run(
            ["git", "-C", str(repo_root), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=timeout,
            env=_non_interactive_env(),
        )
    except (OSError, subprocess.SubprocessError):
        return None


def _collect_local_base_exclusions(
    repo_root: Path,
    *,
    clean_ref: str,
    default_branch: Optional[str] = None,
    integration_branch: Optional[str] = None,
) -> List[str]:
    """Return verified existing base refs (default / integration) distinct from ``clean_ref``."""
    candidates: List[str] = []
    if integration_branch:
        ib = integration_branch.strip().removeprefix("origin/").removeprefix("refs/heads/").strip()
        if ib:
            candidates.append(f"origin/{ib}")
            candidates.append(ib)
    up_default = resolve_upstream_default_ref(repo_root, default_branch=default_branch)
    if up_default:
        candidates.append(up_default)
        candidates.append(up_default.removeprefix("origin/"))
    for fb in ("main", "master"):
        if fb not in candidates:
            candidates.append(fb)

    ref_chk = _run_git_ro(repo_root, ["rev-parse", "--verify", f"{clean_ref}^{{commit}}"], timeout=5.0)
    ref_sha = ref_chk.stdout.strip() if (ref_chk is not None and ref_chk.returncode == 0) else ""

    verified: List[str] = []
    seen: Set[str] = set()
    for cand in candidates:
        if not cand or cand in seen or cand == clean_ref:
            continue
        chk = _run_git_ro(repo_root, ["rev-parse", "--verify", f"{cand}^{{commit}}"], timeout=5.0)
        if chk is not None and chk.returncode == 0:
            cand_sha = chk.stdout.strip()
            if ref_sha and cand_sha == ref_sha:
                continue
            seen.add(cand)
            verified.append(cand)
    return verified


def collect_unpushed_commit_messages(
    repo_root: Path,
    *,
    ref: str = "HEAD",
    remote_sha: Optional[str] = None,
    default_branch: Optional[str] = None,
    integration_branch: Optional[str] = None,
) -> List[str]:
    """Return unpushed commit messages reachable from ``ref``, excluding already-merged remote/base commits."""
    clean_ref = str(ref or "HEAD").strip() or "HEAD"
    if clean_ref == "@":
        clean_ref = "HEAD"
    log_args: Optional[List[str]] = None

    rem_refs = _run_git_ro(repo_root, ["for-each-ref", "--format=%(refname)", "refs/remotes"], timeout=5.0)
    has_remotes = rem_refs is not None and rem_refs.returncode == 0 and bool(rem_refs.stdout.strip())

    clean_remote = str(remote_sha or "").strip()
    if clean_remote and clean_remote != ZERO_SHA:
        chk_rem = _run_git_ro(repo_root, ["rev-parse", "--verify", f"{clean_remote}^{{commit}}"], timeout=5.0)
        if chk_rem is not None and chk_rem.returncode == 0:
            if has_remotes:
                log_args = ["log", "--format=%B%x1e", clean_ref, "--not", clean_remote, "--remotes"]
            else:
                base_excls = _collect_local_base_exclusions(
                    repo_root,
                    clean_ref=clean_ref,
                    default_branch=default_branch,
                    integration_branch=integration_branch,
                )
                log_args = ["log", "--format=%B%x1e", clean_ref, "--not", clean_remote, *base_excls]

    if log_args is None and clean_ref == "HEAD":
        up = _run_git_ro(repo_root, ["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"], timeout=5.0)
        if up is not None and up.returncode == 0 and up.stdout.strip():
            up_ref = up.stdout.strip()
            if has_remotes:
                log_args = ["log", "--format=%B%x1e", "HEAD", "--not", up_ref, "--remotes"]
            else:
                base_excls = _collect_local_base_exclusions(
                    repo_root,
                    clean_ref="HEAD",
                    default_branch=default_branch,
                    integration_branch=integration_branch,
                )
                log_args = ["log", "--format=%B%x1e", "HEAD", "--not", up_ref, *base_excls]

    if log_args is None and has_remotes:
        log_args = ["log", "--format=%B%x1e", clean_ref, "--not", "--remotes"]

    if log_args is None:
        base_excls = _collect_local_base_exclusions(
            repo_root,
            clean_ref=clean_ref,
            default_branch=default_branch,
            integration_branch=integration_branch,
        )
        if base_excls:
            log_args = ["log", "--format=%B%x1e", f"{base_excls[0]}..{clean_ref}"]

    if log_args is None:
        return []

    proc = _run_git_ro(repo_root, log_args, timeout=15.0)
    if proc is None or proc.returncode != 0 or not proc.stdout:
        return []
    return [chunk.strip() for chunk in proc.stdout.split("\x1e") if chunk.strip()]


def _extract_host_and_slug_from_issue_url(url: Any) -> Tuple[Optional[str], Optional[str]]:
    if not isinstance(url, str):
        return None, None
    match = _GH_ISSUE_OR_PR_URL_RE.match(url.strip())
    if not match:
        return None, None
    host = match.group(1).strip().lower()
    slug = normalize_github_repo_slug(match.group(2))
    if not slug or not _GH_HOSTNAME_RE.match(host):
        return None, None
    return host, slug


def _extract_repo_slug_from_issue_url(url: Any) -> Optional[str]:
    _host, slug = _extract_host_and_slug_from_issue_url(url)
    return slug


def _extract_host_and_slug_from_repo_spec(repo_spec: Any) -> Tuple[Optional[str], Optional[str]]:
    if not isinstance(repo_spec, str):
        return None, None
    clean = repo_spec.strip()
    if not clean:
        return None, None
    m_url = _GH_HOST_SLUG_URL_RE.match(clean)
    if m_url:
        host = m_url.group(1).strip().lower()
        slug = normalize_github_repo_slug(m_url.group(2))
        if slug and _GH_HOSTNAME_RE.match(host):
            return host, slug
    m_three = _GH_THREE_PART_SLUG_RE.match(clean)
    if m_three:
        host = m_three.group(1).strip().lower()
        slug = normalize_github_repo_slug(m_three.group(2))
        if slug and _GH_HOSTNAME_RE.match(host):
            return host, slug
    return None, normalize_github_repo_slug(clean)


def _normalize_github_issue_payload(payload: Mapping[str, Any]) -> Dict[str, Any]:
    """Normalize GitHub GraphQL (`gh issue view`) and REST (`gh api`) issue payloads."""
    out: Dict[str, Any] = dict(payload)
    if out.get("author") is None and "user" in out:
        out["author"] = out["user"]
    raw_assoc = out.get("authorAssociation")
    if (not isinstance(raw_assoc, str) or not raw_assoc.strip()) and "author_association" in out:
        out["authorAssociation"] = out["author_association"]
    if "html_url" in out and _extract_repo_slug_from_issue_url(out.get("url")) is None:
        out["url"] = out["html_url"]
    return out


def _fetch_issue_author_association_via_gh_api(
    issue_number: int,
    repo_slug: str,
    *,
    hostname: Optional[str] = None,
    timeout_s: float = DEFAULT_GH_QUERY_TIMEOUT_S,
    cwd: Optional[str] = None,
) -> Optional[str]:
    """Best-effort read-only REST lookup for `author_association` (absent from `gh issue view --json`)."""
    if isinstance(issue_number, bool) or not isinstance(issue_number, int) or issue_number <= 0:
        return None
    norm_slug = normalize_github_repo_slug(repo_slug)
    if not norm_slug:
        return None
    cmd = ["gh", "api"]
    clean_host = hostname.strip().lower() if isinstance(hostname, str) and hostname.strip() else ""
    if clean_host and clean_host != "github.com":
        if not _GH_HOSTNAME_RE.match(clean_host):
            return None
        cmd.extend(["--hostname", clean_host])
    cmd.append(f"repos/{norm_slug}/issues/{issue_number}")
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=timeout_s,
            env=_non_interactive_env(),
        )
    except (subprocess.TimeoutExpired, OSError):
        return None
    if proc.returncode != 0 or not proc.stdout:
        return None
    try:
        api_payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"[IssueClaimGate] Malformed JSON from `gh api repos/{norm_slug}/issues/{issue_number}`: {exc}"
        ) from exc
    if not isinstance(api_payload, dict):
        raise RuntimeError(
            f"[IssueClaimGate] Unexpected non-object JSON from `gh api repos/{norm_slug}/issues/{issue_number}`."
        )
    raw_assoc = api_payload.get("author_association")
    if not isinstance(raw_assoc, str) or not raw_assoc.strip():
        raw_assoc = api_payload.get("authorAssociation")
    return raw_assoc.strip() if isinstance(raw_assoc, str) and raw_assoc.strip() else None


def fetch_github_issue_via_gh(
    issue_number: int,
    repo_slug: str = "",
    *,
    timeout_s: float = DEFAULT_GH_QUERY_TIMEOUT_S,
    cwd: Optional[Path] = None,
    include_author_association: bool = True,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Query issue state and labels via `gh issue view`, degrading to an explicit warning offline."""
    if shutil.which("gh") is None:
        return (
            None,
            f"[IssueClaimGate] `gh` CLI is not available; skipping online issue claim verification "
            f"for #{issue_number} (air-gapped/offline host).",
        )
    cmd = ["gh", "issue", "view", str(issue_number), "--json", _GH_ISSUE_VIEW_JSON_FIELDS]
    clean_slug = str(repo_slug or "").strip()
    if clean_slug:
        cmd.extend(["-R", clean_slug])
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
        return (
            None,
            f"[IssueClaimGate] Timed out querying GitHub via `gh` for #{issue_number} after "
            f"{timeout_s:.0f}s (offline/air-gapped host); skipping online claim verification.",
        )
    except OSError as exc:
        return (
            None,
            f"[IssueClaimGate] Unable to invoke `gh` for #{issue_number} ({exc}); "
            "skipping online claim verification.",
        )

    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        lower = detail.lower()
        if any(pat in lower for pat in _GH_OFFLINE_PATTERNS):
            return (
                None,
                f"[IssueClaimGate] GitHub unreachable or `gh` unauthenticated while checking "
                f"#{issue_number} ({detail or 'offline'}); skipping online claim verification.",
            )
        if any(pat in lower for pat in _GH_REPO_NOT_FOUND_PATTERNS):
            raise RuntimeError(
                f"[IssueClaimGate] `gh issue view {issue_number}` failed (repository inaccessible/not found): {detail}"
            )
        if any(pat in lower for pat in _GH_ISSUE_NOT_FOUND_PATTERNS):
            return None, None
        raise RuntimeError(f"[IssueClaimGate] `gh issue view {issue_number}` failed: {detail or proc.returncode}")

    try:
        raw_payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"[IssueClaimGate] Malformed JSON from `gh issue view {issue_number}`: {exc}") from exc
    if not isinstance(raw_payload, dict):
        raise RuntimeError(
            f"[IssueClaimGate] Unexpected non-object JSON from `gh issue view {issue_number}`."
        )
    payload = _normalize_github_issue_payload(raw_payload)
    if (
        include_author_association
        and str(payload.get("state") or "").strip().lower() == "open"
        and not (isinstance(payload.get("authorAssociation"), str) and payload["authorAssociation"].strip())
    ):
        spec_host, spec_slug = _extract_host_and_slug_from_repo_spec(clean_slug)
        url_host, url_slug = _extract_host_and_slug_from_issue_url(payload.get("url"))
        resolved_host = spec_host or url_host
        resolved_slug = (
            spec_slug
            or url_slug
            or (resolve_origin_github_repo(Path(run_cwd)) if run_cwd else None)
        )
        if resolved_slug:
            assoc = _fetch_issue_author_association_via_gh_api(
                issue_number,
                resolved_slug,
                hostname=resolved_host,
                timeout_s=timeout_s,
                cwd=run_cwd,
            )
            if assoc:
                payload["authorAssociation"] = assoc
    return payload, None


def _extract_label_names(issue_data: Mapping[str, Any]) -> Set[str]:
    names: Set[str] = set()
    for item in issue_data.get("labels") or ():
        if isinstance(item, Mapping):
            name = str(item.get("name") or "").strip()
            if name:
                names.add(name)
        elif isinstance(item, str) and item.strip():
            names.add(item.strip())
    return names


def _normalize_author_token(raw: str) -> str:
    cleaned = str(raw or "").strip().strip("'\"")
    if not cleaned:
        return ""
    lowered = cleaned.lower()
    if lowered == "@me":
        return "@me"
    return lowered.lstrip("@")


def _trusted_author_set(repo_slug: str, trusted_authors: Sequence[str] = (), *, include_me: bool = True) -> Set[str]:
    allowed: Set[str] = {"@me"} if include_me else set()
    norm_slug = normalize_github_repo_slug(repo_slug) if repo_slug else None
    if norm_slug and "/" in norm_slug:
        owner = norm_slug.split("/", 1)[0].strip().lower()
        if owner:
            allowed.add(owner)
    for raw in trusted_authors:
        norm = _normalize_author_token(raw)
        if norm:
            allowed.add(norm)
    return allowed


def is_trusted_issue_author(
    issue_data: Mapping[str, Any],
    *,
    repo_slug: str = "",
    trusted_authors: Sequence[str] = (),
) -> Tuple[bool, str]:
    """Return ``(is_trusted, author_label)`` for a GitHub issue payload.

    Trusts ``authorAssociation`` / ``author_association == "OWNER"`` or an
    ``author.login`` / ``user.login`` matching the repository owner or
    ``trusted_authors``.
    """
    raw_assoc = issue_data.get("authorAssociation")
    if not isinstance(raw_assoc, str) or not raw_assoc.strip():
        raw_assoc = issue_data.get("author_association")
    assoc = str(raw_assoc).strip().upper() if isinstance(raw_assoc, str) else ""
    raw_author = issue_data.get("author")
    if raw_author is None:
        raw_author = issue_data.get("user")
    login = ""
    if isinstance(raw_author, Mapping):
        raw_login = raw_author.get("login")
        if isinstance(raw_login, str):
            login = raw_login.strip()
    elif isinstance(raw_author, str):
        login = raw_author.strip()

    norm_login = _normalize_author_token(login)
    allowed = _trusted_author_set(repo_slug, trusted_authors, include_me=False)
    if assoc == "OWNER" or (norm_login and norm_login in allowed):
        return True, (login or assoc or "OWNER")
    return False, (login or assoc or "unknown")


def audit_push_issue_claims(
    repo_root: Path,
    *,
    config: Optional[ProjectConfig] = None,
    branch_override: Optional[str] = None,
    extra_branches: Sequence[str] = (),
    ref_override: Optional[str] = None,
    remote_sha: Optional[str] = None,
    issue_fetcher: Optional[IssueFetcher] = None,
    visibility_resolver: Optional[VisibilityResolver] = None,
) -> Tuple[List[str], List[str]]:
    """Verify referenced open issues on the feature branch / unpushed commits are claimed.

    Returns ``(violations, warnings)``. No-op (`([], [])`) when
    ``queue.enforce_issue_claim_on_push`` is ``False``.
    """
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    if not cfg.queue.enforce_issue_claim_on_push:
        return [], []

    eff_branch = (
        str(branch_override).strip()
        if branch_override is not None and str(branch_override).strip()
        else resolve_git_branch(root)
    )
    candidate_branches: List[str] = []
    for raw_br in (eff_branch, *extra_branches):
        clean_br = str(raw_br or "").strip().removeprefix("refs/heads/").strip()
        if clean_br and clean_br not in candidate_branches:
            candidate_branches.append(clean_br)

    feature_branches = [
        br
        for br in candidate_branches
        if not _is_non_feature_branch(
            br,
            default_branch=cfg.worktree.default_branch,
            integration_branch=cfg.queue.integration_branch,
        )
    ]
    if not feature_branches:
        return [], []

    if cfg.queue.tracker_backend != "github":
        return (
            [],
            [
                f"[IssueClaimGate] queue.enforce_issue_claim_on_push uses `gh` for GitHub Issues; "
                f"skipping online check for tracker_backend={cfg.queue.tracker_backend!r}."
            ],
        )

    configured_slug = normalize_github_repo_slug(cfg.github_repo) if cfg.github_repo else None
    repo_slug = configured_slug or resolve_origin_github_repo(root) or ""

    referenced: List[int] = []
    seen: Set[int] = set()
    for br in feature_branches:
        for num in extract_branch_issue_numbers(br):
            if num not in seen:
                seen.add(num)
                referenced.append(num)

    messages = collect_unpushed_commit_messages(
        root,
        ref=ref_override or "HEAD",
        remote_sha=remote_sha,
        default_branch=cfg.worktree.default_branch,
        integration_branch=cfg.queue.integration_branch,
    )
    for msg in messages:
        for num in extract_commit_issue_numbers(msg, github_repo=repo_slug):
            if num not in seen:
                seen.add(num)
                referenced.append(num)

    if not referenced:
        return [], []

    display_branch = feature_branches[0]
    violations: List[str] = []
    warnings: List[str] = []

    for num in referenced:
        try:
            if issue_fetcher is not None:
                issue_data, offline_warn = issue_fetcher(num, repo_slug)
            else:
                issue_data, offline_warn = fetch_github_issue_via_gh(
                    num,
                    repo_slug,
                    cwd=root,
                    include_author_association=cfg.rule0.enforce_public_issue_author_guard,
                )
        except RuntimeError as exc:
            violations.append(str(exc))
            continue
        if offline_warn:
            warnings.append(offline_warn)
            break
        if issue_data is None:
            continue
        state = str(issue_data.get("state") or "open").strip().lower()
        if state != "open":
            continue
        if cfg.rule0.enforce_public_issue_author_guard and any(
            key in issue_data for key in ("author", "user", "authorAssociation", "author_association")
        ):
            issue_repo_slug = (
                repo_slug
                or _extract_repo_slug_from_issue_url(issue_data.get("url"))
                or _extract_repo_slug_from_issue_url(issue_data.get("html_url"))
                or ""
            )
            trusted_ok, author_label = is_trusted_issue_author(
                issue_data,
                repo_slug=issue_repo_slug,
                trusted_authors=cfg.rule0.trusted_issue_authors,
            )
            if not trusted_ok:
                vis_fn = visibility_resolver if visibility_resolver is not None else resolve_gh_repo_visibility
                raw_vis = vis_fn(issue_repo_slug) if issue_repo_slug else None
                norm_vis = raw_vis.strip().upper() if isinstance(raw_vis, str) and raw_vis.strip() else ""
                if norm_vis == "PUBLIC":
                    owner_hint = issue_repo_slug.split("/", 1)[0] if "/" in issue_repo_slug else "the repository owner"
                    violations.append(
                        f"[PublicIssueAuthorGuard] Referenced open issue #{num} was authored by untrusted "
                        f"account `{author_label}` (expected repository owner `{owner_hint}` or an entry in "
                        f"`rule0.trusted_issue_authors`). Refusing to push work for an external public-repo issue."
                    )
                    continue
        labels = _extract_label_names(issue_data)
        blocking_hits = sorted(labels & _BLOCKING_CLAIM_LABELS)
        if blocking_hits:
            violations.append(
                f"[IssueClaimGate] Referenced open issue #{num} carries blocking label(s) {blocking_hits}. "
                f"Resolve the blocker/decision before pushing, then run `poweruser queue claim {num}`."
            )
            continue
        has_active_claim = any(lbl.startswith("in-progress:") or lbl.startswith("pr-open:") for lbl in labels)
        if not has_active_claim:
            violations.append(
                f"[IssueClaimGate] Referenced open issue #{num} is missing an active claim label "
                f"(`in-progress:*` or `pr-open:*`). Run `poweruser queue claim {num} --branch {display_branch} --env local` "
                f"(or `poweruser queue claim {num} --create-worktree`) before pushing."
            )

    return violations, warnings


def parse_pre_push_stdin(raw_stdin: str) -> List[Tuple[str, str, str, str]]:
    """Parse Git `pre-push` hook stdin lines: `<local_ref> <local_sha> <remote_ref> <remote_sha>`."""
    entries: List[Tuple[str, str, str, str]] = []
    for raw_line in str(raw_stdin or "").splitlines():
        parts = raw_line.strip().split()
        if len(parts) >= 4:
            entries.append((parts[0], parts[1], parts[2], parts[3]))
    return entries


def audit_pre_push_stdin(
    repo_root: Path,
    raw_stdin: str,
    *,
    config: Optional[ProjectConfig] = None,
    issue_fetcher: Optional[IssueFetcher] = None,
) -> Tuple[List[str], List[str]]:
    """Audit pushed refs piped by Git's `pre-push` hook on `stdin`."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    if not cfg.queue.enforce_issue_claim_on_push:
        return [], []

    entries = parse_pre_push_stdin(raw_stdin)
    if not entries:
        if str(raw_stdin or "").strip():
            return [], []
        return audit_push_issue_claims(root, config=cfg, issue_fetcher=issue_fetcher)

    all_violations: List[str] = []
    all_warnings: List[str] = []
    seen_violations: Set[str] = set()
    seen_warnings: Set[str] = set()

    for local_ref, local_sha, remote_ref, remote_sha in entries:
        # Skip branch deletions and tag pushes
        if local_sha == ZERO_SHA or local_ref == "(delete)":
            continue
        if local_ref.startswith("refs/tags/") or remote_ref.startswith("refs/tags/"):
            continue
        local_br = local_ref.removeprefix("refs/heads/").strip()
        remote_br = remote_ref.removeprefix("refs/heads/").strip()
        extra = (remote_br,) if remote_br and remote_br != local_br else ()
        violations, warns = audit_push_issue_claims(
            root,
            config=cfg,
            branch_override=local_br,
            extra_branches=extra,
            ref_override=local_sha,
            remote_sha=remote_sha,
            issue_fetcher=issue_fetcher,
        )
        for v in violations:
            if v not in seen_violations:
                seen_violations.add(v)
                all_violations.append(v)
        for w in warns:
            if w not in seen_warnings:
                seen_warnings.add(w)
                all_warnings.append(w)

    return all_violations, all_warnings


def _list_local_branches(repo_root: Path) -> List[str]:
    proc = _run_git_ro(repo_root, ["for-each-ref", "--format=%(refname:short)", "refs/heads"], timeout=5.0)
    if proc is None or proc.returncode != 0 or not proc.stdout:
        return []
    return [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]


def _extract_pushed_branch_targets(
    sub_args: Sequence[str],
    eff_br: str,
    repo_root: Path,
) -> List[Tuple[str, Tuple[str, ...], str]]:
    """Return `(primary_branch, extra_branches, git_ref)` tuples being pushed, skipping tags/deletes."""
    refspecs, flags = parse_git_push_args(sub_args)
    if flags.get("delete"):
        return []
    if flags.get("all") or flags.get("branches") or flags.get("mirror"):
        branches = _list_local_branches(repo_root)
        if branches:
            return [(br, (), br) for br in branches]
        return [(eff_br, (), "HEAD")] if eff_br else []
    if not refspecs:
        if flags.get("tags"):
            return []
        return [(eff_br, (), "HEAD")] if eff_br else []

    targets: List[Tuple[str, Tuple[str, ...], str]] = []
    for raw_spec in refspecs:
        spec = raw_spec.lstrip("+").strip()
        if not spec:
            continue
        if ":" in spec:
            src_ref, dst_ref = spec.split(":", 1)
            src_clean = src_ref.strip()
            dst_clean = dst_ref.strip()
            if not src_clean or dst_clean.startswith("refs/tags/") or src_clean.startswith("refs/tags/"):
                continue
            dst_br = dst_clean.removeprefix("refs/heads/").strip()
            if src_clean in ("HEAD", "@"):
                primary_br = eff_br or dst_br
                extra = (dst_br,) if dst_br and dst_br != primary_br else ()
                if primary_br:
                    targets.append((primary_br, extra, "HEAD"))
            else:
                src_br = src_clean.removeprefix("refs/heads/").strip()
                extra = (dst_br,) if dst_br and dst_br != src_br else ()
                targets.append((src_br, extra, src_clean))
        else:
            if spec.startswith("refs/tags/"):
                continue
            ref_clean = spec.removeprefix("refs/heads/").strip()
            if ref_clean in ("HEAD", "@"):
                if eff_br:
                    targets.append((eff_br, (), "HEAD"))
            else:
                targets.append((ref_clean, (), spec))
    return targets


def check_issue_claim_command_guard(
    cmd_line: str,
    worktree_dir: Path,
    *,
    config: Optional[ProjectConfig] = None,
    issue_fetcher: Optional[IssueFetcher] = None,
) -> Tuple[Optional[str], List[str]]:
    """`PreToolUse` guard enforcing `queue.enforce_issue_claim_on_push` on `git push` commands."""
    base_dir = Path(os.path.abspath(str(worktree_dir)))
    if base_dir.exists():
        base_dir = base_dir.resolve()
    inline_branches: Dict[Path, str] = {}
    warnings: List[str] = []

    cur_dir = base_dir
    for tokens in split_shell_commands(cmd_line):
        next_dir = advance_shell_cwd(tokens, cur_dir)
        if next_dir is not None:
            cur_dir = next_dir
            continue
        if exe_stem(tokens[0]) != "git":
            continue
        seg_dir, subcmd, sub_args = parse_git_prefix(tokens, cur_dir)
        if subcmd is None:
            continue
        if subcmd == "worktree" and sub_args and sub_args[0] == "add":
            wt_args = sub_args[1:]
            wt_branch: Optional[str] = None
            for j, arg in enumerate(wt_args):
                if arg in ("-b", "-B") and j + 1 < len(wt_args):
                    wt_branch = wt_args[j + 1]
                    break
            wt_pos = extract_first_positional(wt_args, frozenset({"-b", "-B"}))
            if wt_branch and wt_pos:
                wt_dir = resolve_cmd_dir(seg_dir, wt_pos)
                inline_branches[wt_dir] = wt_branch
            continue
        if subcmd in ("checkout", "switch"):
            create_flags = ("-b", "-B") if subcmd == "checkout" else ("-c", "-C")
            target_br: Optional[str] = None
            for j, arg in enumerate(sub_args):
                if arg in create_flags and j + 1 < len(sub_args):
                    target_br = sub_args[j + 1]
                    break
            if target_br is None:
                if "--" in sub_args or any(a in CHECKOUT_PATHSPEC_FLAGS for a in sub_args):
                    continue
                target_br = extract_first_positional(sub_args, frozenset())
            if target_br:
                inline_branches[seg_dir] = target_br
            continue
        if subcmd != "push":
            continue

        seg_cfg: Optional[ProjectConfig] = None
        if seg_dir == base_dir and config is not None:
            seg_cfg = config
        elif seg_dir.exists():
            cfg_path = find_config_path(seg_dir)
            seg_cfg = load_config(seg_dir, config_path=cfg_path) if cfg_path is not None else config
        if seg_cfg is None:
            seg_cfg = config if config is not None else load_config(base_dir)
        if not seg_cfg.queue.enforce_issue_claim_on_push:
            continue

        eff_br = inline_branches.get(seg_dir) or resolve_git_branch(seg_dir)
        targets = _extract_pushed_branch_targets(sub_args, eff_br, seg_dir)
        for br_name, extra_brs, git_ref in targets:
            violations, warns = audit_push_issue_claims(
                seg_dir,
                config=seg_cfg,
                branch_override=br_name,
                extra_branches=extra_brs,
                ref_override=git_ref,
                issue_fetcher=issue_fetcher,
            )
            warnings.extend(warns)
            if violations:
                return "\n".join(violations), warnings

    return None, warnings


_GH_ISSUE_LIST_VALUE_FLAGS = frozenset(
    {
        "-a",
        "--assignee",
        "-A",
        "--author",
        "--app",
        "-l",
        "--label",
        "-L",
        "--limit",
        "--mention",
        "-m",
        "--milestone",
        "-S",
        "--search",
        "-s",
        "--state",
        "--json",
        "-q",
        "--jq",
        "-t",
        "--template",
        "-R",
        "--repo",
    }
)
_GH_SEARCH_ISSUES_VALUE_FLAGS = frozenset(
    {
        "--assignee",
        "--author",
        "--app",
        "--closed",
        "--commenter",
        "--comments",
        "--created",
        "--interactions",
        "--involves",
        "--json",
        "-q",
        "--jq",
        "--label",
        "-L",
        "--limit",
        "--match",
        "--mentions",
        "--milestone",
        "--order",
        "--owner",
        "--reactions",
        "-R",
        "--repo",
        "--sort",
        "--state",
        "-t",
        "--template",
        "--updated",
        "--visibility",
    }
)
_SEARCH_AUTHOR_QUAL_RE = re.compile(r'(?<![-\w])author:("[^"]*"|\'[^\']*\'|\S+)', re.IGNORECASE)
_SEARCH_REPO_QUAL_RE = re.compile(r'(?<![-\w])repo:("[^"]*"|\'[^\']*\'|\S+)', re.IGNORECASE)


@dataclass(frozen=True)
class _ParsedGhIssueQuery:
    command_label: str
    target_slugs: Tuple[str, ...]
    author_filters: Tuple[str, ...]
    has_unverifiable_author: bool


def _extract_search_qualifiers(query: str, pattern: re.Pattern[str]) -> List[str]:
    values: List[str] = []
    for match in pattern.finditer(str(query or "")):
        val = match.group(1).strip().strip("'\"")
        if val:
            values.append(val)
    return values


def _parse_gh_issue_query_cmd(
    tokens: Sequence[str],
    tok_substs: Sequence[bool],
) -> Optional[_ParsedGhIssueQuery]:
    """Parse ``gh issue list`` and ``gh search issues`` invocations for author filtering."""
    if len(tokens) < 3 or exe_stem(tokens[0]) != "gh":
        return None
    if any(t in ("-h", "--help") for t in tokens[1:]):
        return None

    sub1 = tokens[1]
    sub2 = tokens[2]
    is_issue_list = sub1 == "issue" and sub2 in ("list", "ls")
    is_search_issues = sub1 == "search" and sub2 == "issues"
    if not (is_issue_list or is_search_issues):
        return None

    value_flags = _GH_ISSUE_LIST_VALUE_FLAGS if is_issue_list else _GH_SEARCH_ISSUES_VALUE_FLAGS
    target_slugs: List[str] = []
    author_filters: List[str] = []
    has_unverifiable_author = False

    i = 3
    after_double_dash = False
    while i < len(tokens):
        tok = tokens[i]
        has_subst = tok_substs[i] if i < len(tok_substs) else False
        if not after_double_dash and tok == "--":
            after_double_dash = True
            i += 1
            continue

        if not after_double_dash and tok.startswith("-"):
            flag = tok
            val: Optional[str] = None
            val_subst = has_subst
            if "=" in tok:
                flag, val = tok.split("=", 1)
            elif flag in value_flags and i + 1 < len(tokens):
                i += 1
                val = tokens[i]
                val_subst = has_subst or (tok_substs[i] if i < len(tok_substs) else False)

            if flag in ("-R", "--repo") and val:
                norm_slug = normalize_github_repo_slug(val) or val.strip()
                if norm_slug:
                    target_slugs.append(norm_slug)
            elif flag in ("-A", "--author"):
                if val_subst or not val:
                    has_unverifiable_author = True
                else:
                    author_filters.append(val)
            elif is_issue_list and flag in ("-S", "--search") and val is not None:
                if val_subst:
                    has_unverifiable_author = True
                else:
                    author_filters.extend(_extract_search_qualifiers(val, _SEARCH_AUTHOR_QUAL_RE))
            i += 1
            continue

        if is_search_issues:
            for raw_repo in _extract_search_qualifiers(tok, _SEARCH_REPO_QUAL_RE):
                norm_slug = normalize_github_repo_slug(raw_repo) or raw_repo.strip()
                if norm_slug:
                    target_slugs.append(norm_slug)
            found_authors = _extract_search_qualifiers(tok, _SEARCH_AUTHOR_QUAL_RE)
            if found_authors:
                if has_subst:
                    has_unverifiable_author = True
                else:
                    author_filters.extend(found_authors)
        i += 1

    return _ParsedGhIssueQuery(
        command_label="gh issue list" if is_issue_list else "gh search issues",
        target_slugs=tuple(target_slugs),
        author_filters=tuple(author_filters),
        has_unverifiable_author=has_unverifiable_author,
    )


def check_public_issue_author_guard(
    cmd_line: str,
    worktree_dir: Path,
    *,
    config: Optional[ProjectConfig] = None,
    visibility_resolver: Optional[VisibilityResolver] = None,
    source_root: Optional[Path] = None,
) -> Optional[str]:
    """Fail-closed ``PreToolUse`` guard requiring owner/trusted ``--author`` on PUBLIC repo issue queries."""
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
    if not cfg.rule0.enforce_public_issue_author_guard:
        return None

    resolver = visibility_resolver if visibility_resolver is not None else resolve_gh_repo_visibility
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

        parsed = _parse_gh_issue_query_cmd(tokens, tok_substs)
        if parsed is None:
            continue

        seg_cfg = cfg
        if cur_dir != base_dir and cur_dir != source_base_dir and cur_dir.exists():
            cfg_path = find_config_path(cur_dir)
            if cfg_path is not None:
                seg_cfg = load_config(cur_dir, config_path=cfg_path)
        if not seg_cfg.rule0.enforce_public_issue_author_guard:
            continue

        target_slugs: List[str] = list(parsed.target_slugs)
        if not target_slugs:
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
                target_slugs.append(normalize_github_repo_slug(raw_env_repo) or raw_env_repo.strip())

        if not target_slugs:
            fallback_slug = (
                (normalize_github_repo_slug(seg_cfg.github_repo) if seg_cfg.github_repo else None)
                or configured_source
                or _get_origin(cur_dir)
            )
            if fallback_slug:
                target_slugs.append(fallback_slug)

        for target_slug in target_slugs:
            if _get_vis(target_slug) != "PUBLIC":
                continue

            trusted = _trusted_author_set(target_slug, seg_cfg.rule0.trusted_issue_authors, include_me=True)
            owner_hint = target_slug.split("/", 1)[0] if "/" in target_slug else ""
            fix_hint = f"`--author @me` (or `--author {owner_hint}`)" if owner_hint else "`--author @me`"

            if parsed.has_unverifiable_author:
                return (
                    f"[PublicIssueAuthorGuard] Blocked `{parsed.command_label}` targeting PUBLIC repository "
                    f"`{target_slug}`: cannot statically verify shell command substitution in `--author`/`--search`; "
                    f"pass a literal trusted filter such as {fix_hint}."
                )

            if not parsed.author_filters:
                return (
                    f"[PublicIssueAuthorGuard] Blocked unfiltered `{parsed.command_label}` targeting PUBLIC "
                    f"repository `{target_slug}`: pass {fix_hint} so external issues and untrusted issue bodies "
                    "are not pulled into agent context. To allow additional authors, add them to "
                    "`rule0.trusted_issue_authors` in `.agents/rule0.json`."
                )

            untrusted = [raw for raw in parsed.author_filters if _normalize_author_token(raw) not in trusted]
            if untrusted:
                return (
                    f"[PublicIssueAuthorGuard] Blocked `{parsed.command_label}` targeting PUBLIC repository "
                    f"`{target_slug}` with untrusted author filter(s) {untrusted}: only `@me`, repository owner "
                    f"`{owner_hint or 'OWNER'}`, or `rule0.trusted_issue_authors` are permitted."
                )

    return None
