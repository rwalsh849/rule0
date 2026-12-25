"""Opt-in fail-closed pre-push & `PreToolUse` GitHub issue-claim gate (pure stdlib).

Owned by `guard_engine` (`rule0/_guard_*.py`). Depends strictly on `rule0.config` and
sibling `rule0._guard_*` helpers (zero imports from `queue_tracker` or `train_engine`).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from rule0._guard_gh_leak import (
    advance_shell_cwd,
    exe_stem,
    normalize_github_repo_slug,
    resolve_cmd_dir,
    resolve_origin_github_repo,
    split_shell_commands,
)
from rule0._guard_hooks import (
    CHECKOUT_PATHSPEC_FLAGS,
    extract_first_positional,
    parse_git_prefix,
    parse_git_push_args,
    resolve_git_branch,
    resolve_upstream_default_ref,
)
from rule0.config import ProjectConfig, find_config_path, load_config

IssueFetcher = Callable[[int, str], Tuple[Optional[Dict[str, Any]], Optional[str]]]

_BLOCKING_CLAIM_LABELS = frozenset({"blocked", "needs-decision"})
_NON_FEATURE_BRANCH_PREFIXES: Tuple[str, ...] = ("integrate/", "batch/", "release/", "dependabot/")
_FENCED_CODE_BLOCK_RE = re.compile(r"(?ms)^[ \t]*(?:```|~~~).*?^[ \t]*(?:```|~~~)[ \t]*$")
_INLINE_CODE_RE = re.compile(r"`[^`\n]+`")

_BRANCH_EXPLICIT_ISSUE_RE = re.compile(r"(?:^|[/\-_])issue[-_/]?(\d+)(?=$|[/\-_])", re.IGNORECASE)
_BRANCH_HASH_ISSUE_RE = re.compile(r"#(\d+)\b")
_BRANCH_LEADING_NUM_RE = re.compile(r"/(\d+)(?:[-_]|$)")
_BRANCH_TRAILING_NUM_RE = re.compile(r"[-_](\d+)$")
_BRANCH_SEMVER_TAIL_RE = re.compile(r"(?:^|[/\-_])v?\d+[-_.]\d+[-_.]\d+$", re.IGNORECASE)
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
_GH_NOT_FOUND_PATTERNS: Tuple[str, ...] = (
    "could not resolve to an issue",
    "http 404",
    "not found",
)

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
    if not clean or clean in ("HEAD", "(detached)", "main", "master"):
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
    for m in _BRANCH_LEADING_NUM_RE.finditer(clean):
        _add(m.group(1))

    if not _BRANCH_SEMVER_TAIL_RE.search(clean) and not _BRANCH_DATE_TAIL_RE.search(clean):
        tail_m = _BRANCH_TRAILING_NUM_RE.search(clean)
        if tail_m:
            _add(tail_m.group(1))

    return ordered


def extract_commit_issue_numbers(text: str, *, github_repo: str = "") -> List[int]:
    """Extract issue numbers from `Refs|Part of|Closes|Fixes|Resolves #<N>` commit text."""
    stripped = _INLINE_CODE_RE.sub("", _FENCED_CODE_BLOCK_RE.sub("", str(text or "")))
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


def collect_unpushed_commit_messages(
    repo_root: Path,
    *,
    ref: str = "HEAD",
    default_branch: Optional[str] = None,
    integration_branch: Optional[str] = None,
) -> List[str]:
    """Return unpushed commit messages reachable from ``ref``."""
    clean_ref = str(ref or "HEAD").strip() or "HEAD"
    log_args: Optional[List[str]] = None

    if clean_ref == "HEAD":
        up = _run_git_ro(repo_root, ["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"], timeout=5.0)
        if up is not None and up.returncode == 0 and up.stdout.strip():
            log_args = ["log", "--format=%B%x1e", f"{up.stdout.strip()}..HEAD"]

    if log_args is None:
        rem = _run_git_ro(repo_root, ["for-each-ref", "--format=%(refname)", "refs/remotes/origin"], timeout=5.0)
        if rem is not None and rem.returncode == 0 and rem.stdout.strip():
            log_args = ["log", "--format=%B%x1e", clean_ref, "--not", "--remotes=origin"]

    if log_args is None:
        base_candidates: List[str] = []
        if integration_branch:
            ib = integration_branch.strip().removeprefix("origin/").removeprefix("refs/heads/").strip()
            if ib:
                base_candidates.append(ib)
        up_default = resolve_upstream_default_ref(repo_root, default_branch=default_branch)
        if up_default:
            base_candidates.append(up_default)
            base_candidates.append(up_default.removeprefix("origin/"))
        for fb in ("main", "master"):
            if fb not in base_candidates:
                base_candidates.append(fb)
        for cand in base_candidates:
            chk = _run_git_ro(repo_root, ["rev-parse", "--verify", f"{cand}^{{commit}}"], timeout=5.0)
            if chk is not None and chk.returncode == 0:
                log_args = ["log", "--format=%B%x1e", f"{cand}..{clean_ref}"]
                break

    if log_args is None:
        return []

    proc = _run_git_ro(repo_root, log_args, timeout=15.0)
    if proc is None or proc.returncode != 0 or not proc.stdout:
        return []
    return [chunk.strip() for chunk in proc.stdout.split("\x1e") if chunk.strip()]


def fetch_github_issue_via_gh(
    issue_number: int,
    repo_slug: str = "",
    *,
    timeout_s: float = DEFAULT_GH_QUERY_TIMEOUT_S,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Query issue state and labels via `gh issue view`, degrading to an explicit warning offline."""
    if shutil.which("gh") is None:
        return (
            None,
            f"[IssueClaimGate] `gh` CLI is not available; skipping online issue claim verification "
            f"for #{issue_number} (air-gapped/offline host).",
        )
    cmd = ["gh", "issue", "view", str(issue_number), "--json", "state,labels,title,url"]
    clean_slug = str(repo_slug or "").strip()
    if clean_slug:
        cmd.extend(["-R", clean_slug])
    try:
        proc = subprocess.run(
            cmd,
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
        if any(pat in lower for pat in _GH_NOT_FOUND_PATTERNS):
            return None, None
        raise RuntimeError(f"[IssueClaimGate] `gh issue view {issue_number}` failed: {detail or proc.returncode}")

    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"[IssueClaimGate] Malformed JSON from `gh issue view {issue_number}`: {exc}") from exc
    if not isinstance(payload, dict):
        raise RuntimeError(
            f"[IssueClaimGate] Unexpected non-object JSON from `gh issue view {issue_number}`."
        )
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


def audit_push_issue_claims(
    repo_root: Path,
    *,
    config: Optional[ProjectConfig] = None,
    branch_override: Optional[str] = None,
    ref_override: Optional[str] = None,
    issue_fetcher: Optional[IssueFetcher] = None,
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
    if _is_non_feature_branch(
        eff_branch,
        default_branch=cfg.worktree.default_branch,
        integration_branch=cfg.queue.integration_branch,
    ):
        return [], []

    configured_slug = normalize_github_repo_slug(cfg.github_repo) if cfg.github_repo else None
    repo_slug = configured_slug or resolve_origin_github_repo(root) or ""

    referenced: List[int] = []
    seen: Set[int] = set()
    for num in extract_branch_issue_numbers(eff_branch):
        if num not in seen:
            seen.add(num)
            referenced.append(num)

    messages = collect_unpushed_commit_messages(
        root,
        ref=ref_override or "HEAD",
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

    fetcher = issue_fetcher if issue_fetcher is not None else fetch_github_issue_via_gh
    violations: List[str] = []
    warnings: List[str] = []

    for num in referenced:
        try:
            issue_data, offline_warn = fetcher(num, repo_slug)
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
        labels = _extract_label_names(issue_data)
        blocking_hits = sorted(labels & _BLOCKING_CLAIM_LABELS)
        if blocking_hits:
            violations.append(
                f"[IssueClaimGate] Referenced open issue #{num} carries blocking label(s) {blocking_hits}. "
                f"Resolve the blocker/decision before pushing, then run `rule0 queue claim {num}`."
            )
            continue
        has_active_claim = any(lbl.startswith("in-progress:") or lbl.startswith("pr-open:") for lbl in labels)
        if not has_active_claim:
            violations.append(
                f"[IssueClaimGate] Referenced open issue #{num} is missing an active claim label "
                f"(`in-progress:*` or `pr-open:*`). Run `rule0 queue claim {num} --branch {eff_branch} --env local` "
                f"(or `rule0 queue claim {num} --create-worktree`) before pushing."
            )

    return violations, warnings


def _extract_pushed_branch_targets(
    sub_args: Sequence[str],
    eff_br: str,
) -> List[Tuple[str, str]]:
    """Return list of `(branch_name, git_ref)` pairs being pushed, skipping tags and deletes."""
    refspecs, flags = parse_git_push_args(sub_args)
    if flags.get("delete"):
        return []
    if not refspecs:
        if flags.get("tags"):
            return []
        return [(eff_br, "HEAD")] if eff_br else []

    targets: List[Tuple[str, str]] = []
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
            if src_clean == "HEAD":
                br_name = dst_clean.removeprefix("refs/heads/").strip() or eff_br
                targets.append((br_name, "HEAD"))
            else:
                br_name = src_clean.removeprefix("refs/heads/").strip()
                targets.append((br_name, src_clean))
        else:
            if spec.startswith("refs/tags/"):
                continue
            ref_clean = spec.removeprefix("refs/heads/").strip()
            if ref_clean == "HEAD":
                if eff_br:
                    targets.append((eff_br, "HEAD"))
            else:
                targets.append((ref_clean, spec))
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
        targets = _extract_pushed_branch_targets(sub_args, eff_br)
        for br_name, git_ref in targets:
            violations, warns = audit_push_issue_claims(
                seg_dir,
                config=seg_cfg,
                branch_override=br_name,
                ref_override=git_ref,
                issue_fetcher=issue_fetcher,
            )
            warnings.extend(warns)
            if violations:
                return "\n".join(violations), warnings

    return None, warnings
