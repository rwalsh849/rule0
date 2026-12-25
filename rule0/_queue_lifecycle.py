"""Pure-stdlib helpers for atomic `queue claim --create-worktree` and GitHub issue lifecycle sync.

Owned by `queue_tracker` (`rule0/_queue_*.py`). Depends strictly on `rule0.config`,
`rule0._queue_spec_first`, and `rule0.tracker` (zero imports from `worktree_runtime`,
`guard_engine`, `train_engine`, or `review_pack_engine`).
"""

from __future__ import annotations

from contextlib import suppress
from pathlib import Path
import re
import subprocess
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from rule0._queue_spec_first import (
    extract_issue_label_names,
    non_interactive_git_env,
    resolve_origin_default_ref,
)
from rule0.config import ProjectConfig
from rule0.tracker import IssueTrackerBackend, WorkQueueError

WORKTREE_HARD_BLOCKING_LABELS = frozenset(
    {"blocked", "needs-decision", "worktrain", "integrated:train"}
)
PR_SYNC_BLOCKING_LABELS = frozenset({"blocked", "needs-decision"})
NEEDS_DESIGN_APPROVAL_LABEL = "needs-design-and-approval"
INTEGRATED_TRAIN_LABEL = "integrated:train"
ZERO_SHA = "0" * 40

_FENCE_OPEN_RE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})")
_REVIEW_RECEIPT_HEADING_RE = re.compile(r"^[ \t]{0,3}#{1,3}[ \t]+PR Review Receipt\b", re.IGNORECASE)
_TOP_LEVEL_H1_RE = re.compile(r"^[ \t]{0,3}#[ \t]+\S")
_DETAILS_OPEN_RE = re.compile(r"<details\b", re.IGNORECASE)
_DETAILS_CLOSE_RE = re.compile(r"</details\s*>", re.IGNORECASE)
_RECEIPT_BEGIN_MARKER = "<!-- rule0-review-receipt:begin -->"
_RECEIPT_END_MARKER = "<!-- rule0-review-receipt:end -->"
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
_SLUG_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")

_CLOSING_KEYWORD_PREFIX = r"\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\s*:?\s*"
_ISSUE_TARGET_NUMERIC_PATTERN = (
    r"(?:"
    r"\[[^\]\r\n]*\]\(https?://github\.com/(?P<md_url_repo>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/issues/(?P<md_url_num>\d+)(?:[/?#][^)\r\n]*)?\)"
    r"|https?://github\.com/(?P<url_repo>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/issues/(?P<url_num>\d+)\b"
    r"|(?P<qual_repo>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)#(?P<qual_num>\d+)\b"
    r"|(?<![A-Za-z0-9_.-/])#(?P<local_num>\d+)\b"
    r")"
)
_CLOSING_ISSUE_RE = re.compile(_CLOSING_KEYWORD_PREFIX + _ISSUE_TARGET_NUMERIC_PATTERN, re.IGNORECASE)
_ANY_ISSUE_REF_RE = re.compile(_ISSUE_TARGET_NUMERIC_PATTERN, re.IGNORECASE)

_NON_SKIPPABLE_404_MARKERS: Tuple[str, ...] = (
    "without a token",
    "authentication",
    "credentials",
    "could not resolve to a repository",
    "repository not found",
    "forbidden",
    "bad credentials",
)


def is_active_claim_label(label: str) -> bool:
    """Return True when ``label`` marks an active claim (`in-progress:*` or `pr-open:*`)."""
    norm = str(label or "").strip()
    return norm.startswith("in-progress:") or norm.startswith("pr-open:")


def is_stale_merged_queue_label(label: str) -> bool:
    """Return True when ``label`` should be stripped after a closing commit lands on default branch."""
    norm = str(label or "").strip()
    return norm.startswith("pr-open:") or norm.startswith("in-progress:") or norm == INTEGRATED_TRAIN_LABEL


def slugify_issue_title(title: str, *, max_len: int = 40) -> str:
    """Convert an issue title into a deterministic lowercase git-branch slug."""
    cleaned = _SLUG_NON_ALNUM_RE.sub("-", str(title or "").strip().lower()).strip("-")
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len].rstrip("-")
    return cleaned


def derive_worktree_branch_name(
    issue_key: int | str,
    title: str,
    *,
    stage: str = "impl",
) -> str:
    """Derive a default feature/spec branch name containing the issue identifier."""
    prefix = "spec" if stage == "spec" else "feat"
    key_s = str(issue_key).strip()
    key_part = f"issue-{key_s}" if key_s.isdigit() else _SLUG_NON_ALNUM_RE.sub("-", key_s.lower()).strip("-")
    slug = slugify_issue_title(title)
    if slug:
        return f"{prefix}/{key_part}-{slug}"
    return f"{prefix}/{key_part}"


def _run_git(
    repo_dir: Path,
    args: Sequence[str],
    *,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            ["git", "-C", str(repo_dir), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=timeout,
            env=non_interactive_git_env(),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise WorkQueueError(f"Git command failed ({' '.join(args)}): {exc}") from exc


def _validate_git_ref_token(raw: str, *, label: str) -> str:
    clean = str(raw or "").strip()
    if not clean or clean.startswith("-") or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in clean):
        raise WorkQueueError(f"Invalid {label}: {raw!r}")
    return clean


def resolve_primary_git_root(repo_dir: Path) -> Path:
    """Resolve the primary Git checkout root (handling linked worktrees and submodules)."""
    probe = Path(repo_dir).resolve()
    proc = _run_git(probe, ["rev-parse", "--git-common-dir"], timeout=10.0)
    if proc.returncode != 0 or not proc.stdout.strip():
        detail = (proc.stderr or proc.stdout or "").strip()
        raise WorkQueueError(f"Fail-closed: --create-worktree requires a Git repository at {probe}: {detail}")
    common = Path(proc.stdout.strip())
    if not common.is_absolute():
        common = (probe / common).resolve()
    if common.name == ".git":
        return common.parent
    top = _run_git(probe, ["rev-parse", "--show-toplevel"], timeout=10.0)
    if top.returncode == 0 and top.stdout.strip():
        return Path(top.stdout.strip()).resolve()
    return probe


def validate_new_branch_name(primary_repo: Path, branch: str) -> str:
    """Validate branch ref syntax and fail closed if the local branch already exists."""
    clean = _validate_git_ref_token(branch, label="Git branch name")
    chk = _run_git(primary_repo, ["check-ref-format", "--branch", clean], timeout=10.0)
    if chk.returncode != 0:
        detail = (chk.stderr or chk.stdout or "").strip()
        raise WorkQueueError(f"Invalid Git branch name {clean!r}: {detail}")
    exists = _run_git(primary_repo, ["show-ref", "--verify", "--quiet", f"refs/heads/{clean}"], timeout=10.0)
    if exists.returncode == 0:
        raise WorkQueueError(f"Fail-closed: local branch {clean!r} already exists.")
    return clean


def resolve_worktree_base_ref(
    primary_repo: Path,
    base: Optional[str],
    cfg: ProjectConfig,
) -> str:
    """Resolve and verify the base commit ref for `--create-worktree`."""
    if base is not None:
        clean = _validate_git_ref_token(base, label="--base ref")
        chk = _run_git(primary_repo, ["rev-parse", "--verify", f"{clean}^{{commit}}"], timeout=10.0)
        if chk.returncode != 0:
            detail = (chk.stderr or chk.stdout or "").strip()
            raise WorkQueueError(f"Fail-closed: --base ref {clean!r} does not resolve to a commit: {detail}")
        return clean

    candidates: List[str] = []
    int_br = (cfg.queue.integration_branch or "").strip().removeprefix("origin/").removeprefix("refs/heads/").strip()
    if int_br:
        candidates.append(f"origin/{int_br}")
    default_ref = resolve_origin_default_ref(primary_repo, default_branch=cfg.worktree.default_branch)
    if default_ref and default_ref not in candidates:
        candidates.append(default_ref)
    for fallback in ("origin/main", "origin/master", "HEAD"):
        if fallback not in candidates:
            candidates.append(fallback)

    for cand in candidates:
        chk = _run_git(primary_repo, ["rev-parse", "--verify", f"{cand}^{{commit}}"], timeout=10.0)
        if chk.returncode == 0:
            return cand
    raise WorkQueueError(
        f"Fail-closed: could not resolve any base commit ref in {primary_repo} (tried {candidates})."
    )


def prepare_worktree_plan(
    repo_dir: Path,
    *,
    issue_key: int | str,
    title: str,
    branch: Optional[str],
    base: Optional[str],
    worktree_dir: Optional[Path],
    stage: str,
    cfg: ProjectConfig,
) -> Dict[str, Any]:
    """Perform read-only Git pre-flight validation and compute the target worktree plan."""
    primary_repo = resolve_primary_git_root(repo_dir)
    raw_branch = (
        str(branch).strip()
        if branch is not None and str(branch).strip()
        else derive_worktree_branch_name(issue_key, title, stage=stage)
    )
    eff_branch = validate_new_branch_name(primary_repo, raw_branch)
    eff_base = resolve_worktree_base_ref(primary_repo, base, cfg)

    if worktree_dir is not None:
        wt_path = Path(worktree_dir).resolve()
    else:
        safe_dir = re.sub(r"[^A-Za-z0-9._-]+", "-", eff_branch.replace("/", "-")).strip("-")
        if not safe_dir:
            safe_dir = f"issue-{issue_key}"
        wt_path = (primary_repo.parent / f"{primary_repo.name}_worktrees" / safe_dir).resolve()

    if wt_path.exists() or wt_path.is_symlink():
        raise WorkQueueError(f"Fail-closed: target worktree directory already exists: {wt_path}")

    return {
        "primary_repo": primary_repo,
        "branch": eff_branch,
        "base_ref": eff_base,
        "worktree_path": wt_path,
    }


def create_git_worktree(plan: Mapping[str, Any]) -> None:
    """Create the isolated Git worktree and branch from a pre-validated plan."""
    primary_repo = Path(plan["primary_repo"])
    wt_path = Path(plan["worktree_path"])
    branch = str(plan["branch"])
    base_ref = str(plan["base_ref"])

    wt_path.parent.mkdir(parents=True, exist_ok=True)
    proc = _run_git(
        primary_repo,
        ["worktree", "add", "-b", branch, str(wt_path), base_ref],
        timeout=60.0,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise WorkQueueError(f"git worktree add failed for {branch!r} at {wt_path}: {detail}")


def rollback_git_worktree(plan: Mapping[str, Any]) -> None:
    """Best-effort rollback of a freshly created worktree/branch when claim fails."""
    primary_repo = Path(plan["primary_repo"])
    wt_path = Path(plan["worktree_path"])
    branch = str(plan["branch"])
    with suppress(WorkQueueError):
        _run_git(primary_repo, ["worktree", "remove", "--force", str(wt_path)], timeout=30.0)
    with suppress(WorkQueueError):
        _run_git(primary_repo, ["worktree", "prune"], timeout=15.0)
    with suppress(WorkQueueError):
        _run_git(primary_repo, ["branch", "-D", branch], timeout=15.0)


def _strip_fenced_blocks_linewise(text: str) -> str:
    """Strip CommonMark fenced code blocks (``` or ~~~) safely across LF and CRLF inputs."""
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


def _strip_review_receipt_sections(text: str) -> str:
    """Strip embedded `rule0 review-pack` receipt sections so historical Pillar 1 `#<N>` refs are ignored."""
    norm = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    out_lines: List[str] = []
    outer_fence_char: Optional[str] = None
    outer_fence_len = 0
    inner_fence_char: Optional[str] = None
    inner_fence_len = 0
    details_depth = 0
    in_receipt: Optional[str] = None  # None | "heading" | "marker"
    receipt_outer_details = 0

    def _is_fence_close(line: str, f_char: str, f_len: int) -> bool:
        stripped = line.lstrip(" \t")
        return bool(
            stripped
            and stripped[0] == f_char
            and len(stripped) - len(stripped.lstrip(f_char)) >= f_len
            and not stripped.lstrip(f_char).strip()
        )

    for line in norm.splitlines():
        if in_receipt is None:
            if outer_fence_char is not None:
                out_lines.append(line)
                if _is_fence_close(line, outer_fence_char, outer_fence_len):
                    outer_fence_char = None
                    outer_fence_len = 0
                continue

            m_open = _FENCE_OPEN_RE.match(line)
            if m_open:
                tok = m_open.group(1)
                outer_fence_char = tok[0]
                outer_fence_len = len(tok)
                out_lines.append(line)
                continue

            if _REVIEW_RECEIPT_HEADING_RE.match(line):
                in_receipt = "heading"
                receipt_outer_details = details_depth
                inner_fence_char = None
                inner_fence_len = 0
                continue

            begin_idx = line.find(_RECEIPT_BEGIN_MARKER)
            if begin_idx != -1:
                prefix = line[:begin_idx]
                after_begin = line[begin_idx + len(_RECEIPT_BEGIN_MARKER) :]
                end_idx = after_begin.find(_RECEIPT_END_MARKER)
                if end_idx != -1:
                    suffix = after_begin[end_idx + len(_RECEIPT_END_MARKER) :]
                    combined = prefix + suffix
                    if combined:
                        out_lines.append(combined)
                else:
                    if prefix:
                        out_lines.append(prefix)
                    in_receipt = "marker"
                continue

            details_depth = max(
                0,
                details_depth + len(_DETAILS_OPEN_RE.findall(line)) - len(_DETAILS_CLOSE_RE.findall(line)),
            )
            out_lines.append(line)
            continue

        # Inside an embedded receipt block
        end_idx = line.find(_RECEIPT_END_MARKER)
        if end_idx != -1:
            suffix = line[end_idx + len(_RECEIPT_END_MARKER) :]
            in_receipt = None
            inner_fence_char = None
            inner_fence_len = 0
            if suffix.strip():
                details_depth = max(
                    0,
                    details_depth + len(_DETAILS_OPEN_RE.findall(suffix)) - len(_DETAILS_CLOSE_RE.findall(suffix)),
                )
                out_lines.append(suffix)
            continue

        if in_receipt == "marker":
            continue

        # in_receipt == "heading": track inner code fences and enclosing <details> / H1 boundary
        if inner_fence_char is not None:
            if _is_fence_close(line, inner_fence_char, inner_fence_len):
                inner_fence_char = None
                inner_fence_len = 0
            continue

        m_inner = _FENCE_OPEN_RE.match(line)
        if m_inner:
            tok = m_inner.group(1)
            inner_fence_char = tok[0]
            inner_fence_len = len(tok)
            continue

        if _TOP_LEVEL_H1_RE.match(line) and not _REVIEW_RECEIPT_HEADING_RE.match(line):
            in_receipt = None
            details_depth = max(
                0,
                details_depth + len(_DETAILS_OPEN_RE.findall(line)) - len(_DETAILS_CLOSE_RE.findall(line)),
            )
            out_lines.append(line)
            continue

        details_depth = max(
            0,
            details_depth + len(_DETAILS_OPEN_RE.findall(line)) - len(_DETAILS_CLOSE_RE.findall(line)),
        )
        if receipt_outer_details > 0 and details_depth < receipt_outer_details:
            in_receipt = None
            continue

    return "\n".join(out_lines)


def _strip_code_and_noise_markup(text: str, *, github_repo: str = "") -> str:
    without_receipts = _strip_review_receipt_sections(text)
    without_fences = _strip_fenced_blocks_linewise(without_receipts)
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


def _extract_numeric_matches(
    text: str,
    pattern: re.Pattern[str],
    *,
    github_repo: str = "",
) -> List[int]:
    clean_repo = str(github_repo or "").strip().lower()
    ordered: List[int] = []
    seen: Set[int] = set()
    for match in pattern.finditer(text):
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


def extract_pr_referenced_issues(
    pr_title: str,
    pr_body: str,
    *,
    github_repo: str = "",
) -> List[int]:
    """Parse referenced `#<N>` issue numbers from PR title and body (ignoring code blocks/comments/foreign links)."""
    combined = f"{str(pr_title or '')}\n{str(pr_body or '')}"
    cleaned = _strip_code_and_noise_markup(combined, github_repo=github_repo)
    return _extract_numeric_matches(cleaned, _ANY_ISSUE_REF_RE, github_repo=github_repo)


def extract_closing_issue_numbers(
    text: str,
    *,
    github_repo: str = "",
) -> List[int]:
    """Parse strictly closing-keyword issue references (`Closes|Fixes|Resolves #<N>`), ignoring `Refs`/`Part of`."""
    cleaned = _strip_code_and_noise_markup(text, github_repo=github_repo)
    return _extract_numeric_matches(cleaned, _CLOSING_ISSUE_RE, github_repo=github_repo)


def _require_github_token_if_backend(tracker: IssueTrackerBackend) -> None:
    if tracker.backend_name == "github":
        token_val = getattr(tracker, "token", None)
        if token_val is not None and not str(token_val).strip():
            raise WorkQueueError(
                "Fail-closed: GitHub lifecycle sync requires a non-empty GITHUB_TOKEN / GH_TOKEN."
            )


def _is_skippable_issue_not_found(exc: WorkQueueError) -> bool:
    msg = str(exc).lower()
    if any(marker in msg for marker in _NON_SKIPPABLE_404_MARKERS):
        return False
    status = getattr(exc, "status", None)
    if status == 404:
        return True
    return "http 404" in msg or ("issue #" in msg and "not found" in msg)


def sync_pr_issue_lifecycle(
    tracker: IssueTrackerBackend,
    *,
    pr_title: str,
    pr_body: str,
    github_repo: str = "",
    pr_open_label: str = "pr-open:local",
    remote_pr_open_label: str = "pr-open:remote",
) -> Dict[str, Any]:
    """Fail-closed PR issue lifecycle gate and idempotent `pr-open:*` label synchronizer.

    1. Parses `#<N>` issue references from ``pr_title`` and ``pr_body``.
    2. Fails closed BEFORE mutating any issue if any referenced open issue carries
       ``blocked`` or ``needs-decision``.
    3. Idempotently applies ``pr_open_label`` (preserving ``pr-open:cloud`` or applying
       ``remote_pr_open_label`` on remote lanes, never leaving duplicate ``pr-open:*`` labels)
       and strips ``in-progress:*`` and ``needs-design-and-approval``.
    """
    _require_github_token_if_backend(tracker)
    clean_pr_label = str(pr_open_label or "").strip()
    clean_remote_label = str(remote_pr_open_label or "").strip()
    if not clean_pr_label.startswith("pr-open:") or len(clean_pr_label) <= len("pr-open:"):
        raise WorkQueueError(f"Invalid --pr-open-label {pr_open_label!r}; expected 'pr-open:<lane>'.")
    if not clean_remote_label.startswith("pr-open:") or len(clean_remote_label) <= len("pr-open:"):
        raise WorkQueueError(f"Invalid --remote-pr-open-label {remote_pr_open_label!r}; expected 'pr-open:<lane>'.")

    issue_nums = extract_pr_referenced_issues(pr_title, pr_body, github_repo=github_repo)
    if not issue_nums:
        return {
            "checked": [],
            "updated": [],
            "unchanged": [],
            "skipped_closed": [],
            "skipped_non_issue": [],
            "skipped_not_found": [],
        }

    open_targets: List[Tuple[int, Set[str]]] = []
    skipped_closed: List[int] = []
    skipped_non_issue: List[int] = []
    skipped_not_found: List[int] = []
    blocked_violations: List[str] = []

    for num in issue_nums:
        try:
            issue = tracker.get_issue(str(num))
        except WorkQueueError as exc:
            if _is_skippable_issue_not_found(exc):
                skipped_not_found.append(num)
                continue
            raise
        if not isinstance(issue, Mapping):
            raise WorkQueueError(f"Unexpected non-object issue payload for #{num}")
        if "pull_request" in issue:
            skipped_non_issue.append(num)
            continue
        state = str(issue.get("state") or "open").strip().lower()
        if state != "open":
            skipped_closed.append(num)
            continue
        labels = set(extract_issue_label_names(issue))
        blocking_hits = sorted(labels & PR_SYNC_BLOCKING_LABELS)
        if blocking_hits:
            blocked_violations.append(f"#{num} carries blocking label(s): {', '.join(blocking_hits)}")
            continue
        open_targets.append((num, labels))

    if blocked_violations:
        raise WorkQueueError(
            "Fail-closed PR issue lifecycle check blocked: " + "; ".join(blocked_violations)
        )

    updated: List[Dict[str, Any]] = []
    unchanged: List[int] = []
    for num, labels in open_targets:
        if "pr-open:cloud" in labels:
            target_label = "pr-open:cloud"
        elif labels & {"in-progress:remote", "in-progress:cloud", clean_remote_label}:
            target_label = clean_remote_label
        else:
            target_label = clean_pr_label
        strip_labels = (
            {lbl for lbl in labels if lbl.startswith("in-progress:") or (lbl.startswith("pr-open:") and lbl != target_label)}
            | {NEEDS_DESIGN_APPROVAL_LABEL}
        )
        desired = sorted((labels - strip_labels) | {target_label})
        if set(desired) == labels:
            unchanged.append(num)
            continue
        tracker.update_issue(str(num), labels=desired)
        updated.append(
            {
                "issue": num,
                "applied": target_label,
                "removed": sorted(labels - set(desired)),
                "labels": desired,
            }
        )

    return {
        "checked": issue_nums,
        "updated": updated,
        "unchanged": unchanged,
        "skipped_closed": skipped_closed,
        "skipped_non_issue": skipped_non_issue,
        "skipped_not_found": skipped_not_found,
    }


def cleanup_push_issue_labels(
    tracker: IssueTrackerBackend,
    *,
    repo_dir: Path,
    before_sha: str,
    head_sha: str,
    github_repo: str = "",
) -> Dict[str, Any]:
    """Idempotently strip stale queue labels from strictly closing-keyword issues landed in `before..head`."""
    _require_github_token_if_backend(tracker)
    clean_before = str(before_sha or "").strip()
    clean_head = str(head_sha or "").strip()
    if not clean_before or clean_before == ZERO_SHA or not clean_head or clean_before == clean_head:
        return {
            "status": "skipped",
            "reason": "no_commit_range",
            "closing_issues": [],
            "cleaned": [],
            "already_clean": [],
            "skipped_non_issue": [],
            "skipped_not_found": [],
        }

    clean_before = _validate_git_ref_token(clean_before, label="before_sha")
    clean_head = _validate_git_ref_token(clean_head, label="head_sha")

    root = Path(repo_dir).resolve()
    chk_before = _run_git(root, ["rev-parse", "--verify", f"{clean_before}^{{commit}}"], timeout=10.0)
    if chk_before.returncode != 0:
        return {
            "status": "skipped",
            "reason": "before_sha_not_found",
            "closing_issues": [],
            "cleaned": [],
            "already_clean": [],
            "skipped_non_issue": [],
            "skipped_not_found": [],
        }
    chk_head = _run_git(root, ["rev-parse", "--verify", f"{clean_head}^{{commit}}"], timeout=10.0)
    if chk_head.returncode != 0:
        raise WorkQueueError(f"Fail-closed: head_sha {clean_head!r} is not a valid commit in {root}.")

    log_proc = _run_git(root, ["log", "--format=%B", f"{clean_before}..{clean_head}"], timeout=30.0)
    if log_proc.returncode != 0:
        detail = (log_proc.stderr or log_proc.stdout or "").strip()
        raise WorkQueueError(f"git log {clean_before}..{clean_head} failed: {detail}")

    closing_nums = extract_closing_issue_numbers(log_proc.stdout, github_repo=github_repo)
    cleaned: List[Dict[str, Any]] = []
    already_clean: List[int] = []
    skipped_non_issue: List[int] = []
    skipped_not_found: List[int] = []

    for num in closing_nums:
        try:
            issue = tracker.get_issue(str(num))
        except WorkQueueError as exc:
            if _is_skippable_issue_not_found(exc):
                skipped_not_found.append(num)
                continue
            raise
        if not isinstance(issue, Mapping):
            raise WorkQueueError(f"Unexpected non-object issue payload for #{num}")
        if "pull_request" in issue:
            skipped_non_issue.append(num)
            continue
        labels = set(extract_issue_label_names(issue))
        stale = {lbl for lbl in labels if is_stale_merged_queue_label(lbl)}
        if not stale:
            already_clean.append(num)
            continue
        remaining = sorted(labels - stale)
        tracker.update_issue(str(num), labels=remaining)
        cleaned.append({"issue": num, "removed": sorted(stale), "labels": remaining})

    return {
        "status": "ok",
        "closing_issues": closing_nums,
        "cleaned": cleaned,
        "already_clean": already_clean,
        "skipped_non_issue": skipped_non_issue,
        "skipped_not_found": skipped_not_found,
    }
