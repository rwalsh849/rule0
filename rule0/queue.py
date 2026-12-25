"""Config-driven, harness-agnostic GitHub Issues Work Queue & Worktrain CLI (pure stdlib).

Coordinates local workstations and stateless remote sandboxes (Devin, Antigravity Cloud,
Codex Cloud, CI workers) via GitHub Issues, PRs, and `.agents/rule0.json`:
  - Canonical workflow/queue labels + per-repo `area:*` path-glob inference (`ensure-labels`)
  - Target-file overlap locking with fail-closed `area:*` fallback (`list`, `view`, `create`, `claim`)
  - `flag-context` / `complete` Draft PR remote-to-local escalation & PR creation
  - Rolling integration train helpers (`retarget-pr`, `promote`, `mark-integrated`, `resolve`)
  - Fail-closed host resource telemetry probe for `dispatch-plan`
"""

from __future__ import annotations

import argparse
from fnmatch import fnmatch
import json
import logging
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple
import urllib.error
import urllib.parse
import urllib.request

if __package__ in (None, ""):
    _THIS_DIR = str(Path(__file__).resolve().parent)
    _THIS_ROOT = str(Path(__file__).resolve().parent.parent)
    # Remove script directory so modules like `rule0/queue.py` cannot shadow stdlib `queue`.
    sys.path[:] = [p for p in sys.path if p and str(Path(p).resolve()) != _THIS_DIR]
    if _THIS_ROOT not in sys.path:
        sys.path.insert(0, _THIS_ROOT)

from rule0 import __version__
from rule0._queue_lifecycle import (
    NEEDS_DESIGN_APPROVAL_LABEL,
    WORKTREE_HARD_BLOCKING_LABELS,
    cleanup_push_issue_labels,
    create_git_worktree,
    is_active_claim_label,
    prepare_worktree_plan,
    rollback_git_worktree,
    sync_pr_issue_lifecycle,
)
from rule0._queue_spec_first import (
    extract_issue_label_names as _extract_label_names,
    extract_issue_target_files,
    format_sdid_context_markdown,
    infer_repo_root as _infer_repo_root,
    non_interactive_git_env as _non_interactive_git_env,
    normalize_rel_path as _normalize_rel_path,
    parse_and_validate_spec_ref_arg,
    resolve_effective_cfg as _resolve_effective_cfg,
    resolve_origin_default_ref as _resolve_origin_default_ref,
    resolve_pre_create_sdid_context,
    resolve_spec_workflow_settings,
    stamp_issue_spec_ref,
    targets_overlap,
    validate_spec_first_issue_ref,
    validate_spec_first_issue_ref_impl as _validate_spec_first_issue_ref_impl,
)
from rule0.config import ProjectConfig, load_config
from rule0.tracker import (
    IssueTrackerBackend,
    LocalJsonlTrackerBackend,
    WorkQueueError,
    load_tracker_plugin,
)

logger = logging.getLogger(__name__)
GITHUB_API_BASE = "https://api.github.com"

QUEUE_STATUS_LABELS: Dict[str, Dict[str, str]] = {
    "greenlit:cloud": {"color": "0e8a16", "description": "Vetted spec runnable in a stateless remote sandbox"},
    "greenlit:cloud-draft": {"color": "2da44e", "description": "Remote worker implements + unit tests, hands off via Draft PR"},
    "greenlit:local": {"color": "1d76db", "description": "Vetted spec requiring local datasets, hardware, GPU, or simulator"},
    "in-progress:cloud": {"color": "5319e7", "description": "Actively claimed by a remote sandbox worker"},
    "in-progress:local": {"color": "0052cc", "description": "Actively claimed by a local workstation worker"},
    "in-progress:remote": {"color": "5319e7", "description": "Actively claimed by a remote worker"},
    "in-progress:spec": {"color": "6f42c1", "description": "Stage-1 provisional SDID spec authoring in progress"},
    "pr-open:cloud": {"color": "bfdadc", "description": "Remote worker PR open and awaiting integration"},
    "pr-open:local": {"color": "c2e0c6", "description": "Local worker PR open and awaiting integration"},
    "pr-open:remote": {"color": "bfdadc", "description": "Remote worker PR open and awaiting integration"},
    "integrated:train": {"color": "006b75", "description": "Merged onto rolling integrate/train; stays open until main"},
    "needs-local-context": {"color": "d93f0b", "description": "Paused by remote worker pending local data/hardware/decision"},
    "needs-decision": {"color": "fbca04", "description": "Concrete A/B trade-off waiting on a human decision"},
    "needs-design-and-approval": {"color": "d4c5f9", "description": "Unapproved roadmap concept requiring design review"},
    "blocked": {"color": "b60205", "description": "Blocked on prerequisite work; fail-closed against claiming"},
    "worktrain": {"color": "1d76db", "description": "Ordered container Epic grouping sub-issues into a sequential track"},
    "priority:high": {"color": "b60205", "description": "Urgent stability or critical-path fix"},
    "run-ci": {"color": "0e8a16", "description": "Opt-in flag requesting full CI execution on a PR"},
}

MODE_TO_LABEL: Dict[str, str] = {
    "greenlit-cloud": "greenlit:cloud",
    "greenlit-cloud-draft": "greenlit:cloud-draft",
    "greenlit-local": "greenlit:local",
    "needs-decision": "needs-decision",
    "needs-design-and-approval": "needs-design-and-approval",
    "blocked": "blocked",
}

IN_PROGRESS_SPEC_LABEL = "in-progress:spec"
PR_OPEN_LOCK_LABELS = frozenset({"pr-open:cloud", "pr-open:local", "pr-open:remote"})
IN_PROGRESS_LOCK_LABELS = frozenset({"in-progress:cloud", "in-progress:local", "in-progress:remote"})
ACTIVE_AREA_LOCK_LABELS = IN_PROGRESS_LOCK_LABELS | PR_OPEN_LOCK_LABELS
TRANSIENT_LOCK_LABELS = (
    "in-progress:cloud",
    "in-progress:local",
    "in-progress:remote",
    IN_PROGRESS_SPEC_LABEL,
    "pr-open:cloud",
    "pr-open:local",
    "pr-open:remote",
    "needs-local-context",
)
CLOUD_CLAIMABLE_LABELS = frozenset({"greenlit:cloud", "greenlit:cloud-draft"})
INTEGRATED_TRAIN_LABEL = "integrated:train"
WORKTRAIN_LABEL = "worktrain"
BLOCKING_QUEUE_LABELS = frozenset(
    {"blocked", "needs-decision", "needs-design-and-approval", WORKTRAIN_LABEL, INTEGRATED_TRAIN_LABEL}
)
DEFAULT_AREA_COLOR = "5319e7"

GitHubRequester = Callable[[str, str, Optional[Dict[str, Any]], str], Any]


class GitHubAPIError(WorkQueueError):
    def __init__(self, status: int, message: str, url: str = "") -> None:
        self.status = int(status)
        self.url = url
        super().__init__(f"GitHub API HTTP {status} ({url}): {message}")


def resolve_github_token() -> str:
    """Resolve a GitHub token from `GITHUB_TOKEN`, `GH_TOKEN`, `git credential fill`, or `gh auth token`."""
    for env_key in ("GITHUB_TOKEN", "GH_TOKEN"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return val
    sub_env = _non_interactive_git_env()
    try:
        cred = subprocess.run(
            ["git", "credential", "fill"],
            input="protocol=https\nhost=github.com\n\n",
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
            env=sub_env,
        )
        if cred.returncode == 0:
            for line in cred.stdout.splitlines():
                if "=" in line and line.split("=", 1)[0].strip() == "password":
                    pw = line.split("=", 1)[1].strip()
                    if pw:
                        return pw
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("git credential fill unavailable: %s", exc)
    try:
        gh = subprocess.run(
            ["gh", "auth", "token"],
            stdin=subprocess.DEVNULL,
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
            env=sub_env,
        )
        if gh.returncode == 0 and gh.stdout.strip():
            return gh.stdout.strip().splitlines()[0].strip()
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("gh auth token unavailable: %s", exc)
    return ""


def default_github_request(
    method: str,
    url: str,
    payload: Optional[Dict[str, Any]],
    token: str,
) -> Any:
    clean_token = str(token or "").strip()
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": f"rule0-queue/{__version__}",
    }
    if clean_token:
        headers["Authorization"] = f"Bearer {clean_token}"
    data_bytes: Optional[bytes] = None
    if payload is not None:
        data_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=20.0) as resp:
            raw = resp.read().decode("utf-8", errors="replace").strip()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", errors="replace").strip()
        except (OSError, ValueError, AttributeError):
            body = str(exc)
        if exc.code == 404 and not clean_token:
            raise GitHubAPIError(
                404,
                f"GitHub returned 404 without a token (private repo?); export GITHUB_TOKEN/GH_TOKEN. {body}",
                url=url,
            ) from exc
        raise GitHubAPIError(exc.code, body or str(exc.reason), url=url) from exc
    except urllib.error.URLError as exc:
        raise WorkQueueError(f"GitHub network error for {url}: {exc.reason}") from exc


def graphql_request(
    query: str,
    variables: Dict[str, Any],
    token: str,
    requester: GitHubRequester = default_github_request,
) -> Dict[str, Any]:
    if not str(token or "").strip():
        raise WorkQueueError("GitHub GraphQL operations require GITHUB_TOKEN / GH_TOKEN or `gh auth login`.")
    resp = requester("POST", f"{GITHUB_API_BASE}/graphql", {"query": query, "variables": variables}, token)
    if not isinstance(resp, dict):
        raise WorkQueueError(f"Unexpected GraphQL response type: {type(resp).__name__}")
    if resp.get("errors"):
        raise WorkQueueError(f"GitHub GraphQL error: {resp['errors']}")
    data = resp.get("data")
    return data if isinstance(data, dict) else {}


def _split_repo(repo: str) -> Tuple[str, str]:
    clean = str(repo or "").strip().strip("/")
    if clean.count("/") != 1:
        raise WorkQueueError(f"Repository must be 'owner/name' (set queue/github_repo or --repo); got {repo!r}")
    owner, name = clean.split("/", 1)
    if not owner or not name:
        raise WorkQueueError(f"Repository must be 'owner/name'; got {repo!r}")
    return owner, name


def _resolve_repo_slug(repo: Optional[str], cfg: ProjectConfig) -> str:
    slug = (repo or "").strip() or cfg.github_repo.strip()
    if not slug:
        raise WorkQueueError("No GitHub repository configured; pass --repo owner/name or set github_repo in rule0.json.")
    _split_repo(slug)
    return slug


def normalize_area_labels(areas: Sequence[str], cfg: ProjectConfig) -> List[str]:
    known = set(cfg.queue.area_labels.keys())
    out: List[str] = []
    for raw in areas:
        for part in str(raw).split(","):
            item = part.strip()
            if not item:
                continue
            if known and item not in known:
                raise WorkQueueError(f"Unknown area label {item!r}; valid: {sorted(known)}")
            if item not in out:
                out.append(item)
    return out


def infer_area_labels_from_paths(paths: Sequence[str], cfg: ProjectConfig) -> List[str]:
    seam_set = {_normalize_rel_path(s) for s in cfg.queue.seam_files}
    matched: List[str] = []
    for raw in paths:
        norm = _normalize_rel_path(raw)
        if not norm or norm in seam_set:
            continue
        for area, patterns in cfg.queue.area_labels.items():
            for pat in patterns:
                npat = _normalize_rel_path(pat)
                if npat.endswith("/**"):
                    prefix = npat[:-3].rstrip("/")
                    hit = norm == prefix or norm.startswith(prefix + "/")
                else:
                    hit = fnmatch(norm, npat)
                if hit and area not in matched:
                    matched.append(area)
    return sorted(matched)


def _is_lockable_target(path: str, cfg: ProjectConfig) -> bool:
    norm = _normalize_rel_path(path)
    if not norm:
        return False
    seam_set = {_normalize_rel_path(s) for s in cfg.queue.seam_files}
    if norm in seam_set:
        return False
    if norm.startswith("docs/") or norm.endswith(".md"):
        return False
    if norm.startswith("tests/") or "/test_" in norm or Path(norm).name.startswith("test_"):
        return False
    return True


def _parse_github_issue_id(issue_id: int | str) -> int:
    if isinstance(issue_id, bool):
        raise WorkQueueError(f"GitHub issue ID cannot be a boolean: {issue_id!r}")
    if isinstance(issue_id, int):
        if issue_id <= 0:
            raise WorkQueueError(f"GitHub issue ID must be > 0, got {issue_id}")
        return issue_id
    clean = str(issue_id).strip()
    if clean.startswith("#"):
        clean = clean[1:]
    if not clean.isdigit() or int(clean) <= 0:
        raise WorkQueueError(f"GitHub backend requires a positive integer issue ID, got {issue_id!r}")
    return int(clean)


def _issue_id_value(issue: Mapping[str, Any]) -> int | str:
    raw_num = issue.get("number")
    if isinstance(raw_num, int) and not isinstance(raw_num, bool):
        return raw_num
    raw_id = issue.get("id")
    if raw_id is not None and not isinstance(raw_id, bool):
        id_s = str(raw_id).strip()
        if id_s:
            return int(id_s) if id_s.isdigit() else id_s
    if raw_num is not None and not isinstance(raw_num, bool):
        num_s = str(raw_num).strip()
        if num_s:
            return int(num_s) if num_s.isdigit() else num_s
    raise WorkQueueError(f"Issue object is missing 'id' or 'number': {dict(issue)!r}")


def _issue_id_str(issue: Mapping[str, Any]) -> str:
    return str(_issue_id_value(issue))


def _issue_sort_key(val: int | str) -> Tuple[int, int | str]:
    if isinstance(val, int) and not isinstance(val, bool):
        return (0, val)
    return (1, str(val))


def _normalize_id_arg(raw: int | str) -> int | str:
    if isinstance(raw, bool):
        raise WorkQueueError(f"Issue ID cannot be a boolean: {raw!r}")
    if isinstance(raw, int):
        return raw
    clean = str(raw).strip()
    if not clean:
        raise WorkQueueError("Issue ID must be non-empty")
    return int(clean) if clean.isdigit() else clean


def _open_blockers(
    issue: Mapping[str, Any],
    open_issues: Sequence[Mapping[str, Any]],
    *,
    treat_integrated_as_resolved: bool = True,
) -> List[str]:
    raw_blockers = issue.get("blocked_by") or ()
    if not raw_blockers:
        return []
    open_by_id: Dict[str, Mapping[str, Any]] = {}
    for it in open_issues:
        iid = _issue_id_str(it)
        if iid:
            open_by_id[iid] = it
    hits: List[str] = []
    seen: Set[str] = set()
    for raw in raw_blockers:
        blk = str(raw).strip()
        if not blk or blk in seen or blk not in open_by_id:
            continue
        if treat_integrated_as_resolved and INTEGRATED_TRAIN_LABEL in set(_extract_label_names(open_by_id[blk])):
            continue
        seen.add(blk)
        hits.append(blk)
    return sorted(hits)


class GitHubTrackerBackend:
    """Built-in GitHub Issues & Pull Requests backend implementing `IssueTrackerBackend`."""

    backend_name = "github"
    supports_prs = True

    def __init__(
        self,
        repo: str,
        token: str,
        *,
        requester: GitHubRequester = default_github_request,
        hydrate_blocked_by: bool = False,
    ) -> None:
        self._owner, self._name = _split_repo(repo)
        self.repo = repo
        self.target_name = repo
        self.token = token
        self.requester = requester
        self.hydrate_blocked_by = bool(hydrate_blocked_by)

    def _require_graphql_token(self) -> None:
        if not str(self.token or "").strip():
            raise WorkQueueError(
                "GitHub GraphQL blocked_by operations require GITHUB_TOKEN / GH_TOKEN or `gh auth login`."
            )

    def _parse_blocker_numbers(self, blocked_by: Sequence[str]) -> List[int]:
        nums: List[int] = []
        seen: Set[int] = set()
        for raw in blocked_by:
            num = _parse_github_issue_id(raw)
            if num not in seen:
                seen.add(num)
                nums.append(num)
        return nums

    def _resolve_issue_node_id(self, issue_num: int) -> str:
        data = graphql_request(
            "query($owner: String!, $name: String!, $number: Int!) {"
            "  repository(owner: $owner, name: $name) {"
            "    issue(number: $number) { id number }"
            "  }"
            "}",
            {"owner": self._owner, "name": self._name, "number": int(issue_num)},
            self.token,
            self.requester,
        )
        repo_obj = data.get("repository")
        issue_obj = repo_obj.get("issue") if isinstance(repo_obj, dict) else None
        node_id = issue_obj.get("id") if isinstance(issue_obj, dict) else None
        if not isinstance(node_id, str) or not node_id.strip():
            raise WorkQueueError(f"GitHub issue #{issue_num} not found in {self.repo} (missing GraphQL node ID).")
        return node_id.strip()

    def _get_issue_and_blocked_by_nodes(self, issue_num: int) -> Tuple[str, List[Dict[str, Any]]]:
        data = graphql_request(
            "query($owner: String!, $name: String!, $number: Int!) {"
            "  repository(owner: $owner, name: $name) {"
            "    issue(number: $number) {"
            "      id"
            "      blockedBy(first: 100) { nodes { id number state } pageInfo { hasNextPage } }"
            "    }"
            "  }"
            "}",
            {"owner": self._owner, "name": self._name, "number": int(issue_num)},
            self.token,
            self.requester,
        )
        repo_obj = data.get("repository")
        issue_obj = repo_obj.get("issue") if isinstance(repo_obj, dict) else None
        if not isinstance(issue_obj, dict):
            raise WorkQueueError(f"GitHub issue #{issue_num} not found in {self.repo}.")
        node_id = issue_obj.get("id")
        if not isinstance(node_id, str) or not node_id.strip():
            raise WorkQueueError(f"GitHub issue #{issue_num} is missing GraphQL node ID in {self.repo}.")
        blocked_conn = issue_obj.get("blockedBy")
        page_info = blocked_conn.get("pageInfo") if isinstance(blocked_conn, dict) else None
        if isinstance(page_info, dict) and page_info.get("hasNextPage"):
            raise WorkQueueError(
                f"GitHub issue #{issue_num} has >100 blockedBy edges; pagination required (fail-closed)."
            )
        raw_nodes = blocked_conn.get("nodes") if isinstance(blocked_conn, dict) else None
        nodes = [n for n in (raw_nodes or ()) if isinstance(n, dict) and n.get("number") is not None]
        return node_id.strip(), nodes

    def _add_blocked_by(self, issue_node_id: str, blocking_node_id: str) -> None:
        graphql_request(
            "mutation($issueId: ID!, $blockingIssueId: ID!) {"
            "  addBlockedBy(input: {issueId: $issueId, blockingIssueId: $blockingIssueId}) {"
            "    issue { id number }"
            "    blockingIssue { id number }"
            "  }"
            "}",
            {"issueId": issue_node_id, "blockingIssueId": blocking_node_id},
            self.token,
            self.requester,
        )

    def _remove_blocked_by(self, issue_node_id: str, blocking_node_id: str) -> None:
        graphql_request(
            "mutation($issueId: ID!, $blockingIssueId: ID!) {"
            "  removeBlockedBy(input: {issueId: $issueId, blockingIssueId: $blockingIssueId}) {"
            "    issue { id number }"
            "    blockingIssue { id number }"
            "  }"
            "}",
            {"issueId": issue_node_id, "blockingIssueId": blocking_node_id},
            self.token,
            self.requester,
        )

    def get_blocked_by(self, issue_id: str, *, open_only: bool = True) -> List[str]:
        num = _parse_github_issue_id(issue_id)
        _node_id, nodes = self._get_issue_and_blocked_by_nodes(num)
        out: List[str] = []
        for node in nodes:
            state = str(node.get("state") or "").upper()
            if open_only and state != "OPEN":
                continue
            out.append(str(int(node["number"])))
        return sorted(set(out), key=lambda x: int(x))

    def _hydrate_open_issues_blocked_by(self, issues: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        blocked_map: Dict[int, List[str]] = {}
        cursor: Optional[str] = None
        while True:
            data = graphql_request(
                "query($owner: String!, $name: String!, $cursor: String) {"
                "  repository(owner: $owner, name: $name) {"
                "    issues(states: OPEN, first: 100, after: $cursor) {"
                "      nodes {"
                "        number"
                "        blockedBy(first: 100) { nodes { number state } pageInfo { hasNextPage } }"
                "      }"
                "      pageInfo { hasNextPage endCursor }"
                "    }"
                "  }"
                "}",
                {"owner": self._owner, "name": self._name, "cursor": cursor},
                self.token,
                self.requester,
            )
            repo_obj = data.get("repository")
            issues_conn = repo_obj.get("issues") if isinstance(repo_obj, dict) else None
            if not isinstance(issues_conn, dict):
                raise WorkQueueError(f"Unexpected GitHub GraphQL issues response for {self.repo}.")
            for node in issues_conn.get("nodes") or ():
                if not isinstance(node, dict) or node.get("number") is None:
                    continue
                bconn = node.get("blockedBy")
                bpage = bconn.get("pageInfo") if isinstance(bconn, dict) else None
                if isinstance(bpage, dict) and bpage.get("hasNextPage"):
                    raise WorkQueueError(
                        f"GitHub issue #{node['number']} has >100 blockedBy edges; pagination required (fail-closed)."
                    )
                bnodes = bconn.get("nodes") if isinstance(bconn, dict) else ()
                open_blks = sorted(
                    {
                        str(int(bn["number"]))
                        for bn in (bnodes or ())
                        if isinstance(bn, dict)
                        and bn.get("number") is not None
                        and str(bn.get("state") or "").upper() == "OPEN"
                    },
                    key=lambda x: int(x),
                )
                blocked_map[int(node["number"])] = open_blks
            page_info = issues_conn.get("pageInfo") or {}
            if not page_info.get("hasNextPage"):
                break
            next_cursor = page_info.get("endCursor")
            if not next_cursor:
                break
            cursor = str(next_cursor)

        hydrated: List[Dict[str, Any]] = []
        for item in issues:
            copy_item = dict(item)
            raw_num = copy_item.get("number")
            if isinstance(raw_num, int) and not isinstance(raw_num, bool) and raw_num in blocked_map:
                copy_item["blocked_by"] = blocked_map[raw_num]
            hydrated.append(copy_item)
        return hydrated

    def ensure_labels(self, desired: Mapping[str, Mapping[str, str]]) -> Dict[str, Any]:
        existing: Dict[str, Dict[str, Any]] = {}
        for page in range(1, 21):
            batch = self.requester(
                "GET",
                f"{GITHUB_API_BASE}/repos/{self.repo}/labels?per_page=100&page={page}",
                None,
                self.token,
            )
            items = [x for x in (batch or []) if isinstance(x, dict)]
            for x in items:
                if x.get("name"):
                    existing[str(x["name"])] = x
            if len(items) < 100:
                break
        created: List[str] = []
        for name, spec in desired.items():
            if name not in existing:
                self.requester("POST", f"{GITHUB_API_BASE}/repos/{self.repo}/labels", {"name": name, **spec}, self.token)
                created.append(name)
        return {"repo": self.repo, "created": created, "existing_count": len(existing)}

    def list_open_issues(self) -> List[Dict[str, Any]]:
        issues = _paginate_open_issues(self.repo, self.token, self.requester)
        if self.hydrate_blocked_by:
            return self._hydrate_open_issues_blocked_by(issues)
        return issues

    def get_issue(self, issue_id: str) -> Dict[str, Any]:
        num = _parse_github_issue_id(issue_id)
        issue = self.requester("GET", f"{GITHUB_API_BASE}/repos/{self.repo}/issues/{num}", None, self.token)
        if self.hydrate_blocked_by and isinstance(issue, dict) and "pull_request" not in issue:
            return {**issue, "blocked_by": self.get_blocked_by(str(num), open_only=True)}
        return issue

    def create_issue(
        self,
        *,
        title: str,
        body: str,
        labels: Sequence[str],
        blocked_by: Sequence[str] = (),
    ) -> Dict[str, Any]:
        blocker_nums = self._parse_blocker_numbers(blocked_by) if blocked_by else []
        blocker_node_ids: List[Tuple[int, str]] = []
        if blocker_nums:
            self._require_graphql_token()
            for blk_num in blocker_nums:
                blocker_node_ids.append((blk_num, self._resolve_issue_node_id(blk_num)))

        created = self.requester(
            "POST",
            f"{GITHUB_API_BASE}/repos/{self.repo}/issues",
            {"title": title, "body": body, "labels": list(labels)},
            self.token,
        )
        if not blocker_node_ids:
            return created

        issue_node_id = str(created.get("node_id") or "").strip() if isinstance(created, dict) else ""
        if not issue_node_id:
            if not isinstance(created, dict) or created.get("number") is None:
                raise WorkQueueError("Created GitHub issue is missing both 'node_id' and 'number'.")
            issue_node_id = self._resolve_issue_node_id(int(created["number"]))
        for _blk_num, blk_node_id in blocker_node_ids:
            self._add_blocked_by(issue_node_id, blk_node_id)
        return {**created, "blocked_by": [str(n) for n in blocker_nums]}

    def update_issue(
        self,
        issue_id: str,
        *,
        labels: Optional[Sequence[str]] = None,
        state: Optional[str] = None,
        title: Optional[str] = None,
        body: Optional[str] = None,
        blocked_by: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        num = _parse_github_issue_id(issue_id)
        desired_nums: Optional[List[int]] = None
        if blocked_by is not None:
            desired_nums = self._parse_blocker_numbers(blocked_by)
            self._require_graphql_token()
            target_node_id, existing_nodes = self._get_issue_and_blocked_by_nodes(num)
            existing_by_num: Dict[int, str] = {}
            for node in existing_nodes:
                nid = str(node.get("id") or "").strip()
                if not nid:
                    raise WorkQueueError(
                        f"Existing blockedBy issue #{node['number']} on #{num} is missing GraphQL node ID."
                    )
                existing_by_num[int(node["number"])] = nid
            desired_set = set(desired_nums)
            to_add_nums = [n for n in desired_nums if n not in existing_by_num]
            to_add_ids = [(n, self._resolve_issue_node_id(n)) for n in to_add_nums]
            for _blk_num, blk_node_id in to_add_ids:
                self._add_blocked_by(target_node_id, blk_node_id)
            for ex_num, ex_node_id in sorted(existing_by_num.items()):
                if ex_num not in desired_set:
                    self._remove_blocked_by(target_node_id, ex_node_id)

        patch_body: Dict[str, Any] = {}
        if labels is not None:
            patch_body["labels"] = list(labels)
        if state is not None:
            patch_body["state"] = state
        if title is not None:
            patch_body["title"] = title
        if body is not None:
            patch_body["body"] = body

        if not patch_body:
            if desired_nums is not None:
                return {"number": num, "blocked_by": [str(n) for n in desired_nums]}
            return {"number": num}

        patched = self.requester("PATCH", f"{GITHUB_API_BASE}/repos/{self.repo}/issues/{num}", patch_body, self.token)
        if desired_nums is not None and isinstance(patched, dict):
            return {**patched, "blocked_by": [str(n) for n in desired_nums]}
        return patched

    def add_comment(self, issue_id: str, body: str) -> Dict[str, Any]:
        num = _parse_github_issue_id(issue_id)
        return self.requester(
            "POST",
            f"{GITHUB_API_BASE}/repos/{self.repo}/issues/{num}/comments",
            {"body": body},
            self.token,
        )

    def create_pr(
        self,
        *,
        title: str,
        head: str,
        base: str,
        body: str,
        draft: bool = False,
        labels: Sequence[str] = (),
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"title": title, "head": head, "base": base, "body": body}
        if draft:
            payload["draft"] = True
        pr = self.requester("POST", f"{GITHUB_API_BASE}/repos/{self.repo}/pulls", payload, self.token)
        if labels and isinstance(pr, dict) and pr.get("number") is not None:
            pr_num = int(pr["number"])
            self.requester(
                "POST",
                f"{GITHUB_API_BASE}/repos/{self.repo}/issues/{pr_num}/labels",
                {"labels": list(labels)},
                self.token,
            )
        return pr

    def retarget_pr(self, *, pr_number: int, base: str, dry_run: bool = False) -> Dict[str, Any]:
        pr = self.requester("GET", f"{GITHUB_API_BASE}/repos/{self.repo}/pulls/{pr_number}", None, self.token)
        cur_base = str((pr.get("base") or {}).get("ref") or "")
        changed = cur_base != base
        if changed and not dry_run:
            self.requester("PATCH", f"{GITHUB_API_BASE}/repos/{self.repo}/pulls/{pr_number}", {"base": base}, self.token)
        return {"pr": pr_number, "previous_base": cur_base, "base": base, "changed": changed, "dry_run": dry_run}

    def promote_pr(self, *, pr_number: int, validation_summary: str) -> Dict[str, Any]:
        pr = self.requester("GET", f"{GITHUB_API_BASE}/repos/{self.repo}/pulls/{pr_number}", None, self.token)
        if pr.get("draft"):
            node_id = str(pr.get("node_id") or "")
            graphql_request(
                "mutation($id: ID!) { markPullRequestReadyForReview(input: {pullRequestId: $id}) { pullRequest { id isDraft } } }",
                {"id": node_id},
                self.token,
                self.requester,
            )
        new_title = re.sub(r"^\[WIP\]\s*", "", str(pr.get("title") or ""), flags=re.IGNORECASE).strip()
        new_body = re.sub(r"\bRefs\s+#(\d+)", r"Closes #\1", str(pr.get("body") or ""))
        new_body += f"\n\n### Local Validation\n{validation_summary}\n"
        self.requester(
            "PATCH",
            f"{GITHUB_API_BASE}/repos/{self.repo}/pulls/{pr_number}",
            {"title": new_title, "body": new_body},
            self.token,
        )
        return {"pr": pr_number, "title": new_title, "promoted": True}


def resolve_tracker(
    repo_dir: Path,
    cfg: ProjectConfig,
    *,
    repo_override: Optional[str] = None,
    token: Optional[str] = None,
    requester: GitHubRequester = default_github_request,
    hydrate_blocked_by: Optional[bool] = None,
) -> IssueTrackerBackend:
    """Resolve the configured issue tracker backend (`github`, `local`, or `custom`)."""
    backend = cfg.queue.tracker_backend
    if backend == "github":
        slug = _resolve_repo_slug(repo_override, cfg)
        eff_token = resolve_github_token() if token is None else token
        eff_hydrate = bool(str(eff_token or "").strip()) if hydrate_blocked_by is None else bool(hydrate_blocked_by)
        return GitHubTrackerBackend(slug, eff_token, requester=requester, hydrate_blocked_by=eff_hydrate)
    if backend == "local":
        return LocalJsonlTrackerBackend(repo_dir, cfg.queue.local_queue_relpath)
    if backend == "custom":
        if not cfg.queue.tracker_module:
            raise WorkQueueError(
                "queue.tracker_backend == 'custom' requires non-empty queue.tracker_module in rule0.json"
            )
        return load_tracker_plugin(repo_dir, cfg.queue.tracker_module, cfg)
    raise WorkQueueError(f"Unsupported queue.tracker_backend: {backend!r}")


def _resolve_effective_tracker(
    repo: str,
    token: str,
    requester: GitHubRequester,
    tracker: Optional[IssueTrackerBackend],
) -> IssueTrackerBackend:
    if tracker is not None:
        return tracker
    return GitHubTrackerBackend(repo, token, requester=requester)


def _ensure_pr_support(tracker: IssueTrackerBackend, action: str) -> None:
    if not getattr(tracker, "supports_prs", False):
        raise WorkQueueError(
            f"PR operation ({action}) is not supported by tracker backend {tracker.backend_name!r}; "
            "use a PR-capable forge backend or omit PR flags."
        )


def _tracker_target_name(tracker: IssueTrackerBackend) -> str:
    return str(getattr(tracker, "target_name", "") or tracker.backend_name)


def detect_active_conflicts(
    candidate: Mapping[str, Any],
    open_issues: Sequence[Mapping[str, Any]],
    cfg: ProjectConfig,
) -> List[Dict[str, Any]]:
    """Detect target-file overlap (or fail-closed `area:*` collision when target files are absent)."""
    cand_id = _issue_id_str(candidate)
    cand_labels = set(_extract_label_names(candidate))
    known_areas = set(cfg.queue.area_labels.keys())
    cand_areas = cand_labels & known_areas
    cand_targets = [p for p in extract_issue_target_files(str(candidate.get("body") or "")) if _is_lockable_target(p, cfg)]
    conflicts: List[Dict[str, Any]] = []

    for other in open_issues:
        other_val = _issue_id_value(other)
        if str(other_val) == cand_id:
            continue
        olabels = set(_extract_label_names(other))
        if not (olabels & ACTIVE_AREA_LOCK_LABELS) and not any(
            is_active_claim_label(lbl) and lbl != IN_PROGRESS_SPEC_LABEL for lbl in olabels
        ):
            continue
        other_targets = [p for p in extract_issue_target_files(str(other.get("body") or "")) if _is_lockable_target(p, cfg)]
        if cand_targets and other_targets:
            overlaps = sorted({f"{a} <-> {b}" for a in cand_targets for b in other_targets if targets_overlap(a, b)})
            if overlaps:
                conflicts.append({"issue": other_val, "reason": "target_file_overlap", "overlaps": overlaps})
        else:
            shared_areas = sorted(cand_areas & (olabels & known_areas))
            if shared_areas:
                conflicts.append({"issue": other_val, "reason": "area_lock_no_target_files", "areas": shared_areas})
    return conflicts


def _paginate_open_issues(repo: str, token: str, requester: GitHubRequester) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    page = 1
    while True:
        url = f"{GITHUB_API_BASE}/repos/{repo}/issues?state=open&per_page=100&page={page}"
        batch = requester("GET", url, None, token)
        if not isinstance(batch, list) or not batch:
            break
        out.extend(item for item in batch if isinstance(item, dict) and "pull_request" not in item)
        if len(batch) < 100:
            break
        page += 1
    return out


def ensure_labels(
    repo: str,
    cfg: ProjectConfig,
    token: str,
    requester: GitHubRequester = default_github_request,
    *,
    tracker: Optional[IssueTrackerBackend] = None,
) -> Dict[str, Any]:
    eff_tracker = _resolve_effective_tracker(repo, token, requester, tracker)
    desired: Dict[str, Dict[str, str]] = dict(QUEUE_STATUS_LABELS)
    for area in sorted(cfg.queue.area_labels):
        desired.setdefault(area, {"color": DEFAULT_AREA_COLOR, "description": f"Subsystem ownership: {area}"})
    return eff_tracker.ensure_labels(desired)


def list_queue(
    repo: str,
    cfg: ProjectConfig,
    token: str,
    *,
    area_filter: Optional[str] = None,
    include_all: bool = False,
    repo_dir: Optional[Path] = None,
    default_branch: Optional[str] = None,
    workflow_mode: Optional[str] = None,
    spec_first_tiers: Optional[Sequence[str]] = None,
    requester: GitHubRequester = default_github_request,
    tracker: Optional[IssueTrackerBackend] = None,
) -> Dict[str, Any]:
    eff_tracker = _resolve_effective_tracker(repo, token, requester, tracker)
    issues = eff_tracker.list_open_issues()
    norm_area = normalize_area_labels([area_filter], cfg)[0] if area_filter else None
    known_areas = set(cfg.queue.area_labels.keys())
    claimable: List[Dict[str, Any]] = []
    needs_spec: List[Dict[str, Any]] = []
    conflicts_map: Dict[int | str, List[Dict[str, Any]]] = {}
    active_areas: Set[str] = set()
    eff_repo_root = _infer_repo_root(repo_dir, cfg)
    spec_state_cache: Dict[str, Any] = {}
    try:
        _eff_cfg, eff_wf_mode, _eff_tiers = resolve_spec_workflow_settings(cfg, workflow_mode, spec_first_tiers)
    except WorkQueueError:
        eff_wf_mode = "spec_first"

    for issue in issues:
        labels = set(_extract_label_names(issue))
        if (labels & ACTIVE_AREA_LOCK_LABELS) or any(
            is_active_claim_label(lbl) and lbl != IN_PROGRESS_SPEC_LABEL for lbl in labels
        ):
            active_areas.update(labels & known_areas)

    for issue in issues:
        labels = set(_extract_label_names(issue))
        if norm_area and norm_area not in labels:
            continue
        issue_key = _issue_id_value(issue)
        is_ready = bool(labels & (CLOUD_CLAIMABLE_LABELS | {"greenlit:local"}))
        if (labels & (BLOCKING_QUEUE_LABELS | ACTIVE_AREA_LOCK_LABELS)) or any(
            is_active_claim_label(lbl) and lbl != IN_PROGRESS_SPEC_LABEL for lbl in labels
        ):
            continue
        evaluate_for_spec_intake = (
            eff_wf_mode == "spec_first"
            and not is_ready
            and "needs-local-context" not in labels
        )
        if not include_all and not is_ready and not evaluate_for_spec_intake:
            continue
        c_list = detect_active_conflicts(issue, issues, cfg)
        for blk_id in _open_blockers(issue, issues):
            c_list.append({"issue": blk_id, "reason": "blocked_by_open_issue"})
        spec_err: Optional[str] = None
        if is_ready or evaluate_for_spec_intake:
            spec_err = _validate_spec_first_issue_ref_impl(
                issue,
                repo_root=eff_repo_root,
                cfg=cfg,
                default_branch=default_branch,
                workflow_mode=workflow_mode,
                spec_first_tiers=spec_first_tiers,
                state_cache=spec_state_cache,
            )
            if spec_err is not None:
                c_list.append({"issue": issue_key, "reason": "spec_first_missing_ref", "detail": spec_err})
        if evaluate_for_spec_intake and not include_all and spec_err is None:
            continue
        entry = {
            "id": str(issue_key),
            "number": issue_key,
            "title": str(issue.get("title") or ""),
            "url": str(issue.get("html_url") or issue.get("url") or ""),
            "labels": sorted(labels),
            "priority_high": "priority:high" in labels,
            "target_files": extract_issue_target_files(str(issue.get("body") or "")),
        }
        if c_list:
            if is_ready or include_all:
                conflicts_map[issue_key] = c_list
            if (
                IN_PROGRESS_SPEC_LABEL not in labels
                and "needs-local-context" not in labels
                and all(c.get("reason") == "spec_first_missing_ref" for c in c_list)
            ):
                needs_spec.append({**entry, "spec_first_detail": spec_err or ""})
        elif is_ready:
            claimable.append(entry)

    claimable.sort(key=lambda x: (not x["priority_high"], _issue_sort_key(x["number"])))
    needs_spec.sort(key=lambda x: (not x["priority_high"], _issue_sort_key(x["number"])))
    return {
        "backend": eff_tracker.backend_name,
        "repo": _tracker_target_name(eff_tracker),
        "claimable_now": claimable,
        "claimable_now_count": len(claimable),
        "needs_spec": needs_spec,
        "needs_spec_count": len(needs_spec),
        "blocking_conflicts": conflicts_map,
        "active_areas": sorted(active_areas),
    }


def list_needs_spec(
    repo: str,
    cfg: ProjectConfig,
    token: str,
    *,
    area_filter: Optional[str] = None,
    repo_dir: Optional[Path] = None,
    default_branch: Optional[str] = None,
    workflow_mode: Optional[str] = None,
    spec_first_tiers: Optional[Sequence[str]] = None,
    requester: GitHubRequester = default_github_request,
    tracker: Optional[IssueTrackerBackend] = None,
) -> Dict[str, Any]:
    """Return open `spec_first` issues whose sole blocker is `spec_first_missing_ref` (`DEC-015` Stage 1)."""
    q = list_queue(
        repo,
        cfg,
        token,
        area_filter=area_filter,
        include_all=False,
        repo_dir=repo_dir,
        default_branch=default_branch,
        workflow_mode=workflow_mode,
        spec_first_tiers=spec_first_tiers,
        requester=requester,
        tracker=tracker,
    )
    return {
        "backend": q["backend"],
        "repo": q["repo"],
        "needs_spec": q["needs_spec"],
        "needs_spec_count": q["needs_spec_count"],
    }


def _build_remote_escalation_footer(cfg: ProjectConfig) -> str:
    choices = "|".join(cfg.queue.needed_context_choices)
    return (
        "\n---\n"
        "### Remote Sandbox Execution Contract\n"
        f"- Work on a feature branch off `origin/{cfg.queue.integration_branch}` (or the repository's default branch); never push directly to the default branch.\n"
        "- Follow `standards/RULE0.md` (Pre-Edit Fail-Closed & Deletions Contract, zero shims, `rule0/guard.py --check --check-diff`).\n"
        f"- If missing local context (`{choices}`), **STOP** and open a Draft PR via `flag-context --needed <{choices}> --create-draft-pr`.\n"
    )


def create_issue(
    repo: str,
    cfg: ProjectConfig,
    token: str,
    *,
    title: str,
    body: str,
    mode: str,
    areas: Sequence[str] = (),
    files: Sequence[str] = (),
    blocked_by: Sequence[str] = (),
    labels: Sequence[str] = (),
    priority_high: bool = False,
    repo_dir: Optional[Path] = None,
    default_branch: Optional[str] = None,
    workflow_mode: Optional[str] = None,
    spec_first_tiers: Optional[Sequence[str]] = None,
    requester: GitHubRequester = default_github_request,
    tracker: Optional[IssueTrackerBackend] = None,
) -> Dict[str, Any]:
    if mode not in MODE_TO_LABEL:
        raise WorkQueueError(f"Invalid --mode {mode!r}; expected one of {sorted(MODE_TO_LABEL)}")
    eff_tracker = _resolve_effective_tracker(repo, token, requester, tracker)
    norm_files = [_normalize_rel_path(f) for raw in files for f in str(raw).split(",") if f.strip()]
    norm_blocked = [b.strip() for raw in blocked_by for b in str(raw).split(",") if b.strip()]
    extra_labels = [lbl.strip() for raw in labels for lbl in str(raw).split(",") if lbl.strip()]
    area_labels = normalize_area_labels(areas, cfg) if areas else infer_area_labels_from_paths(norm_files, cfg)
    eff_body = body.strip()
    if norm_files and "## Target Files" not in eff_body:
        eff_body += "\n\n## Target Files\n" + "\n".join(f"- `{p}`" for p in norm_files)

    all_targets: List[str] = []
    for p in (*norm_files, *extract_issue_target_files(eff_body)):
        if p and p not in all_targets:
            all_targets.append(p)

    eff_repo_root = _infer_repo_root(repo_dir, cfg)
    eff_labels = sorted({MODE_TO_LABEL[mode], *area_labels, *extra_labels, *(["priority:high"] if priority_high else [])})
    if mode in ("greenlit-cloud", "greenlit-cloud-draft", "greenlit-local"):
        spec_err = validate_spec_first_issue_ref(
            {"title": title, "body": eff_body, "labels": eff_labels},
            repo_root=eff_repo_root,
            cfg=cfg,
            default_branch=default_branch,
            workflow_mode=workflow_mode,
            spec_first_tiers=spec_first_tiers,
        )
        if spec_err is not None:
            raise WorkQueueError(spec_err)

    sdid_ctx = resolve_pre_create_sdid_context(
        all_targets,
        repo_root=eff_repo_root,
        cfg=cfg,
        workflow_mode=workflow_mode,
        spec_first_tiers=spec_first_tiers,
    )
    if sdid_ctx.get("status") == "resolved":
        sdid_md = format_sdid_context_markdown(sdid_ctx)
        if sdid_md and "## SDID Context" not in eff_body:
            eff_body = (eff_body + "\n\n" + sdid_md).strip()
    if mode in ("greenlit-cloud", "greenlit-cloud-draft"):
        eff_body += _build_remote_escalation_footer(cfg)

    created = eff_tracker.create_issue(title=title, body=eff_body, labels=eff_labels, blocked_by=norm_blocked)
    if sdid_ctx.get("status") != "skipped":
        return {**created, "sdid_context": sdid_ctx}
    return created


def claim_issue(
    repo: str,
    cfg: ProjectConfig,
    token: str,
    *,
    issue_number: int | str,
    branch: Optional[str] = None,
    env: Optional[str] = None,
    stage: str = "impl",
    spec_ref: Optional[str] = None,
    create_worktree: bool = False,
    base: Optional[str] = None,
    worktree_dir: Optional[Path] = None,
    force: bool = False,
    repo_dir: Optional[Path] = None,
    default_branch: Optional[str] = None,
    workflow_mode: Optional[str] = None,
    spec_first_tiers: Optional[Sequence[str]] = None,
    requester: GitHubRequester = default_github_request,
    tracker: Optional[IssueTrackerBackend] = None,
) -> Dict[str, Any]:
    if stage not in ("impl", "spec"):
        raise WorkQueueError(f"Invalid --stage {stage!r}; expected 'impl' or 'spec'.")
    eff_env = env if env is not None else ("local" if create_worktree else "cloud")
    if eff_env not in ("cloud", "local"):
        raise WorkQueueError(f"Invalid --env {eff_env!r}; expected 'cloud' or 'local'.")
    if not create_worktree and (base is not None or worktree_dir is not None):
        raise WorkQueueError("Fail-closed: --base and --worktree-dir require --create-worktree.")
    if stage == "impl" and not create_worktree and not str(branch or "").strip():
        raise WorkQueueError("Fail-closed: --branch is required unless --create-worktree is passed.")
    if stage == "impl" and spec_ref is not None and str(spec_ref).strip():
        raise WorkQueueError(
            "Fail-closed: --spec-ref is only valid with Stage-1 spec claiming ('claim --stage spec' or 'claim-spec')."
        )
    if stage == "spec" and spec_ref is not None and str(spec_ref).strip():
        parse_and_validate_spec_ref_arg(spec_ref)

    eff_tracker = _resolve_effective_tracker(repo, token, requester, tracker)
    issue_key = _normalize_id_arg(issue_number)
    issue = eff_tracker.get_issue(str(issue_key))
    if isinstance(issue, Mapping) and "pull_request" in issue:
        raise WorkQueueError(f"#{issue_key} is a pull request, not an issue, and cannot be claimed.")
    issue_state = str(issue.get("state") or "open").strip().lower()
    if issue_state != "open":
        raise WorkQueueError(f"Issue #{issue_key} is {issue_state!r} and cannot be claimed.")

    labels = set(_extract_label_names(issue))
    blocking_set = WORKTREE_HARD_BLOCKING_LABELS if (create_worktree and stage == "impl") else BLOCKING_QUEUE_LABELS
    blocked_hits = sorted(labels & blocking_set)
    if blocked_hits and not force:
        raise WorkQueueError(f"Issue #{issue_key} cannot be claimed; blocking labels: {blocked_hits}")

    eff_repo_root = _infer_repo_root(repo_dir, cfg)
    if stage == "spec":
        active_locks = sorted(
            (labels & (ACTIVE_AREA_LOCK_LABELS | {IN_PROGRESS_SPEC_LABEL, "needs-local-context"}))
            | {lbl for lbl in labels if is_active_claim_label(lbl)}
        )
        if active_locks and not force:
            raise WorkQueueError(
                f"Issue #{issue_key} cannot be claimed for Stage-1 spec authoring; active labels: {active_locks}"
            )
        if not force:
            spec_err = validate_spec_first_issue_ref(
                issue,
                repo_root=eff_repo_root,
                cfg=cfg,
                default_branch=default_branch,
                workflow_mode=workflow_mode,
                spec_first_tiers=spec_first_tiers,
            )
            if spec_err is None:
                raise WorkQueueError(
                    f"Issue #{issue_key} is not in 'needs_spec' (already has a landed Spec-Ref or is exempt from "
                    "spec_first); use Stage-2 'claim' instead."
                )
            open_issues = eff_tracker.list_open_issues()
            open_blk = _open_blockers(issue, open_issues)
            if open_blk:
                raise WorkQueueError(f"Issue #{issue_key} is blocked by open issue(s): {open_blk}")
            conflicts = detect_active_conflicts(issue, open_issues, cfg)
            if conflicts:
                raise WorkQueueError(f"Issue #{issue_key} conflicts with active work: {conflicts}")

        updated_body: Optional[str] = None
        stamped_refs: List[str] = []
        if spec_ref is not None and str(spec_ref).strip():
            updated_body, stamped_refs = stamp_issue_spec_ref(str(issue.get("body") or ""), spec_ref)

        wt_plan: Optional[Dict[str, Any]] = None
        if create_worktree:
            wt_plan = prepare_worktree_plan(
                eff_repo_root,
                issue_key=issue_key,
                title=str(issue.get("title") or ""),
                branch=branch,
                base=base,
                worktree_dir=worktree_dir,
                stage="spec",
                cfg=cfg,
            )
            eff_branch = str(wt_plan["branch"])
        else:
            eff_branch = str(branch or "").strip() or f"spec/issue-{issue_key}"

        ready_set = CLOUD_CLAIMABLE_LABELS | {"greenlit:local"}
        ready_add = set() if (labels & ready_set) else ({"greenlit:cloud"} if eff_env == "cloud" else {"greenlit:local"})
        strip_transient = set(TRANSIENT_LOCK_LABELS) | {lbl for lbl in labels if is_active_claim_label(lbl)}
        new_labels = sorted((labels - strip_transient) | {IN_PROGRESS_SPEC_LABEL} | ready_add)
        comment_msg = f"Claimed Stage-1 provisional spec authoring (`{IN_PROGRESS_SPEC_LABEL}`) on branch `{eff_branch}`"
        if stamped_refs:
            comment_msg += f" (`Spec-Ref: {', '.join(stamped_refs)}`)"
        comment_msg += "."
        if wt_plan is not None:
            try:
                create_git_worktree(wt_plan)
                eff_tracker.update_issue(str(issue_key), labels=new_labels, body=updated_body)
            except BaseException:
                rollback_git_worktree(wt_plan)
                raise
        else:
            eff_tracker.update_issue(str(issue_key), labels=new_labels, body=updated_body)
        eff_tracker.add_comment(str(issue_key), comment_msg)
        return {
            "number": issue_key,
            "stage": "spec",
            "claimed_label": IN_PROGRESS_SPEC_LABEL,
            "branch": eff_branch,
            "labels": new_labels,
            **(
                {"worktree_path": str(wt_plan["worktree_path"]), "base_ref": str(wt_plan["base_ref"])}
                if wt_plan is not None
                else {}
            ),
            **({"spec_ref": ", ".join(stamped_refs), "spec_refs": stamped_refs} if stamped_refs else {}),
            **(
                {"bootstrap_commands": dict(cfg.queue.bootstrap_commands)}
                if cfg.queue.bootstrap_commands
                else {}
            ),
        }

    already_claimed = sorted(
        lbl for lbl in labels if is_active_claim_label(lbl) and lbl != IN_PROGRESS_SPEC_LABEL
    )
    if already_claimed and not force:
        raise WorkQueueError(
            f"Issue #{issue_key} is already claimed by another worker; active labels: {already_claimed}"
        )
    if eff_env == "cloud" and not (labels & CLOUD_CLAIMABLE_LABELS) and not force:
        raise WorkQueueError(f"Issue #{issue_key} is not labeled greenlit:cloud / greenlit:cloud-draft.")
    if not force:
        spec_err = validate_spec_first_issue_ref(
            issue,
            repo_root=eff_repo_root,
            cfg=cfg,
            default_branch=default_branch,
            workflow_mode=workflow_mode,
            spec_first_tiers=spec_first_tiers,
        )
        if spec_err is not None:
            raise WorkQueueError(f"Issue #{issue_key} cannot be claimed: {spec_err}")
        open_issues = eff_tracker.list_open_issues()
        open_blk = _open_blockers(issue, open_issues)
        if open_blk:
            raise WorkQueueError(f"Issue #{issue_key} is blocked by open issue(s): {open_blk}")
        conflicts = detect_active_conflicts(issue, open_issues, cfg)
        if conflicts:
            raise WorkQueueError(f"Issue #{issue_key} conflicts with active work: {conflicts}")

    wt_plan = None
    if create_worktree:
        wt_plan = prepare_worktree_plan(
            eff_repo_root,
            issue_key=issue_key,
            title=str(issue.get("title") or ""),
            branch=branch,
            base=base,
            worktree_dir=worktree_dir,
            stage="impl",
            cfg=cfg,
        )
        eff_branch = str(wt_plan["branch"])
    else:
        eff_branch = str(branch or "").strip()

    lock_label = "in-progress:cloud" if eff_env == "cloud" else "in-progress:local"
    strip_labels = (
        set(TRANSIENT_LOCK_LABELS)
        | {lbl for lbl in labels if is_active_claim_label(lbl)}
        | {NEEDS_DESIGN_APPROVAL_LABEL}
    )
    new_labels = sorted((labels - strip_labels) | {lock_label})
    if wt_plan is not None:
        try:
            create_git_worktree(wt_plan)
            eff_tracker.update_issue(str(issue_key), labels=new_labels)
        except BaseException:
            rollback_git_worktree(wt_plan)
            raise
    else:
        eff_tracker.update_issue(str(issue_key), labels=new_labels)
    eff_tracker.add_comment(str(issue_key), f"Claimed (`{lock_label}`) on branch `{eff_branch}`.")
    return {
        "number": issue_key,
        "stage": "impl",
        "claimed_label": lock_label,
        "branch": eff_branch,
        "labels": new_labels,
        **(
            {"worktree_path": str(wt_plan["worktree_path"]), "base_ref": str(wt_plan["base_ref"])}
            if wt_plan is not None
            else {}
        ),
        **(
            {"bootstrap_commands": dict(cfg.queue.bootstrap_commands)}
            if cfg.queue.bootstrap_commands
            else {}
        ),
    }


def claim_spec_issue(
    repo: str,
    cfg: ProjectConfig,
    token: str,
    *,
    issue_number: int | str,
    branch: Optional[str] = None,
    env: Optional[str] = None,
    spec_ref: Optional[str] = None,
    create_worktree: bool = False,
    base: Optional[str] = None,
    worktree_dir: Optional[Path] = None,
    force: bool = False,
    repo_dir: Optional[Path] = None,
    default_branch: Optional[str] = None,
    workflow_mode: Optional[str] = None,
    spec_first_tiers: Optional[Sequence[str]] = None,
    requester: GitHubRequester = default_github_request,
    tracker: Optional[IssueTrackerBackend] = None,
) -> Dict[str, Any]:
    """Claim an unspec'd `needs_spec` issue for Stage-1 `status: provisional` `DEC-*` authoring (`DEC-015`)."""
    eff_branch = str(branch or "").strip() if branch else None
    if not create_worktree and not eff_branch:
        eff_branch = f"spec/issue-{_normalize_id_arg(issue_number)}"
    return claim_issue(
        repo,
        cfg,
        token,
        issue_number=issue_number,
        branch=eff_branch,
        env=env,
        stage="spec",
        spec_ref=spec_ref,
        create_worktree=create_worktree,
        base=base,
        worktree_dir=worktree_dir,
        force=force,
        repo_dir=repo_dir,
        default_branch=default_branch,
        workflow_mode=workflow_mode,
        spec_first_tiers=spec_first_tiers,
        requester=requester,
        tracker=tracker,
    )


def _git_verify_commit_on_ref(repo_dir: Path, commit: str, ref: str) -> None:
    clean_commit = str(commit or "").strip()
    if not clean_commit or clean_commit.startswith("-"):
        raise ValueError(f"Fail-closed: commit must be a non-empty revision SHA/ref, got {commit!r}.")
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), "merge-base", "--is-ancestor", clean_commit, ref],
        capture_output=True,
        text=True,
        check=False,
        timeout=15.0,
    )
    if proc.returncode != 0:
        raise WorkQueueError(f"Fail-closed: commit {clean_commit!r} is NOT an ancestor of {ref!r}.")


def _compute_newly_unblocked_on_train(
    tracker: IssueTrackerBackend,
    newly_integrated_ids: Set[str],
) -> List[Dict[str, Any]]:
    if not newly_integrated_ids:
        return []
    open_issues = tracker.list_open_issues()
    open_by_id: Dict[str, Dict[str, Any]] = {}
    for it in open_issues:
        iid = _issue_id_str(it)
        if iid:
            open_by_id[iid] = it
    unlocked: List[Dict[str, Any]] = []
    for iid, it in sorted(open_by_id.items()):
        if iid in newly_integrated_ids:
            continue
        labels = set(_extract_label_names(it))
        if INTEGRATED_TRAIN_LABEL in labels:
            continue
        blockers = [str(b).strip() for b in (it.get("blocked_by") or []) if str(b).strip()]
        if not blockers:
            continue
        if not (set(blockers) & newly_integrated_ids):
            continue
        all_satisfied = True
        for blk in blockers:
            if blk in newly_integrated_ids:
                continue
            blk_issue = open_by_id.get(blk)
            if blk_issue is None:
                continue
            if INTEGRATED_TRAIN_LABEL not in set(_extract_label_names(blk_issue)):
                all_satisfied = False
                break
        if all_satisfied:
            unlocked.append(
                {
                    "number": _normalize_id_arg(it.get("number", iid)),
                    "title": str(it.get("title") or ""),
                }
            )
    return unlocked


def mark_integrated(
    repo: str,
    token: str,
    *,
    issue_numbers: Sequence[int | str],
    branch: str,
    commit: Optional[str] = None,
    pr: Optional[int] = None,
    summary: str = "",
    verify_on_branch: bool = False,
    repo_dir: Optional[Path] = None,
    requester: GitHubRequester = default_github_request,
    tracker: Optional[IssueTrackerBackend] = None,
) -> Dict[str, Any]:
    if verify_on_branch:
        clean_commit = str(commit or "").strip()
        if not clean_commit:
            raise ValueError("Fail-closed: --verify-on-branch requires a non-empty --commit <sha>.")
        if clean_commit.startswith("-"):
            raise ValueError(f"Fail-closed: invalid --commit value {commit!r}.")
        _git_verify_commit_on_ref(repo_dir or Path.cwd(), clean_commit, f"origin/{branch.removeprefix('origin/')}")
    eff_tracker = _resolve_effective_tracker(repo, token, requester, tracker)
    updated: List[Dict[str, Any]] = []
    integrated_ids: Set[str] = set()
    for raw_num in issue_numbers:
        num = _normalize_id_arg(raw_num)
        issue = eff_tracker.get_issue(str(num))
        labels = set(_extract_label_names(issue))
        new_labels = sorted((labels - set(TRANSIENT_LOCK_LABELS)) | {INTEGRATED_TRAIN_LABEL})
        eff_tracker.update_issue(str(num), labels=new_labels)
        note = f"Integrated onto `{branch}`"
        if commit:
            note += f" (`{commit[:10]}`)"
        if pr:
            note += f" via PR #{pr}"
        if summary:
            note += f". {summary}"
        eff_tracker.add_comment(str(num), note)
        updated.append({"number": num, "labels": new_labels})
        integrated_ids.add(str(num))
    newly_unblocked = _compute_newly_unblocked_on_train(eff_tracker, integrated_ids)
    return {"branch": branch, "commit": commit or "", "issues": updated, "newly_unblocked_on_train": newly_unblocked}


def resolve_issues(
    repo: str,
    token: str,
    *,
    issue_numbers: Sequence[int | str],
    commit: Optional[str] = None,
    pr: Optional[int] = None,
    summary: str = "",
    verify_on_main: bool = False,
    base_ref: Optional[str] = None,
    default_branch: Optional[str] = None,
    repo_dir: Optional[Path] = None,
    requester: GitHubRequester = default_github_request,
    tracker: Optional[IssueTrackerBackend] = None,
) -> Dict[str, Any]:
    if verify_on_main:
        clean_commit = str(commit or "").strip()
        if not clean_commit:
            raise ValueError("Fail-closed: --verify-on-main requires a non-empty --commit <sha>.")
        if clean_commit.startswith("-"):
            raise ValueError(f"Fail-closed: invalid --commit value {commit!r}.")
        eff_repo_dir = repo_dir or Path.cwd()
        eff_ref = base_ref or _resolve_origin_default_ref(eff_repo_dir, default_branch=default_branch)
        _git_verify_commit_on_ref(eff_repo_dir, clean_commit, eff_ref)
    eff_tracker = _resolve_effective_tracker(repo, token, requester, tracker)
    strip_set = set(TRANSIENT_LOCK_LABELS) | {INTEGRATED_TRAIN_LABEL} | CLOUD_CLAIMABLE_LABELS | {"greenlit:local"}
    resolved: List[int | str] = []
    already_resolved: List[int | str] = []
    seen_ids: Set[str] = set()
    for raw_num in issue_numbers:
        num = _normalize_id_arg(raw_num)
        num_key = str(num)
        if num_key in seen_ids:
            continue
        seen_ids.add(num_key)
        issue = eff_tracker.get_issue(num_key)
        labels = set(_extract_label_names(issue))
        new_labels = sorted(labels - strip_set)
        is_closed = str(issue.get("state") or "").lower() == "closed"
        labels_changed = len(new_labels) != len(labels)
        if is_closed and not labels_changed:
            already_resolved.append(num)
            continue
        new_state: Optional[str] = None
        if not is_closed:
            new_state = "closed"
            if default_branch and default_branch.strip():
                branch_label = default_branch.strip().removeprefix("origin/").removeprefix("refs/heads/")
            elif base_ref and base_ref.strip():
                branch_label = base_ref.strip().removeprefix("origin/").removeprefix("refs/heads/")
            else:
                branch_label = "main"
            note = f"Resolved on `{branch_label}`" + (f" (`{commit[:10]}`)" if commit else "") + (f" via PR #{pr}" if pr else "")
            if summary:
                note += f". {summary}"
            eff_tracker.add_comment(num_key, note)
        eff_tracker.update_issue(
            num_key,
            labels=new_labels if labels_changed else None,
            state=new_state,
        )
        resolved.append(num)
    return {"resolved": resolved, "already_resolved": already_resolved, "commit": commit or ""}


def _resolve_pr_base(base: Optional[str], cfg: ProjectConfig) -> str:
    if base is not None:
        clean = str(base).strip()
        if not clean:
            raise WorkQueueError("PR base branch (--base) must be a non-empty string.")
        return clean
    return cfg.queue.integration_branch.strip() or "main"


def flag_context(
    repo: str,
    cfg: Optional[ProjectConfig] = None,
    token: str = "",
    *,
    issue_number: int | str,
    needed: str,
    reason: str,
    branch: str = "",
    validation_plan: str = "",
    base: Optional[str] = None,
    create_draft_pr: bool = False,
    requester: GitHubRequester = default_github_request,
    tracker: Optional[IssueTrackerBackend] = None,
) -> Dict[str, Any]:
    eff_cfg = _resolve_effective_cfg(cfg)
    eff_base = _resolve_pr_base(base, eff_cfg)
    if needed not in eff_cfg.queue.needed_context_choices:
        raise WorkQueueError(f"Invalid --needed {needed!r}; choose from {eff_cfg.queue.needed_context_choices}")
    eff_tracker = _resolve_effective_tracker(repo, token, requester, tracker)
    if create_draft_pr:
        _ensure_pr_support(eff_tracker, "flag-context --create-draft-pr")
        if not branch:
            raise WorkQueueError("--create-draft-pr requires --branch")
    issue_key = _normalize_id_arg(issue_number)
    issue = eff_tracker.get_issue(str(issue_key))
    labels = set(_extract_label_names(issue))
    new_labels = sorted((labels - IN_PROGRESS_LOCK_LABELS - {IN_PROGRESS_SPEC_LABEL}) | {"needs-local-context"})
    eff_tracker.update_issue(str(issue_key), labels=new_labels)
    comment = f"Paused (`needs-local-context`, needed: `{needed}`): {reason}"
    if branch:
        comment += f"\n- **Branch:** `{branch}`"
    if validation_plan:
        comment += f"\n- **Local Validation Plan:** {validation_plan}"
    eff_tracker.add_comment(str(issue_key), comment)
    pr_url = ""
    if create_draft_pr:
        pr = eff_tracker.create_pr(
            title=f"[WIP] {issue.get('title', f'Issue #{issue_key}')}",
            head=branch,
            base=eff_base,
            draft=True,
            body=f"Refs #{issue_key}\n\n{comment}",
        )
        pr_url = str(pr.get("html_url") or pr.get("url") or "")
    return {"number": issue_key, "needed": needed, "labels": new_labels, "draft_pr_url": pr_url, "base": eff_base}


def complete_issue(
    repo: str,
    cfg: Optional[ProjectConfig] = None,
    token: str = "",
    *,
    issue_number: int | str,
    branch: str,
    summary: str,
    base: Optional[str] = None,
    env: str = "cloud",
    also_closes: Sequence[int | str] = (),
    create_pr: bool = False,
    run_ci: bool = False,
    requester: GitHubRequester = default_github_request,
    tracker: Optional[IssueTrackerBackend] = None,
) -> Dict[str, Any]:
    eff_cfg = _resolve_effective_cfg(cfg)
    eff_base = _resolve_pr_base(base, eff_cfg)
    eff_tracker = _resolve_effective_tracker(repo, token, requester, tracker)
    if create_pr:
        _ensure_pr_support(eff_tracker, "complete --create-pr")
    issue_key = _normalize_id_arg(issue_number)
    issue = eff_tracker.get_issue(str(issue_key))
    labels = set(_extract_label_names(issue))
    if "greenlit:cloud-draft" in labels and env == "cloud":
        raise WorkQueueError(
            f"Fail-closed: Issue #{issue_key} is `greenlit:cloud-draft`; use `flag-context --create-draft-pr` instead of `complete`."
        )
    all_ids: List[int | str] = [issue_key]
    for raw_other in also_closes:
        other_key = _normalize_id_arg(raw_other)
        if str(other_key) != str(issue_key) and str(other_key) not in {str(x) for x in all_ids}:
            all_ids.append(other_key)
    pr_label = "pr-open:cloud" if env == "cloud" else "pr-open:local"
    known_areas = set(eff_cfg.queue.area_labels.keys())
    pr_areas: Set[str] = set()
    for num in all_ids:
        it = issue if str(num) == str(issue_key) else eff_tracker.get_issue(str(num))
        il = set(_extract_label_names(it))
        pr_areas.update(il & known_areas)
        updated_labels = sorted((il - IN_PROGRESS_LOCK_LABELS - {IN_PROGRESS_SPEC_LABEL, "needs-local-context"}) | {pr_label})
        eff_tracker.update_issue(str(num), labels=updated_labels)
        eff_tracker.add_comment(str(num), f"Completed on `{branch}`.\n\n{summary}")

    pr_url = ""
    if create_pr:
        closes_lines = "\n".join(f"Closes #{n}" for n in all_ids)
        apply_labels = sorted(pr_areas | ({"run-ci"} if run_ci else set()))
        pr = eff_tracker.create_pr(
            title=str(issue.get("title") or f"Issue #{issue_key}"),
            head=branch,
            base=eff_base,
            body=f"{closes_lines}\n\n{summary}",
            labels=apply_labels,
        )
        pr_url = str(pr.get("html_url") or pr.get("url") or "")
    return {"issues": all_ids, "pr_url": pr_url, "branch": branch, "base": eff_base}


def retarget_pr(
    repo: str,
    token: str,
    *,
    pr_number: int,
    base: str,
    dry_run: bool = False,
    requester: GitHubRequester = default_github_request,
    tracker: Optional[IssueTrackerBackend] = None,
) -> Dict[str, Any]:
    eff_tracker = _resolve_effective_tracker(repo, token, requester, tracker)
    _ensure_pr_support(eff_tracker, "retarget-pr")
    return eff_tracker.retarget_pr(pr_number=pr_number, base=base, dry_run=dry_run)


def promote_pr(
    repo: str,
    token: str,
    *,
    pr_number: int,
    validation_summary: str,
    requester: GitHubRequester = default_github_request,
    tracker: Optional[IssueTrackerBackend] = None,
) -> Dict[str, Any]:
    eff_tracker = _resolve_effective_tracker(repo, token, requester, tracker)
    _ensure_pr_support(eff_tracker, "promote")
    return eff_tracker.promote_pr(pr_number=pr_number, validation_summary=validation_summary)


def _probe_windows_free_ram_gb() -> Optional[float]:
    import ctypes

    class _MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", ctypes.c_ulong),
            ("dwMemoryLoad", ctypes.c_ulong),
            ("ullTotalPhys", ctypes.c_ulonglong),
            ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong),
            ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong),
            ("ullAvailVirtual", ctypes.c_ulonglong),
            ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]

    status = _MEMORYSTATUSEX()
    status.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
    kernel32 = getattr(getattr(ctypes, "windll", None), "kernel32", None)
    if kernel32 is None:
        return None
    if not kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
        return None
    return round(float(status.ullAvailPhys) / (1024**3), 2)


def probe_host_resources() -> Dict[str, Any]:
    """Fail-closed cross-platform host CPU/RAM/GPU telemetry probe for worker autoscaling."""
    cpu_count = os.cpu_count()
    free_ram_gb: Optional[float] = None
    try:
        if os.name == "nt":
            free_ram_gb = _probe_windows_free_ram_gb()
        elif hasattr(os, "sysconf") and "SC_AVPHYS_PAGES" in os.sysconf_names and "SC_PAGE_SIZE" in os.sysconf_names:
            free_ram_gb = round((os.sysconf("SC_AVPHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")) / (1024**3), 2)
        elif platform.system() == "Darwin":
            vm = subprocess.run(["vm_stat"], capture_output=True, text=True, check=False, timeout=5)
            if vm.returncode == 0:
                lines = vm.stdout.splitlines()
                page_size: Optional[int] = None
                if hasattr(os, "sysconf") and "SC_PAGE_SIZE" in os.sysconf_names:
                    page_size = int(os.sysconf("SC_PAGE_SIZE"))
                if (page_size is None or page_size <= 0) and lines:
                    pm = re.search(r"page size of (\d+) bytes", lines[0])
                    if pm:
                        page_size = int(pm.group(1))
                if page_size and page_size > 0:
                    pages_free = 0
                    for line in lines:
                        if line.startswith(("Pages free:", "Pages inactive:", "Pages speculative:")):
                            m = re.search(r"(\d+)", line)
                            if m:
                                pages_free += int(m.group(1))
                    free_ram_gb = round((pages_free * page_size) / (1024**3), 2)
    except (OSError, subprocess.SubprocessError, ValueError):
        free_ram_gb = None

    gpu_available = False
    try:
        smi = subprocess.run(["nvidia-smi", "--query-gpu=name", "--format=csv,noheader"], capture_output=True, text=True, check=False, timeout=3)
        gpu_available = smi.returncode == 0 and bool(smi.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        gpu_available = False

    if cpu_count is None or free_ram_gb is None:
        return {"status": "unavailable", "cpu_count": cpu_count, "free_ram_gb": free_ram_gb, "gpu_slots": 0, "max_safe_workers": 0}
    max_workers = max(0, min(int(cpu_count // 2), int(max(0.0, free_ram_gb - 6.0) // 3.0) + 1 if free_ram_gb >= 6.0 else 0))
    return {
        "status": "ok",
        "cpu_count": cpu_count,
        "free_ram_gb": free_ram_gb,
        "gpu_slots": 1 if gpu_available else 0,
        "max_safe_workers": max_workers,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="rule0 GitHub Issues Work Queue & Worktrain CLI")
    parser.add_argument("--repo", default=None, help="GitHub repository slug (owner/name); overrides rule0.json")
    parser.add_argument("--repo-dir", default=".", help="Local repository root containing .agents/rule0.json")
    parser.add_argument("--config", default=None, help="Explicit path to rule0.json")
    parser.add_argument(
        "--no-hydrate-blocked-by",
        action="store_true",
        help="Skip GitHub GraphQL blockedBy hydration when listing/claiming issues.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("ensure-labels")
    p_list = sub.add_parser("list")
    p_list.add_argument("--area", default=None)
    p_list.add_argument("--all", dest="include_all", action="store_true")

    p_lns = sub.add_parser("list-needs-spec")
    p_lns.add_argument("--area", default=None)

    p_view = sub.add_parser("view")
    p_view.add_argument("issue", type=str)

    p_create = sub.add_parser("create")
    p_create.add_argument("--title", required=True)
    p_create.add_argument("--body", default="")
    p_create.add_argument("--mode", required=True, choices=sorted(MODE_TO_LABEL))
    p_create.add_argument("--area", action="append", default=[])
    p_create.add_argument("--files", action="append", default=[])
    p_create.add_argument("--blocked-by", action="append", default=[])
    p_create.add_argument("--label", action="append", default=[])
    p_create.add_argument("--priority-high", action="store_true")

    p_claim = sub.add_parser("claim")
    p_claim.add_argument("issue", type=str)
    p_claim.add_argument("--branch", default=None)
    p_claim.add_argument("--env", choices=("cloud", "local"), default=None)
    p_claim.add_argument("--stage", choices=("impl", "spec"), default="impl")
    p_claim.add_argument("--spec-ref", default=None)
    p_claim.add_argument("--create-worktree", action="store_true")
    p_claim.add_argument("--base", default=None)
    p_claim.add_argument("--worktree-dir", default=None)
    p_claim.add_argument("--force", action="store_true")

    p_claim_spec = sub.add_parser("claim-spec")
    p_claim_spec.add_argument("issue", type=str)
    p_claim_spec.add_argument("--branch", default=None)
    p_claim_spec.add_argument("--env", choices=("cloud", "local"), default=None)
    p_claim_spec.add_argument("--spec-ref", default=None)
    p_claim_spec.add_argument("--create-worktree", action="store_true")
    p_claim_spec.add_argument("--base", default=None)
    p_claim_spec.add_argument("--worktree-dir", default=None)
    p_claim_spec.add_argument("--force", action="store_true")

    p_flag = sub.add_parser("flag-context")
    p_flag.add_argument("issue", type=str)
    p_flag.add_argument("--needed", required=True)
    p_flag.add_argument("--reason", required=True)
    p_flag.add_argument("--branch", default="")
    p_flag.add_argument("--validation-plan", default="")
    p_flag.add_argument("--base", default=None)
    p_flag.add_argument("--create-draft-pr", action="store_true")

    p_comp = sub.add_parser("complete")
    p_comp.add_argument("issue", type=str)
    p_comp.add_argument("--branch", required=True)
    p_comp.add_argument("--summary", required=True)
    p_comp.add_argument("--base", default=None)
    p_comp.add_argument("--env", choices=("cloud", "local"), default="cloud")
    p_comp.add_argument("--also-closes", nargs="*", type=str, default=[])
    p_comp.add_argument("--create-pr", action="store_true")
    p_comp.add_argument("--run-ci", action="store_true")

    p_rt = sub.add_parser("retarget-pr")
    p_rt.add_argument("pr", type=int)
    p_rt.add_argument("--base", required=True)
    p_rt.add_argument("--dry-run", action="store_true")

    p_prom = sub.add_parser("promote")
    p_prom.add_argument("pr", type=int)
    p_prom.add_argument("--validation-summary", required=True)

    p_mi = sub.add_parser("mark-integrated")
    p_mi.add_argument("issues", nargs="+", type=str)
    p_mi.add_argument("--branch", required=True)
    p_mi.add_argument("--commit", default=None)
    p_mi.add_argument("--pr", type=int, default=None)
    p_mi.add_argument("--summary", default="")
    p_mi.add_argument("--verify-on-branch", action="store_true")

    p_res = sub.add_parser("resolve")
    p_res.add_argument("issues", nargs="+", type=str)
    p_res.add_argument("--commit", default=None)
    p_res.add_argument("--pr", type=int, default=None)
    p_res.add_argument("--summary", default="")
    p_res.add_argument("--verify-on-main", action="store_true")
    p_res.add_argument("--base-ref", default=None)

    p_dp = sub.add_parser("dispatch-plan")
    p_dp.add_argument("--with-host-resources", action="store_true")

    p_sync_pr = sub.add_parser("sync-pr-issues")
    p_sync_pr.add_argument("--pr-title", default=None, help="PR title (defaults to PR_TITLE env var)")
    p_sync_pr.add_argument("--pr-body", default=None, help="PR body (defaults to PR_BODY env var)")
    p_sync_pr.add_argument("--pr-open-label", default="pr-open:local")
    p_sync_pr.add_argument("--remote-pr-open-label", default="pr-open:remote")

    p_clean_push = sub.add_parser("cleanup-merged-issues")
    p_clean_push.add_argument("--before-sha", default=None, help="Previous default-branch SHA (defaults to BEFORE_SHA env var)")
    p_clean_push.add_argument("--head-sha", default=None, help="New default-branch SHA (defaults to HEAD_SHA env var)")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "mark-integrated" and args.verify_on_branch and not str(args.commit or "").strip():
            raise ValueError("Fail-closed: mark-integrated --verify-on-branch requires a non-empty --commit <sha>.")
        if args.command == "resolve" and args.verify_on_main and not str(args.commit or "").strip():
            raise ValueError("Fail-closed: resolve --verify-on-main requires a non-empty --commit <sha>.")
        repo_dir = Path(args.repo_dir).resolve()
        cfg = load_config(repo_dir, config_path=Path(args.config) if args.config else None)
        tracker = resolve_tracker(
            repo_dir,
            cfg,
            repo_override=args.repo,
            hydrate_blocked_by=False if args.no_hydrate_blocked_by else None,
        )
        target = _tracker_target_name(tracker)

        if args.command == "ensure-labels":
            out: Any = ensure_labels(target, cfg, "", tracker=tracker)
        elif args.command == "list":
            out = list_queue(
                target,
                cfg,
                "",
                area_filter=args.area,
                include_all=args.include_all,
                repo_dir=repo_dir,
                tracker=tracker,
            )
        elif args.command == "list-needs-spec":
            out = list_needs_spec(
                target,
                cfg,
                "",
                area_filter=args.area,
                repo_dir=repo_dir,
                tracker=tracker,
            )
        elif args.command == "view":
            out = tracker.get_issue(args.issue)
        elif args.command == "create":
            out = create_issue(
                target,
                cfg,
                "",
                title=args.title,
                body=args.body,
                mode=args.mode,
                areas=args.area,
                files=args.files,
                blocked_by=args.blocked_by,
                labels=args.label,
                priority_high=args.priority_high,
                repo_dir=repo_dir,
                tracker=tracker,
            )
        elif args.command == "claim":
            out = claim_issue(
                target,
                cfg,
                "",
                issue_number=args.issue,
                branch=args.branch,
                env=args.env,
                stage=args.stage,
                spec_ref=args.spec_ref,
                create_worktree=args.create_worktree,
                base=args.base,
                worktree_dir=Path(args.worktree_dir) if args.worktree_dir else None,
                force=args.force,
                repo_dir=repo_dir,
                tracker=tracker,
            )
        elif args.command == "claim-spec":
            out = claim_spec_issue(
                target,
                cfg,
                "",
                issue_number=args.issue,
                branch=args.branch,
                env=args.env,
                spec_ref=args.spec_ref,
                create_worktree=args.create_worktree,
                base=args.base,
                worktree_dir=Path(args.worktree_dir) if args.worktree_dir else None,
                force=args.force,
                repo_dir=repo_dir,
                tracker=tracker,
            )
        elif args.command == "flag-context":
            out = flag_context(
                target,
                cfg,
                "",
                issue_number=args.issue,
                needed=args.needed,
                reason=args.reason,
                branch=args.branch,
                validation_plan=args.validation_plan,
                base=args.base,
                create_draft_pr=args.create_draft_pr,
                tracker=tracker,
            )
        elif args.command == "complete":
            out = complete_issue(
                target,
                cfg,
                "",
                issue_number=args.issue,
                branch=args.branch,
                summary=args.summary,
                base=args.base,
                env=args.env,
                also_closes=args.also_closes,
                create_pr=args.create_pr,
                run_ci=args.run_ci,
                tracker=tracker,
            )
        elif args.command == "retarget-pr":
            out = retarget_pr(target, "", pr_number=args.pr, base=args.base, dry_run=args.dry_run, tracker=tracker)
        elif args.command == "promote":
            out = promote_pr(target, "", pr_number=args.pr, validation_summary=args.validation_summary, tracker=tracker)
        elif args.command == "mark-integrated":
            out = mark_integrated(
                target,
                "",
                issue_numbers=args.issues,
                branch=args.branch,
                commit=args.commit,
                pr=args.pr,
                summary=args.summary,
                verify_on_branch=args.verify_on_branch,
                repo_dir=repo_dir,
                tracker=tracker,
            )
        elif args.command == "resolve":
            out = resolve_issues(
                target,
                "",
                issue_numbers=args.issues,
                commit=args.commit,
                pr=args.pr,
                summary=args.summary,
                verify_on_main=args.verify_on_main,
                base_ref=args.base_ref,
                default_branch=cfg.worktree.default_branch,
                repo_dir=repo_dir,
                tracker=tracker,
            )
        elif args.command == "dispatch-plan":
            q = list_queue(target, cfg, "", repo_dir=repo_dir, tracker=tracker)
            out = {
                "queue": q,
                "needs_spec": q["needs_spec"],
                "needs_spec_count": q["needs_spec_count"],
                **(
                    {"bootstrap_commands": dict(cfg.queue.bootstrap_commands)}
                    if cfg.queue.bootstrap_commands
                    else {}
                ),
                **({"host_resources": probe_host_resources()} if args.with_host_resources else {}),
            }
        elif args.command == "sync-pr-issues":
            pr_title = args.pr_title if args.pr_title is not None else os.environ.get("PR_TITLE", "")
            pr_body = args.pr_body if args.pr_body is not None else os.environ.get("PR_BODY", "")
            out = sync_pr_issue_lifecycle(
                tracker,
                pr_title=pr_title,
                pr_body=pr_body,
                github_repo=target if "/" in target else cfg.github_repo,
                pr_open_label=args.pr_open_label,
                remote_pr_open_label=args.remote_pr_open_label,
            )
        elif args.command == "cleanup-merged-issues":
            before_sha = args.before_sha if args.before_sha is not None else os.environ.get("BEFORE_SHA", "")
            head_sha = args.head_sha if args.head_sha is not None else os.environ.get("HEAD_SHA", "")
            out = cleanup_push_issue_labels(
                tracker,
                repo_dir=repo_dir,
                before_sha=before_sha,
                head_sha=head_sha,
                github_repo=target if "/" in target else cfg.github_repo,
            )
        else:
            raise WorkQueueError(f"Unknown command: {args.command}")
    except (WorkQueueError, ValueError) as exc:
        print(json.dumps({"status": "error", "error": str(exc)}, indent=2), file=sys.stderr)
        return 1
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
