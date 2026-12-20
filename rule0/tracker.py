"""Pluggable issue tracker protocol, built-in local JSONL backend, and plugin loader (pure stdlib).

Defines the normalized `IssueRecord` dataclass, the `IssueTrackerBackend` protocol, the
offline `LocalJsonlTrackerBackend` (`.agents/local_queue.jsonl`), and the repo-confined
`load_tracker_plugin()` loader for external adapters (Linear, Jira, GitLab, Beads, etc.).
"""

from __future__ import annotations

from dataclasses import dataclass
import importlib.util
import json
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Mapping, Optional, Protocol, Sequence, Tuple, runtime_checkable

from rule0.config import ProjectConfig

_LOCAL_ID_RE = re.compile(r"^LOCAL-(\d+)$")
_REQUIRED_TRACKER_METHODS: Tuple[str, ...] = (
    "ensure_labels",
    "list_open_issues",
    "get_issue",
    "create_issue",
    "update_issue",
    "add_comment",
)


class WorkQueueError(RuntimeError):
    """Fail-closed error raised on queue validation, lock conflict, or tracker backend failures."""


def _normalize_labels(raw_labels: Any) -> Tuple[str, ...]:
    out: List[str] = []
    seen: set[str] = set()
    for item in raw_labels or ():
        if isinstance(item, dict):
            name = str(item.get("name") or "").strip()
        elif isinstance(item, str):
            name = item.strip()
        else:
            continue
        if name and name not in seen:
            seen.add(name)
            out.append(name)
    return tuple(sorted(out))


def _normalize_blocked_by(raw_blocked_by: Any) -> Tuple[str, ...]:
    out: List[str] = []
    seen: set[str] = set()
    for item in raw_blocked_by or ():
        if isinstance(item, bool):
            continue
        val = str(item).strip()
        if val and val not in seen:
            seen.add(val)
            out.append(val)
    return tuple(out)


@dataclass(frozen=True)
class IssueRecord:
    """Normalized tracker-agnostic issue representation."""

    id: str
    title: str
    body: str = ""
    labels: Tuple[str, ...] = ()
    state: str = "open"
    url: str = ""
    blocked_by: Tuple[str, ...] = ()

    def to_issue_dict(self) -> Dict[str, Any]:
        """Serialize into the canonical dict shape consumed by `rule0.queue`."""
        return {
            "id": self.id,
            "number": int(self.id) if self.id.isdigit() else self.id,
            "title": self.title,
            "body": self.body,
            "labels": [{"name": lbl} for lbl in self.labels],
            "state": self.state,
            "html_url": self.url,
            "url": self.url,
            "blocked_by": list(self.blocked_by),
        }

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> IssueRecord:
        """Build an `IssueRecord` from either a GitHub-shaped or normalized issue mapping."""
        raw_id = raw.get("id")
        if raw_id is None or str(raw_id).strip() == "":
            raw_id = raw.get("number")
        if raw_id is None or isinstance(raw_id, bool) or str(raw_id).strip() == "":
            raise WorkQueueError(f"Issue record is missing a non-empty 'id' or 'number': {dict(raw)!r}")
        # Prefer explicit numeric `number` if `id` is missing or a large opaque integer on GitHub responses
        if "number" in raw and raw.get("number") is not None and not isinstance(raw.get("number"), bool):
            num_str = str(raw["number"]).strip()
            if num_str and (raw.get("id") is None or isinstance(raw.get("id"), int)):
                issue_id = num_str
            else:
                issue_id = str(raw_id).strip()
        else:
            issue_id = str(raw_id).strip()

        title = str(raw.get("title") or "")
        body = str(raw.get("body") or "")
        labels = _normalize_labels(raw.get("labels"))
        state = str(raw.get("state") or "open").strip().lower() or "open"
        url = str(raw.get("html_url") or raw.get("url") or "")
        blocked_by = _normalize_blocked_by(raw.get("blocked_by"))
        return cls(
            id=issue_id,
            title=title,
            body=body,
            labels=labels,
            state=state,
            url=url,
            blocked_by=blocked_by,
        )


@runtime_checkable
class IssueTrackerBackend(Protocol):
    """Protocol implemented by GitHub, local JSONL, and custom issue tracker plugins."""

    backend_name: str
    supports_prs: bool
    target_name: str

    def ensure_labels(self, desired: Mapping[str, Mapping[str, str]]) -> Dict[str, Any]:
        """Ensure canonical workflow and area labels exist in the tracker."""

    def list_open_issues(self) -> List[Dict[str, Any]]:
        """Return all open issues (excluding pull requests) in normalized dict shape."""

    def get_issue(self, issue_id: str) -> Dict[str, Any]:
        """Fetch a single issue by tracker ID or numeric key."""

    def create_issue(
        self,
        *,
        title: str,
        body: str,
        labels: Sequence[str],
        blocked_by: Sequence[str] = (),
    ) -> Dict[str, Any]:
        """Create a new issue and return its normalized representation."""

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
        """Patch mutable fields on an existing issue."""

    def add_comment(self, issue_id: str, body: str) -> Dict[str, Any]:
        """Post a status or handoff comment on an existing issue."""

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
        """Open a pull/merge request when the backend supports PRs."""

    def retarget_pr(self, *, pr_number: int, base: str, dry_run: bool = False) -> Dict[str, Any]:
        """Change the base branch of an open pull request when supported."""

    def promote_pr(self, *, pr_number: int, validation_summary: str) -> Dict[str, Any]:
        """Promote a draft pull request to ready-for-review when supported."""


def _resolve_confined_path(repo_root: Path, relpath: str, *, field_name: str) -> Tuple[Path, Path]:
    clean_rel = str(relpath or "").strip()
    if not clean_rel:
        raise WorkQueueError(f"{field_name} must be a non-empty repo-relative path")
    root = Path(repo_root).resolve()
    target = (root / clean_rel).resolve()
    try:
        target.relative_to(root)
    except ValueError as exc:
        raise WorkQueueError(f"{field_name} escapes repo_root: {relpath!r}") from exc
    return root, target


class LocalJsonlTrackerBackend:
    """Offline pure-stdlib JSONL issue tracker stored strictly inside `repo_root`."""

    backend_name = "local"
    supports_prs = False

    def __init__(self, repo_root: Path, relpath: str = ".agents/local_queue.jsonl") -> None:
        root, queue_path = _resolve_confined_path(repo_root, relpath, field_name="queue.local_queue_relpath")
        self.repo_root = root
        self.queue_path = queue_path
        self.target_name = queue_path.relative_to(root).as_posix()

    def _load_records(self) -> List[Dict[str, Any]]:
        if not self.queue_path.exists():
            return []
        try:
            raw_text = self.queue_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise WorkQueueError(f"Failed reading local queue {self.queue_path}: {exc}") from exc

        records: List[Dict[str, Any]] = []
        seen_ids: set[str] = set()
        for line_no, line in enumerate(raw_text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise WorkQueueError(f"Corrupt JSONL line in {self.target_name}:{line_no}: {exc}") from exc
            if not isinstance(parsed, dict):
                raise WorkQueueError(
                    f"Invalid record in {self.target_name}:{line_no}: expected JSON object, got {type(parsed).__name__}"
                )
            rec_id = parsed.get("id")
            rec_title = parsed.get("title")
            if not isinstance(rec_id, str) or not rec_id.strip():
                raise WorkQueueError(f"Invalid record in {self.target_name}:{line_no}: missing non-empty string 'id'")
            if not isinstance(rec_title, str) or not rec_title.strip():
                raise WorkQueueError(
                    f"Invalid record in {self.target_name}:{line_no}: missing non-empty string 'title'"
                )
            clean_id = rec_id.strip()
            if clean_id in seen_ids:
                raise WorkQueueError(f"Duplicate issue id {clean_id!r} in {self.target_name}:{line_no}")
            seen_ids.add(clean_id)
            parsed["id"] = clean_id
            parsed["title"] = rec_title.strip()
            parsed["body"] = str(parsed.get("body") or "")
            parsed["labels"] = list(_normalize_labels(parsed.get("labels")))
            parsed["state"] = str(parsed.get("state") or "open").strip().lower() or "open"
            parsed["url"] = str(parsed.get("url") or "")
            parsed["blocked_by"] = list(_normalize_blocked_by(parsed.get("blocked_by")))
            comments = parsed.get("comments")
            if comments is None:
                parsed["comments"] = []
            elif not isinstance(comments, list):
                raise WorkQueueError(
                    f"Invalid record in {self.target_name}:{line_no}: 'comments' must be a list"
                )
            records.append(parsed)
        return records

    def _save_records(self, records: Sequence[Mapping[str, Any]]) -> None:
        try:
            self.queue_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = self.queue_path.with_name(f"{self.queue_path.name}.tmp.{os.getpid()}")
            lines = [json.dumps(dict(rec), ensure_ascii=False, allow_nan=False, separators=(",", ":")) for rec in records]
            payload = ("\n".join(lines) + "\n") if lines else ""
            tmp_path.write_text(payload, encoding="utf-8")
            os.replace(tmp_path, self.queue_path)
        except (OSError, ValueError) as exc:
            raise WorkQueueError(f"Failed writing local queue {self.queue_path}: {exc}") from exc

    def _allocate_next_id(self, records: Sequence[Mapping[str, Any]]) -> str:
        max_num = 0
        for rec in records:
            m = _LOCAL_ID_RE.match(str(rec.get("id") or ""))
            if m:
                max_num = max(max_num, int(m.group(1)))
        return f"LOCAL-{max_num + 1}"

    def _find_index(self, records: Sequence[Mapping[str, Any]], issue_id: str) -> int:
        clean_id = str(issue_id).strip()
        for idx, rec in enumerate(records):
            if str(rec.get("id") or "") == clean_id:
                return idx
        raise WorkQueueError(f"Issue {clean_id!r} not found in local queue {self.target_name}")

    def ensure_labels(self, desired: Mapping[str, Mapping[str, str]]) -> Dict[str, Any]:
        return {
            "backend": self.backend_name,
            "repo": self.target_name,
            "created": [],
            "existing_count": len(desired),
            "known_labels": sorted(desired.keys()),
        }

    def list_open_issues(self) -> List[Dict[str, Any]]:
        records = self._load_records()
        return [
            IssueRecord.from_mapping(rec).to_issue_dict()
            for rec in records
            if str(rec.get("state") or "open").lower() != "closed"
        ]

    def get_issue(self, issue_id: str) -> Dict[str, Any]:
        records = self._load_records()
        idx = self._find_index(records, issue_id)
        out = IssueRecord.from_mapping(records[idx]).to_issue_dict()
        out["comments"] = list(records[idx].get("comments") or [])
        return out

    def create_issue(
        self,
        *,
        title: str,
        body: str,
        labels: Sequence[str],
        blocked_by: Sequence[str] = (),
    ) -> Dict[str, Any]:
        clean_title = str(title or "").strip()
        if not clean_title:
            raise WorkQueueError("Issue title must be a non-empty string")
        norm_blocked: List[str] = []
        seen_blocked: set[str] = set()
        for raw in blocked_by:
            val = str(raw).strip()
            if not val:
                raise WorkQueueError("blocked_by entries must be non-empty issue IDs")
            if val not in seen_blocked:
                seen_blocked.add(val)
                norm_blocked.append(val)
        records = self._load_records()
        new_id = self._allocate_next_id(records)
        rec: Dict[str, Any] = {
            "id": new_id,
            "title": clean_title,
            "body": str(body or ""),
            "labels": list(_normalize_labels(labels)),
            "state": "open",
            "url": "",
            "blocked_by": norm_blocked,
            "comments": [],
        }
        records.append(rec)
        self._save_records(records)
        return IssueRecord.from_mapping(rec).to_issue_dict()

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
        records = self._load_records()
        idx = self._find_index(records, issue_id)
        rec = dict(records[idx])
        if labels is not None:
            rec["labels"] = list(_normalize_labels(labels))
        if state is not None:
            clean_state = str(state).strip().lower()
            if clean_state not in ("open", "closed"):
                raise WorkQueueError(f"Invalid issue state {state!r}; expected 'open' or 'closed'")
            rec["state"] = clean_state
        if title is not None:
            clean_title = str(title).strip()
            if not clean_title:
                raise WorkQueueError("Issue title must be a non-empty string")
            rec["title"] = clean_title
        if body is not None:
            rec["body"] = str(body)
        if blocked_by is not None:
            rec["blocked_by"] = list(_normalize_blocked_by(blocked_by))
        records[idx] = rec
        self._save_records(records)
        return IssueRecord.from_mapping(rec).to_issue_dict()

    def add_comment(self, issue_id: str, body: str) -> Dict[str, Any]:
        records = self._load_records()
        idx = self._find_index(records, issue_id)
        rec = dict(records[idx])
        comments = list(rec.get("comments") or [])
        comment_text = str(body)
        comments.append({"body": comment_text})
        rec["comments"] = comments
        records[idx] = rec
        self._save_records(records)
        return {"issue": str(rec["id"]), "body": comment_text}

    def _raise_no_pr_support(self) -> Any:
        raise WorkQueueError(
            "PR operations are not supported by the 'local' tracker backend; "
            "use a PR-capable forge backend or manage PRs manually."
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
        return self._raise_no_pr_support()

    def retarget_pr(self, *, pr_number: int, base: str, dry_run: bool = False) -> Dict[str, Any]:
        return self._raise_no_pr_support()

    def promote_pr(self, *, pr_number: int, validation_summary: str) -> Dict[str, Any]:
        return self._raise_no_pr_support()


def load_tracker_plugin(repo_root: Path, rel_module_path: str, cfg: ProjectConfig) -> IssueTrackerBackend:
    """Dynamically load a repo-confined custom issue tracker plugin exposing `create_tracker(repo_root, config)`."""
    root, mod_path = _resolve_confined_path(repo_root, rel_module_path, field_name="queue.tracker_module")
    if not mod_path.is_file():
        raise WorkQueueError(f"Configured queue.tracker_module not found: {mod_path}")

    spec = importlib.util.spec_from_file_location("_rule0_repo_tracker_plugin", mod_path)
    if spec is None or spec.loader is None:
        raise WorkQueueError(f"Unable to load queue.tracker_module from {mod_path}")
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except (OSError, ImportError, SyntaxError, RuntimeError, ValueError) as exc:
        raise WorkQueueError(f"Failed executing queue.tracker_module {rel_module_path!r}: {exc}") from exc

    factory = getattr(mod, "create_tracker", None)
    if not callable(factory):
        raise WorkQueueError(
            f"queue.tracker_module {rel_module_path!r} must expose callable `create_tracker(repo_root, config)`"
        )

    tracker = factory(root, cfg)
    missing = [name for name in _REQUIRED_TRACKER_METHODS if not callable(getattr(tracker, name, None))]
    if missing:
        raise WorkQueueError(
            f"Tracker returned by {rel_module_path!r}.create_tracker() is missing required method(s): {missing}"
        )
    backend_name = getattr(tracker, "backend_name", None)
    if not isinstance(backend_name, str) or not backend_name.strip():
        raise WorkQueueError(
            f"Tracker returned by {rel_module_path!r}.create_tracker() must expose a non-empty string 'backend_name'"
        )
    return tracker
