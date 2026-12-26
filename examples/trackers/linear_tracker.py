"""Reference custom issue tracker plugin for Linear (`queue.tracker_backend: "custom"`).

Copy to `scripts/linear_tracker.py` in a consumer repository and configure `.agents/rule0.json`:

    {
      "queue": {
        "tracker_backend": "custom",
        "tracker_module": "scripts/linear_tracker.py"
      }
    }

Required environment variables for live API calls:
  - `LINEAR_API_KEY`: Linear personal API key or OAuth token
  - `LINEAR_TEAM_KEY`: Linear team key (e.g., `"ENG"`)

Pure Python standard library — keeps external SDKs and credentials strictly outside `rule0/`.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence
import urllib.error
import urllib.request

LINEAR_GRAPHQL_URL = "https://api.linear.app/graphql"

LinearRequester = Callable[[str, Dict[str, Any], str], Dict[str, Any]]


def default_linear_request(query: str, variables: Dict[str, Any], api_key: str) -> Dict[str, Any]:
    """Post a GraphQL request to Linear and fail closed on HTTP, URL, JSON, or GraphQL errors."""
    clean_key = str(api_key or "").strip()
    if not clean_key:
        raise RuntimeError("LINEAR_API_KEY is required for live Linear API calls.")
    body = json.dumps({"query": query, "variables": variables}, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        LINEAR_GRAPHQL_URL,
        data=body,
        headers={
            "Authorization": clean_key,
            "Content-Type": "application/json",
            "User-Agent": "rule0-linear-template/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20.0) as resp:
            raw = resp.read().decode("utf-8", errors="replace").strip()
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"Linear API HTTP {exc.code}: {err_body or exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Linear API network error: {exc.reason}") from exc

    try:
        parsed = json.loads(raw) if raw else {}
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Linear API returned invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise RuntimeError(f"Unexpected Linear API payload type: {type(parsed).__name__}")
    if parsed.get("errors"):
        raise RuntimeError(f"Linear GraphQL error: {parsed['errors']}")
    data = parsed.get("data")
    return data if isinstance(data, dict) else {}


def _normalize_linear_issue(node: Mapping[str, Any]) -> Dict[str, Any]:
    identifier = str(node.get("identifier") or node.get("id") or "").strip()
    raw_labels = (node.get("labels") or {}).get("nodes") or ()
    labels = sorted(
        {
            str(lbl.get("name") or "").strip()
            for lbl in raw_labels
            if isinstance(lbl, dict) and str(lbl.get("name") or "").strip()
        }
    )
    state_obj = node.get("state") or {}
    state_type = str(state_obj.get("type") or "").strip().lower()
    state = "closed" if state_type in ("completed", "canceled", "cancelled") else "open"
    url = str(node.get("url") or "")
    inverse_rels = (node.get("inverseRelations") or {}).get("nodes") or ()
    blocked_by = sorted(
        {
            str((rel.get("issue") or {}).get("identifier") or "").strip()
            for rel in inverse_rels
            if isinstance(rel, dict)
            and str(rel.get("type") or "").lower() == "blocks"
            and str((rel.get("issue") or {}).get("identifier") or "").strip()
        }
    )
    return {
        "id": identifier,
        "number": identifier,
        "title": str(node.get("title") or ""),
        "body": str(node.get("description") or ""),
        "labels": [{"name": name} for name in labels],
        "state": state,
        "html_url": url,
        "url": url,
        "blocked_by": blocked_by,
    }


class LinearTrackerBackend:
    """Linear GraphQL adapter implementing `poweruser.tracker.IssueTrackerBackend`."""

    backend_name = "linear"
    supports_prs = False

    def __init__(
        self,
        repo_root: Path,
        *,
        api_key: Optional[str] = None,
        team_key: Optional[str] = None,
        requester: Optional[LinearRequester] = None,
    ) -> None:
        self.repo_root = Path(repo_root).resolve()
        self.api_key = os.environ.get("LINEAR_API_KEY", "").strip() if api_key is None else str(api_key).strip()
        self.team_key = os.environ.get("LINEAR_TEAM_KEY", "").strip() if team_key is None else str(team_key).strip()
        self.target_name = self.team_key or "linear"
        self.requester: LinearRequester = requester if requester is not None else default_linear_request

    def _query(self, query: str, variables: Dict[str, Any]) -> Dict[str, Any]:
        if not self.api_key:
            raise RuntimeError("LINEAR_API_KEY is not configured; cannot execute Linear GraphQL request.")
        if not self.team_key:
            raise RuntimeError("LINEAR_TEAM_KEY is not configured; set it to your Linear team key (e.g. 'ENG').")
        return self.requester(query, variables, self.api_key)

    def _resolve_team_id(self) -> str:
        data = self._query(
            "query($key: String!) { teams(filter: { key: { eq: $key } }) { nodes { id key } } }",
            {"key": self.team_key},
        )
        nodes = (data.get("teams") or {}).get("nodes") or []
        if not nodes or not nodes[0].get("id"):
            raise RuntimeError(f"Linear team key {self.team_key!r} not found.")
        return str(nodes[0]["id"])

    def _resolve_issue_uuid(self, identifier: str) -> str:
        clean_id = str(identifier).strip()
        data = self._query(
            "query($id: String!) { issue(id: $id) { id identifier } }",
            {"id": clean_id},
        )
        issue = data.get("issue")
        if not isinstance(issue, dict) or not issue.get("id"):
            raise RuntimeError(f"Linear issue {clean_id!r} not found.")
        return str(issue["id"])

    def _fetch_team_labels(self, team_id: str) -> List[Dict[str, Any]]:
        nodes: List[Dict[str, Any]] = []
        cursor: Optional[str] = None
        for _ in range(50):
            data = self._query(
                "query($teamId: String!, $after: String) {"
                "  team(id: $teamId) {"
                "    labels(first: 100, after: $after) {"
                "      nodes { id name }"
                "      pageInfo { hasNextPage endCursor }"
                "    }"
                "  }"
                "}",
                {"teamId": team_id, "after": cursor},
            )
            conn = (data.get("team") or {}).get("labels") or {}
            page_nodes = conn.get("nodes") or []
            nodes.extend(n for n in page_nodes if isinstance(n, dict))
            page_info = conn.get("pageInfo") or {}
            if not page_info.get("hasNextPage"):
                break
            next_cursor = str(page_info.get("endCursor") or "").strip()
            if not next_cursor or next_cursor == cursor:
                break
            cursor = next_cursor
        return nodes

    def _resolve_label_ids(self, team_id: str, label_names: Sequence[str]) -> List[str]:
        wanted = [str(name).strip() for name in label_names if str(name).strip()]
        if not wanted:
            return []
        nodes = self._fetch_team_labels(team_id)
        by_name = {str(n["name"]): str(n["id"]) for n in nodes if n.get("name") and n.get("id")}
        missing = [name for name in wanted if name not in by_name]
        if missing:
            raise RuntimeError(f"Linear label(s) missing in team {self.team_key!r}: {missing} (run ensure-labels first)")
        return [by_name[name] for name in wanted]

    def ensure_labels(self, desired: Mapping[str, Mapping[str, str]]) -> Dict[str, Any]:
        team_id = self._resolve_team_id()
        existing_nodes = self._fetch_team_labels(team_id)
        existing = {str(n["name"]) for n in existing_nodes if n.get("name")}
        created: List[str] = []
        for name, spec in desired.items():
            if name in existing:
                continue
            color = str(spec.get("color") or "5319e7").lstrip("#")
            self._query(
                "mutation($input: IssueLabelCreateInput!) {"
                "  issueLabelCreate(input: $input) { success issueLabel { id name } }"
                "}",
                {
                    "input": {
                        "teamId": team_id,
                        "name": name,
                        "color": f"#{color}",
                        "description": str(spec.get("description") or ""),
                    }
                },
            )
            created.append(name)
        return {
            "backend": self.backend_name,
            "repo": self.target_name,
            "created": created,
            "existing_count": len(existing),
        }

    def list_open_issues(self) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        cursor: Optional[str] = None
        for _ in range(50):
            data = self._query(
                "query($key: String!, $after: String) {"
                "  issues(first: 100, after: $after, filter: { team: { key: { eq: $key } }, state: { type: { nin: [\"completed\", \"canceled\"] } } }) {"
                "    nodes {"
                "      identifier title description url"
                "      state { type }"
                "      labels { nodes { name } }"
                "      inverseRelations { nodes { type issue { identifier } } }"
                "    }"
                "    pageInfo { hasNextPage endCursor }"
                "  }"
                "}",
                {"key": self.team_key, "after": cursor},
            )
            conn = data.get("issues") or {}
            nodes = conn.get("nodes") or []
            results.extend(_normalize_linear_issue(node) for node in nodes if isinstance(node, dict))
            page_info = conn.get("pageInfo") or {}
            if not page_info.get("hasNextPage"):
                break
            next_cursor = str(page_info.get("endCursor") or "").strip()
            if not next_cursor or next_cursor == cursor:
                break
            cursor = next_cursor
        return results

    def get_issue(self, issue_id: str) -> Dict[str, Any]:
        clean_id = str(issue_id).strip()
        data = self._query(
            "query($id: String!) {"
            "  issue(id: $id) {"
            "    id identifier title description url"
            "    state { type }"
            "    labels { nodes { name } }"
            "    inverseRelations { nodes { type issue { identifier } } }"
            "  }"
            "}",
            {"id": clean_id},
        )
        node = data.get("issue")
        if not isinstance(node, dict):
            raise RuntimeError(f"Linear issue {clean_id!r} not found.")
        return _normalize_linear_issue(node)

    def create_issue(
        self,
        *,
        title: str,
        body: str,
        labels: Sequence[str],
        blocked_by: Sequence[str] = (),
    ) -> Dict[str, Any]:
        team_id = self._resolve_team_id()
        label_ids = self._resolve_label_ids(team_id, labels)
        blocker_uuids = [self._resolve_issue_uuid(blk) for blk in blocked_by if str(blk).strip()]
        payload: Dict[str, Any] = {"teamId": team_id, "title": title, "description": body}
        if label_ids:
            payload["labelIds"] = label_ids
        data = self._query(
            "mutation($input: IssueCreateInput!) {"
            "  issueCreate(input: $input) {"
            "    success"
            "    issue { id identifier title description url state { type } labels { nodes { name } } }"
            "  }"
            "}",
            {"input": payload},
        )
        created = ((data.get("issueCreate") or {}).get("issue")) or None
        if not isinstance(created, dict) or not created.get("id"):
            raise RuntimeError("Linear issueCreate did not return the created issue.")
        created_uuid = str(created["id"])
        for blk_uuid in blocker_uuids:
            self._query(
                "mutation($input: IssueRelationCreateInput!) {"
                "  issueRelationCreate(input: $input) { success }"
                "}",
                {"input": {"issueId": blk_uuid, "relatedIssueId": created_uuid, "type": "blocks"}},
            )
        out = _normalize_linear_issue(created)
        out["blocked_by"] = [str(blk).strip() for blk in blocked_by if str(blk).strip()]
        return out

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
        issue_uuid = self._resolve_issue_uuid(issue_id)
        patch: Dict[str, Any] = {}
        if title is not None:
            patch["title"] = title
        if body is not None:
            patch["description"] = body
        if labels is not None:
            team_id = self._resolve_team_id()
            patch["labelIds"] = self._resolve_label_ids(team_id, labels)
        if state is not None:
            if state.strip().lower() == "closed":
                state_data = self._query(
                    "query($key: String!) { workflowStates(filter: { team: { key: { eq: $key } }, type: { eq: \"completed\" } }) { nodes { id } } }",
                    {"key": self.team_key},
                )
                s_nodes = (state_data.get("workflowStates") or {}).get("nodes") or []
                if not s_nodes or not s_nodes[0].get("id"):
                    raise RuntimeError(f"No completed workflow state found in Linear team {self.team_key!r}.")
                patch["stateId"] = str(s_nodes[0]["id"])
            elif state.strip().lower() != "open":
                raise RuntimeError(f"Unsupported Linear issue state {state!r}; expected 'open' or 'closed'.")
        if patch:
            self._query(
                "mutation($id: String!, $input: IssueUpdateInput!) {"
                "  issueUpdate(id: $id, input: $input) { success issue { id identifier } }"
                "}",
                {"id": issue_uuid, "input": patch},
            )
        if blocked_by is not None:
            desired_ids = {str(blk).strip() for blk in blocked_by if str(blk).strip()}
            rel_data = self._query(
                "query($id: String!) { issue(id: $id) { inverseRelations { nodes { id type issue { identifier } } } } }",
                {"id": issue_uuid},
            )
            rel_nodes = ((rel_data.get("issue") or {}).get("inverseRelations") or {}).get("nodes") or []
            existing_map: Dict[str, str] = {}
            for rnode in rel_nodes:
                if not isinstance(rnode, dict):
                    continue
                if str(rnode.get("type") or "").strip().lower() != "blocks":
                    continue
                src_ident = str(((rnode.get("issue") or {}).get("identifier")) or "").strip()
                rel_id = str(rnode.get("id") or "").strip()
                if src_ident and rel_id:
                    existing_map[src_ident] = rel_id
            for old_ident, rel_id in existing_map.items():
                if old_ident not in desired_ids:
                    self._query(
                        "mutation($id: String!) { issueRelationDelete(id: $id) { success } }",
                        {"id": rel_id},
                    )
            for blk_ident in sorted(desired_ids - set(existing_map.keys())):
                blk_uuid = self._resolve_issue_uuid(blk_ident)
                self._query(
                    "mutation($input: IssueRelationCreateInput!) {"
                    "  issueRelationCreate(input: $input) { success }"
                    "}",
                    {"input": {"issueId": blk_uuid, "relatedIssueId": issue_uuid, "type": "blocks"}},
                )
        return self.get_issue(issue_id)

    def add_comment(self, issue_id: str, body: str) -> Dict[str, Any]:
        issue_uuid = self._resolve_issue_uuid(issue_id)
        data = self._query(
            "mutation($input: CommentCreateInput!) { commentCreate(input: $input) { success comment { id } } }",
            {"input": {"issueId": issue_uuid, "body": str(body)}},
        )
        ok = bool((data.get("commentCreate") or {}).get("success"))
        if not ok:
            raise RuntimeError(f"Linear commentCreate failed for issue {issue_id!r}.")
        return {"issue": str(issue_id).strip(), "body": str(body)}


def create_tracker(repo_root: Path, config: Any) -> LinearTrackerBackend:
    """Plugin factory required by `poweruser.tracker.load_tracker_plugin()`."""
    _ = config
    return LinearTrackerBackend(repo_root)
