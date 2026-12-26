"""Reference custom issue tracker plugin for Beads (`bd` CLI).

Copy to `scripts/beads_tracker.py` in a consumer repository and configure `.agents/rule0.json`:

    {
      "queue": {
        "tracker_backend": "custom",
        "tracker_module": "scripts/beads_tracker.py"
      }
    }

Requires the `bd` CLI on `PATH` for live commands. Pure Python standard library —
keeps external CLI adapters strictly outside `rule0/`.
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

CommandRunner = Callable[[Sequence[str], Path], str]


def default_bd_runner(cmd: Sequence[str], cwd: Path) -> str:
    """Execute `bd` without a shell and fail closed on OSError or non-zero exit status."""
    try:
        proc = subprocess.run(
            list(cmd),
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=30.0,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"Failed executing `{' '.join(cmd)}`: {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"Command `{' '.join(cmd)}` failed (exit {proc.returncode}): {detail}")
    return proc.stdout


def _extract_blocked_by(raw: Mapping[str, Any]) -> List[str]:
    direct = raw.get("blocked_by")
    found: List[str] = []
    seen: set[str] = set()
    if isinstance(direct, list):
        for item in direct:
            val = str(item).strip()
            if val and val not in seen:
                seen.add(val)
                found.append(val)
    deps = raw.get("dependencies")
    if isinstance(deps, list):
        for dep in deps:
            if not isinstance(dep, dict):
                continue
            dep_type = str(dep.get("type") or dep.get("dependency_type") or "").strip().lower()
            dep_id = str(dep.get("depends_on_id") or dep.get("id") or "").strip()
            if dep_type in ("", "blocks") and dep_id and dep_id not in seen:
                seen.add(dep_id)
                found.append(dep_id)
    return sorted(found)


def _normalize_bead(raw: Mapping[str, Any]) -> Dict[str, Any]:
    bead_id = str(raw.get("id") or "").strip()
    if not bead_id:
        raise RuntimeError(f"Beads JSON item is missing non-empty 'id': {dict(raw)!r}")
    raw_status = str(raw.get("status") or "open").strip().lower()
    state = "closed" if raw_status in ("closed", "done", "resolved") else "open"
    raw_labels = raw.get("labels") or ()
    labels = sorted(
        {
            str(lbl).strip()
            for lbl in raw_labels
            if isinstance(lbl, str) and lbl.strip()
        }
    )
    return {
        "id": bead_id,
        "number": bead_id,
        "title": str(raw.get("title") or ""),
        "body": str(raw.get("description") or raw.get("body") or ""),
        "labels": [{"name": name} for name in labels],
        "state": state,
        "html_url": "",
        "url": "",
        "blocked_by": _extract_blocked_by(raw),
    }


class BeadsTrackerBackend:
    """Beads (`bd`) CLI adapter implementing `poweruser.tracker.IssueTrackerBackend`."""

    backend_name = "beads"
    supports_prs = False

    def __init__(
        self,
        repo_root: Path,
        *,
        bd_bin: str = "bd",
        runner: Optional[CommandRunner] = None,
    ) -> None:
        self.repo_root = Path(repo_root).resolve()
        self.bd_bin = str(bd_bin).strip() or "bd"
        self.target_name = ".beads"
        self.runner: CommandRunner = runner if runner is not None else default_bd_runner

    def _run_json(self, args: Sequence[str]) -> Any:
        cmd = [self.bd_bin, *args]
        raw = self.runner(cmd, self.repo_root).strip()
        if not raw:
            return {}
        try:
            return json.loads(raw)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Beads command `{' '.join(cmd)}` emitted invalid JSON: {exc}") from exc

    def ensure_labels(self, desired: Mapping[str, Mapping[str, str]]) -> Dict[str, Any]:
        return {
            "backend": self.backend_name,
            "repo": self.target_name,
            "created": [],
            "existing_count": len(desired),
            "known_labels": sorted(desired.keys()),
        }

    def list_open_issues(self) -> List[Dict[str, Any]]:
        payload = self._run_json(["list", "--status", "open", "--json"])
        if not isinstance(payload, list):
            raise RuntimeError(f"Expected JSON list from `bd list --json`, got {type(payload).__name__}")
        return [_normalize_bead(item) for item in payload if isinstance(item, dict)]

    def get_issue(self, issue_id: str) -> Dict[str, Any]:
        clean_id = str(issue_id).strip()
        payload = self._run_json(["show", clean_id, "--json"])
        if isinstance(payload, list):
            if not payload or not isinstance(payload[0], dict):
                raise RuntimeError(f"Beads issue {clean_id!r} not found.")
            return _normalize_bead(payload[0])
        if not isinstance(payload, dict):
            raise RuntimeError(f"Expected JSON object from `bd show`, got {type(payload).__name__}")
        return _normalize_bead(payload)

    def create_issue(
        self,
        *,
        title: str,
        body: str,
        labels: Sequence[str],
        blocked_by: Sequence[str] = (),
    ) -> Dict[str, Any]:
        cmd = ["create", title, "--description", body, "--json"]
        if labels:
            cmd.extend(["--labels", ",".join(str(lbl).strip() for lbl in labels if str(lbl).strip())])
        payload = self._run_json(cmd)
        if not isinstance(payload, dict):
            raise RuntimeError(f"Expected JSON object from `bd create --json`, got {type(payload).__name__}")
        created = _normalize_bead(payload)
        blocker_ids = [str(blk).strip() for blk in blocked_by if str(blk).strip()]
        for blk_id in blocker_ids:
            self.runner([self.bd_bin, "dep", "add", created["id"], blk_id, "--type", "blocks"], self.repo_root)
        if blocker_ids:
            created["blocked_by"] = sorted(set(blocker_ids))
        return created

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
        clean_id = str(issue_id).strip()
        if state is not None:
            clean_state = state.strip().lower()
            if clean_state == "closed":
                self.runner([self.bd_bin, "close", clean_id], self.repo_root)
            elif clean_state == "open":
                self.runner([self.bd_bin, "update", clean_id, "--status", "open"], self.repo_root)
            else:
                raise RuntimeError(f"Unsupported Beads state {state!r}; expected 'open' or 'closed'.")
        update_args: List[str] = ["update", clean_id]
        has_update = False
        if title is not None:
            update_args.extend(["--title", title])
            has_update = True
        if body is not None:
            update_args.extend(["--description", body])
            has_update = True
        if labels is not None:
            update_args.extend(["--set-labels", ",".join(str(lbl).strip() for lbl in labels if str(lbl).strip())])
            has_update = True
        if has_update:
            self.runner([self.bd_bin, *update_args], self.repo_root)
        if blocked_by is not None:
            current = self.get_issue(clean_id)
            existing_blockers = {str(b).strip() for b in (current.get("blocked_by") or []) if str(b).strip()}
            desired_blockers = {str(b).strip() for b in blocked_by if str(b).strip()}
            for old_blk in sorted(existing_blockers - desired_blockers):
                self.runner([self.bd_bin, "dep", "remove", clean_id, old_blk], self.repo_root)
            for new_blk in sorted(desired_blockers - existing_blockers):
                self.runner([self.bd_bin, "dep", "add", clean_id, new_blk, "--type", "blocks"], self.repo_root)
        return self.get_issue(clean_id)

    def add_comment(self, issue_id: str, body: str) -> Dict[str, Any]:
        clean_id = str(issue_id).strip()
        self.runner([self.bd_bin, "comments", "add", clean_id, str(body)], self.repo_root)
        return {"issue": clean_id, "body": str(body)}


def create_tracker(repo_root: Path, config: Any) -> BeadsTrackerBackend:
    """Plugin factory required by `poweruser.tracker.load_tracker_plugin()`."""
    _ = config
    return BeadsTrackerBackend(repo_root)
