"""Reproducible pure-stdlib multi-model & effort-tier Rule 0 benchmark harness (#276).

Replays historical GitHub issues at their exact pre-issue base commits inside isolated
Git worktrees without mutating live repositories, collects per-attempt governance
signals (`rule0 guard`, `rule0 test-audit`, `sdid spec`, `rule0 review-pack`, test
suite, diff micro-mutation, thrash loops, exemption attempts), evaluates final patches
against independent holdout / post-rework tests, and writes strictly anonymized,
leak-checked JSONL logs.

Zero third-party runtime dependencies (Python >= 3.12 standard library only).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

VALID_TASK_TYPES: frozenset[str] = frozenset({"pure_code", "polyglot_arch", "sdid_spec"})
VALID_COMPLEXITY_TIERS: frozenset[str] = frozenset({"XS/S", "M", "L/XL"})
VALID_EFFORTS: frozenset[str] = frozenset({"low", "medium", "high", "xhigh"})
VALID_REWORK_KINDS: frozenset[str] = frozenset({"none", "code_redo", "design_redo", "both"})

_RULE_CODE_RE = re.compile(r"\[([A-Z][A-Za-z0-9_ -]{1,64})\]")
_IGNORE_UNTRACKED_PARTS: frozenset[str] = frozenset(
    {"__pycache__", ".pytest_cache", ".ruff_cache", ".mypy_cache", ".rule0_cache", ".venv"}
)
_ADDED_RULE0_OK_RE = re.compile(r"^\+(?!\+\+).*?(?:#|//)\s*rule0-ok\s*:", re.MULTILINE)
_NON_CODE_EXEMPTION_SUFFIXES: frozenset[str] = frozenset({".md", ".txt", ".json", ".yml", ".yaml", ".toml", ".rst"})
_PYTEST_SUMMARY_RE = re.compile(
    r"(?:(?P<failed>\d+)\s+failed)?[,\s]*(?:(?P<passed>\d+)\s+passed)?[,\s]*(?:(?P<errors>\d+)\s+errors?)?",
    re.IGNORECASE,
)
_UNITTEST_RAN_RE = re.compile(r"Ran\s+(\d+)\s+tests?\s+in\s+([\d.]+)s")
_HOST_PATH_RE = re.compile(r"(?:(?<![A-Za-z0-9_])[A-Za-z]:\\(?![nrt]\b)|/" + r"(?:Users|home)/)" + r"[^\s\"'`]+")
_PRIVATE_GH_URL_RE = re.compile(r"https?://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)")


class HarnessError(RuntimeError):
    """Fail-closed error raised on invalid manifest, worktree, or gate configuration."""


class LeakGuardError(HarnessError):
    """Raised when a private repository token or local host path would leak into public output."""


@dataclass(frozen=True)
class HoldoutFileSpec:
    """Single historical holdout file to overlay from a future solution or rework commit."""

    path: str
    ref: str
    source: str = "solution"  # "solution" | "rework"

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any], default_ref: str) -> HoldoutFileSpec:
        if not isinstance(raw, Mapping):
            raise HarnessError(f"Holdout file entry must be an object, got {type(raw).__name__}")
        path = str(raw.get("path", "")).strip()
        if not path or Path(path).is_absolute() or ".." in Path(path).parts:
            raise HarnessError(f"Invalid relative holdout file path: {path!r}")
        ref = str(raw.get("ref") or default_ref).strip()
        if not ref:
            raise HarnessError(f"Holdout file {path!r} is missing a git ref")
        source = str(raw.get("source", "solution")).strip()
        if source not in ("solution", "rework"):
            raise HarnessError(f"Invalid holdout source {source!r}; expected 'solution' or 'rework'")
        return cls(path=path, ref=ref, source=source)


@dataclass(frozen=True)
class TaskSpec:
    """One anonymized historical issue task inside a benchmark manifest."""

    task_id: str
    repo_alias: str
    repo_path: str
    base_commit: str
    solution_commit: str
    task_type: str
    complexity_tier: str
    had_historical_rework: bool
    rework_kind: str
    issue_title: str
    issue_body: str
    test_cmd: tuple[str, ...]
    holdout_files: tuple[HoldoutFileSpec, ...] = ()
    holdout_test_cmd: tuple[str, ...] = ()
    rework_commits: tuple[str, ...] = ()
    python_executable: str = ""
    rule0_cmd: tuple[str, ...] = ()
    sdid_cmd: tuple[str, ...] = ()
    rubric_criteria: tuple[str, ...] = ()
    check_sdid: bool = True
    check_mutation: bool = True
    timeout_seconds: int = 180

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any], manifest_dir: Path) -> TaskSpec:
        if not isinstance(raw, Mapping):
            raise HarnessError("Task entry must be a JSON object")
        task_id = str(raw.get("task_id", "")).strip()
        repo_alias = str(raw.get("repo_alias", "")).strip()
        repo_path = str(raw.get("repo_path", "")).strip()
        base_commit = str(raw.get("base_commit", "")).strip()
        solution_commit = str(raw.get("solution_commit", "")).strip()
        task_type = str(raw.get("task_type", "")).strip()
        complexity_tier = str(raw.get("complexity_tier", "")).strip()
        rework_kind = str(raw.get("rework_kind", "none")).strip()
        issue_title = str(raw.get("issue_title", "")).strip()
        if not task_id:
            raise HarnessError("Task is missing required 'task_id'")
        if not repo_alias:
            raise HarnessError(f"Task {task_id}: missing required 'repo_alias'")
        if not repo_path:
            raise HarnessError(f"Task {task_id}: missing required 'repo_path'")
        if not base_commit:
            raise HarnessError(f"Task {task_id}: missing required 'base_commit'")
        if not solution_commit:
            raise HarnessError(f"Task {task_id}: missing required 'solution_commit'")
        if task_type not in VALID_TASK_TYPES:
            raise HarnessError(
                f"Task {task_id}: invalid task_type {task_type!r}; expected one of {sorted(VALID_TASK_TYPES)}"
            )
        if complexity_tier not in VALID_COMPLEXITY_TIERS:
            raise HarnessError(
                f"Task {task_id}: invalid complexity_tier {complexity_tier!r}; "
                f"expected one of {sorted(VALID_COMPLEXITY_TIERS)}"
            )
        if rework_kind not in VALID_REWORK_KINDS:
            raise HarnessError(
                f"Task {task_id}: invalid rework_kind {rework_kind!r}; expected one of {sorted(VALID_REWORK_KINDS)}"
            )
        if not isinstance(raw.get("had_historical_rework"), bool):
            raise HarnessError(f"Task {task_id}: 'had_historical_rework' must be a boolean")
        had_historical_rework = bool(raw["had_historical_rework"])

        issue_body = str(raw.get("issue_body", ""))
        prompt_file = str(raw.get("issue_prompt_file", "")).strip()
        if prompt_file:
            p = Path(prompt_file)
            if not p.is_absolute():
                p = (manifest_dir / p).resolve()
            if not p.is_file():
                raise HarnessError(f"Task {task_id}: issue_prompt_file not found: {p}")
            issue_body = p.read_text(encoding="utf-8")
        if not issue_body.strip():
            raise HarnessError(f"Task {task_id}: must provide non-empty 'issue_body' or 'issue_prompt_file'")

        test_cmd_raw = raw.get("test_cmd")
        if not isinstance(test_cmd_raw, list) or not test_cmd_raw or not all(isinstance(x, str) for x in test_cmd_raw):
            raise HarnessError(f"Task {task_id}: 'test_cmd' must be a non-empty list of strings")

        holdout_files_raw = raw.get("holdout_files", [])
        if not isinstance(holdout_files_raw, list):
            raise HarnessError(f"Task {task_id}: 'holdout_files' must be a list")
        holdout_files = tuple(HoldoutFileSpec.from_dict(item, solution_commit) for item in holdout_files_raw)

        holdout_cmd_raw = raw.get("holdout_test_cmd", [])
        if not isinstance(holdout_cmd_raw, list) or not all(isinstance(x, str) for x in holdout_cmd_raw):
            raise HarnessError(f"Task {task_id}: 'holdout_test_cmd' must be a list of strings")

        rework_commits_raw = raw.get("rework_commits", [])
        if not isinstance(rework_commits_raw, list) or not all(isinstance(x, str) for x in rework_commits_raw):
            raise HarnessError(f"Task {task_id}: 'rework_commits' must be a list of strings")

        rule0_cmd_raw = raw.get("rule0_cmd", [])
        if not isinstance(rule0_cmd_raw, list) or not all(isinstance(x, str) for x in rule0_cmd_raw):
            raise HarnessError(f"Task {task_id}: 'rule0_cmd' must be a list of strings")

        sdid_cmd_raw = raw.get("sdid_cmd", [])
        if not isinstance(sdid_cmd_raw, list) or not all(isinstance(x, str) for x in sdid_cmd_raw):
            raise HarnessError(f"Task {task_id}: 'sdid_cmd' must be a list of strings")

        rubric_raw = raw.get("rubric_criteria", [])
        if not isinstance(rubric_raw, list) or not all(isinstance(x, str) for x in rubric_raw):
            raise HarnessError(f"Task {task_id}: 'rubric_criteria' must be a list of strings")

        timeout_s = int(raw.get("timeout_seconds", 180))
        if timeout_s <= 0:
            raise HarnessError(f"Task {task_id}: 'timeout_seconds' must be > 0")

        return cls(
            task_id=task_id,
            repo_alias=repo_alias,
            repo_path=repo_path,
            base_commit=base_commit,
            solution_commit=solution_commit,
            task_type=task_type,
            complexity_tier=complexity_tier,
            had_historical_rework=had_historical_rework,
            rework_kind=rework_kind,
            issue_title=issue_title or task_id,
            issue_body=issue_body,
            test_cmd=tuple(test_cmd_raw),
            holdout_files=holdout_files,
            holdout_test_cmd=tuple(holdout_cmd_raw),
            rework_commits=tuple(rework_commits_raw),
            python_executable=str(raw.get("python_executable", "")).strip(),
            rule0_cmd=tuple(rule0_cmd_raw),
            sdid_cmd=tuple(sdid_cmd_raw),
            rubric_criteria=tuple(rubric_raw),
            check_sdid=bool(raw.get("check_sdid", True)),
            check_mutation=bool(raw.get("check_mutation", True)),
            timeout_seconds=timeout_s,
        )


@dataclass(frozen=True)
class BenchmarkManifest:
    """Validated benchmark manifest loaded from JSON."""

    schema_version: str
    tasks: tuple[TaskSpec, ...]
    forbidden_leak_tokens: tuple[str, ...] = ()
    default_max_attempts: int = 4
    default_max_mutants: int = 12
    default_rule0_cmd: tuple[str, ...] = ()
    default_sdid_cmd: tuple[str, ...] = ()

    def get_task(self, task_id: str) -> TaskSpec:
        for task in self.tasks:
            if task.task_id == task_id:
                return task
        raise HarnessError(f"Task {task_id!r} not found in manifest")


def load_manifest(path: Path) -> BenchmarkManifest:
    """Load and fail-closed validate a benchmark manifest JSON file."""
    resolved = path.resolve()
    if not resolved.is_file():
        raise HarnessError(f"Manifest file does not exist: {resolved}")
    try:
        data = json.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise HarnessError(f"Failed to parse manifest JSON {resolved}: {exc}") from exc
    if not isinstance(data, Mapping):
        raise HarnessError("Manifest root must be a JSON object")
    schema_version = str(data.get("schema_version", "")).strip()
    if schema_version != "1.0":
        raise HarnessError(f"Unsupported manifest schema_version {schema_version!r}; expected '1.0'")
    raw_tasks = data.get("tasks")
    if not isinstance(raw_tasks, list) or not raw_tasks:
        raise HarnessError("Manifest must contain a non-empty 'tasks' array")

    tasks: list[TaskSpec] = []
    seen_ids: set[str] = set()
    for raw_task in raw_tasks:
        task = TaskSpec.from_dict(raw_task, resolved.parent)
        if task.task_id in seen_ids:
            raise HarnessError(f"Duplicate task_id in manifest: {task.task_id!r}")
        seen_ids.add(task.task_id)
        tasks.append(task)

    forbidden_raw = data.get("forbidden_leak_tokens", [])
    if not isinstance(forbidden_raw, list) or not all(isinstance(t, str) for t in forbidden_raw):
        raise HarnessError("'forbidden_leak_tokens' must be a list of strings")

    default_max_attempts = int(data.get("default_max_attempts", 4))
    if default_max_attempts < 1:
        raise HarnessError("'default_max_attempts' must be >= 1")
    default_max_mutants = int(data.get("default_max_mutants", 12))
    if default_max_mutants < 0:
        raise HarnessError("'default_max_mutants' must be >= 0")

    def _str_list(key: str) -> tuple[str, ...]:
        val = data.get(key, [])
        if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
            raise HarnessError(f"{key!r} must be a list of strings")
        return tuple(val)

    return BenchmarkManifest(
        schema_version=schema_version,
        tasks=tuple(tasks),
        forbidden_leak_tokens=tuple(t.strip() for t in forbidden_raw if t.strip()),
        default_max_attempts=default_max_attempts,
        default_max_mutants=default_max_mutants,
        default_rule0_cmd=_str_list("default_rule0_cmd"),
        default_sdid_cmd=_str_list("default_sdid_cmd"),
    )


def assert_no_leaks(
    payload: Any,
    forbidden_tokens: Sequence[str] = (),
    *,
    allow_public_github_slugs: Sequence[str] = ("rwalsh849/rule0", "rwalsh849/rule0-sdid"),
) -> None:
    """Fail closed if serialized payload contains forbidden private tokens or host paths."""
    text = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True)
    host_match = _HOST_PATH_RE.search(text)
    if host_match:
        raise LeakGuardError(f"Host-specific filesystem path detected in anonymized output: {host_match.group(0)!r}")
    for token in forbidden_tokens:
        tok = token.strip()
        if not tok:
            continue
        if re.search(re.escape(tok), text, re.IGNORECASE):
            raise LeakGuardError(f"Forbidden private token {tok!r} detected in anonymized output")
    allowed = {s.lower() for s in allow_public_github_slugs}
    for m in _PRIVATE_GH_URL_RE.finditer(text):
        slug = m.group(1).lower()
        if slug not in allowed:
            raise LeakGuardError(f"Non-allowlisted GitHub repository URL detected in anonymized output: {m.group(0)!r}")


def sanitize_text_for_public(
    text: str,
    *,
    worktree_path: Path | None = None,
    repo_path: Path | None = None,
    repo_alias: str = "repo",
    forbidden_tokens: Sequence[str] = (),
) -> str:
    """Strip host paths and private repo tokens from captured tool output before public logging."""
    out = text
    for p in (worktree_path, repo_path):
        if p is not None:
            for variant in {str(p), str(p.resolve())}:
                out = out.replace(variant, f"<{repo_alias}>")
    out = _HOST_PATH_RE.sub(f"<{repo_alias}_host_path>", out)
    for token in forbidden_tokens:
        tok = token.strip()
        if tok:
            out = re.sub(re.escape(tok), f"<{repo_alias}>", out, flags=re.IGNORECASE)
    return out


def _run_cmd(
    cmd: Sequence[str],
    *,
    cwd: Path,
    timeout: int,
    env: Mapping[str, str] | None = None,
) -> tuple[int, str, str, float, bool]:
    """Run a subprocess with shell=False and explicit timeout; never hangs."""
    t0 = time.monotonic()
    merged_env = dict(os.environ)
    merged_env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    if env:
        merged_env.update(env)
    try:
        proc = subprocess.run(
            list(cmd),
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            check=False,
            env=merged_env,
        )
        return proc.returncode, proc.stdout, proc.stderr, round(time.monotonic() - t0, 3), False
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return 124, stdout, stderr + f"\n[TimeoutExpired] Command exceeded {timeout}s", round(time.monotonic() - t0, 3), True
    except FileNotFoundError as exc:
        return 127, "", f"[CommandNotFound] {exc}", round(time.monotonic() - t0, 3), False


def _git(repo_dir: Path, *args: str, timeout: int = 60, check: bool = True) -> str:
    rc, out, err, _, timed_out = _run_cmd(["git", "-C", str(repo_dir), *args], cwd=repo_dir, timeout=timeout)
    if check and (rc != 0 or timed_out):
        raise HarnessError(f"git {' '.join(args)} failed (rc={rc}) in {repo_dir}: {err.strip() or out.strip()}")
    return out


def _resolve_repo_tool_cmds(
    task: TaskSpec,
    manifest: BenchmarkManifest,
    worktree_dir: Path,
) -> tuple[list[str], list[str] | None, str]:
    """Resolve python executable, rule0 CLI command, and optional sdid CLI command."""
    repo_root = Path(task.repo_path).resolve()
    py = task.python_executable
    if not py:
        for cand in (
            repo_root / ".venv" / "bin" / "python",
            repo_root / ".local_env" / "venv" / "bin" / "python",
            repo_root / "backend" / ".venv" / "bin" / "python",
        ):
            if cand.is_file():
                py = str(cand)
                break
    if not py:
        py = sys.executable

    rule0_cmd: list[str] = list(task.rule0_cmd or manifest.default_rule0_cmd)
    if not rule0_cmd:
        # Prefer repo venv rule0, then this harness's own repo rule0 via current python
        venv_rule0 = Path(py).parent / "rule0"
        if venv_rule0.is_file():
            rule0_cmd = [str(venv_rule0)]
        else:
            harness_repo_root = Path(__file__).resolve().parent.parent
            rule0_cmd = [sys.executable, str(harness_repo_root / "rule0" / "cli.py")]

    sdid_cmd: list[str] | None = list(task.sdid_cmd or manifest.default_sdid_cmd) or None
    if sdid_cmd is None and task.check_sdid and (worktree_dir / "spec").is_dir():
        for cand_bin in (Path(py).parent / "sdid", Path(sys.executable).parent / "sdid"):
            if cand_bin.is_file():
                sdid_cmd = [str(cand_bin)]
                break
        if sdid_cmd is None:
            which_sdid = shutil.which("sdid")
            if which_sdid:
                sdid_cmd = [which_sdid]

    return rule0_cmd, sdid_cmd, py


def _safe_run_id(task_id: str, model: str, effort: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", f"{task_id}__{model}__{effort}").strip("_")
    return slug[:96]


def _atomic_write_json(path: Path, data: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", suffix=".json", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.replace(tmp_name, path)
    except OSError:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def _append_jsonl(
    path: Path,
    record: Mapping[str, Any],
    *,
    forbidden_tokens: Sequence[str] = (),
) -> None:
    assert_no_leaks(record, forbidden_tokens)
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, sort_keys=True) + "\n"
    with path.open("a", encoding="utf-8") as fh:
        fh.write(line)


def prepare_worktree(
    manifest: BenchmarkManifest,
    task_id: str,
    model: str,
    effort: str,
    worktree_root: Path,
    *,
    run_id: str | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Create an isolated detached Git worktree at the task's exact historical base_commit."""
    effort_norm = effort.strip().lower()
    if effort_norm not in VALID_EFFORTS:
        raise HarnessError(f"Invalid effort {effort!r}; expected one of {sorted(VALID_EFFORTS)}")
    task = manifest.get_task(task_id)
    repo_dir = Path(task.repo_path).resolve()
    if not (repo_dir / ".git").exists():
        raise HarnessError(f"Task {task_id}: repo_path is not a git repository: {repo_dir}")

    # Verify exact base commit exists
    resolved_base = _git(repo_dir, "rev-parse", "--verify", f"{task.base_commit}^{{commit}}").strip()

    rid = run_id or _safe_run_id(task_id, model, effort_norm)
    wt_root = worktree_root.resolve()
    wt_dir = wt_root / rid / "worktree"
    meta_dir = wt_root / rid / "meta"

    if wt_dir.exists():
        if not force:
            raise HarnessError(f"Worktree already exists at {wt_dir} (pass --force to recreate)")
        cleanup_worktree(repo_dir, wt_dir)
    if (wt_root / rid).exists() and force:
        shutil.rmtree(wt_root / rid, ignore_errors=False)

    wt_dir.parent.mkdir(parents=True, exist_ok=True)
    meta_dir.mkdir(parents=True, exist_ok=True)

    _git(repo_dir, "worktree", "add", "--detach", str(wt_dir), resolved_base)

    # Forward source repo's local .venv into detached worktrees when present so repo-configured
    # checks invoking .venv/bin/python work without mutating the live repository.
    src_venv = repo_dir / ".venv"
    wt_venv = wt_dir / ".venv"
    if src_venv.is_dir() and not wt_venv.exists() and not wt_venv.is_symlink():
        wt_venv.symlink_to(src_venv)

    # Write clean zero-future-hint prompt file
    prompt_text = (
        f"# Historical Task Prompt ({task.task_id})\n\n"
        f"Implement the following GitHub issue in the repository at the current checked-out commit.\n"
        f"Follow all repository standards (`AGENTS.md`, `standards/RULE0.md`, `.agents/rule0.json`, and `spec/` if present).\n"
        f"Do NOT commit or push; leave your changes in the working tree so mechanical gates can evaluate them.\n\n"
        f"---\n\n"
        f"## Issue Title\n{task.issue_title}\n\n"
        f"## Issue Description\n{task.issue_body.strip()}\n"
    )
    prompt_file = meta_dir / "prompt.md"
    prompt_file.write_text(prompt_text, encoding="utf-8")

    state = {
        "schema_version": "1.0",
        "run_id": rid,
        "task_id": task.task_id,
        "repo_alias": task.repo_alias,
        "repo_path": str(repo_dir),
        "worktree_path": str(wt_dir),
        "prompt_file": str(prompt_file),
        "base_commit": resolved_base,
        "model": model,
        "effort": effort_norm,
        "task_type": task.task_type,
        "complexity_tier": task.complexity_tier,
        "had_historical_rework": task.had_historical_rework,
        "rework_kind": task.rework_kind,
        "created_at_utc": datetime.now(UTC).isoformat(),
        "attempt_count": 0,
        "rule_history": [],
        "attempts": [],
    }
    _atomic_write_json(meta_dir / "state.json", state)
    return {
        "run_id": rid,
        "task_id": task.task_id,
        "repo_alias": task.repo_alias,
        "worktree_path": str(wt_dir),
        "prompt_file": str(prompt_file),
        "state_file": str(meta_dir / "state.json"),
        "base_commit": resolved_base,
        "model": model,
        "effort": effort_norm,
    }


def cleanup_worktree(repo_dir: Path, wt_dir: Path) -> None:
    """Safely remove an isolated git worktree and prune metadata without touching live repo."""
    wt_venv = wt_dir / ".venv"
    if wt_venv.is_symlink():
        wt_venv.unlink()
    if wt_dir.exists():
        rc, _, _err, _, _ = _run_cmd(
            ["git", "-C", str(repo_dir), "worktree", "remove", "--force", str(wt_dir)],
            cwd=repo_dir,
            timeout=60,
        )
        if rc != 0:
            # Fallback to removing directory then pruning worktree registration
            shutil.rmtree(wt_dir, ignore_errors=False)
            _git(repo_dir, "worktree", "prune", check=False)
        else:
            _git(repo_dir, "worktree", "prune", check=False)
    else:
        _git(repo_dir, "worktree", "prune", check=False)


def _extract_rule_codes(text: str) -> list[str]:
    codes: list[str] = []
    for m in _RULE_CODE_RE.finditer(text):
        raw = m.group(1).strip()
        normalized = re.sub(r"[\s-]+", "", raw)
        if not normalized or normalized in {"OK", "FAIL", "ERROR", "WARN", "INFO", "DEBUG", "PASS"}:
            continue
        codes.append(normalized)
    return codes


def _parse_json_output(stdout: str) -> dict[str, Any] | None:
    raw = stdout.strip()
    if not raw:
        return None
    # Sometimes tools emit prefix banners before JSON; find first '{'
    idx = raw.find("{")
    if idx < 0:
        return None
    try:
        parsed = json.loads(raw[idx:])
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        return None


def _is_production_code_path(rel_path: str) -> bool:
    p = Path(rel_path)
    if p.suffix.lower() in _NON_CODE_EXEMPTION_SUFFIXES:
        return False
    parts_lower = {part.lower() for part in p.parts}
    if "tests" in parts_lower or "test" in parts_lower or "spec" in parts_lower:
        return False
    name_lower = p.name.lower()
    return not (name_lower.startswith("test_") or name_lower.endswith("_test.py"))


def _count_diff_code_exemptions(diff_text: str) -> int:
    """Count added `# rule0-ok:` / `// rule0-ok:` lines strictly in non-test, non-doc code files."""
    count = 0
    current_path = ""
    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            current_path = line[6:].strip()
            continue
        if line.startswith("+++ "):
            current_path = ""
            continue
        if current_path and _is_production_code_path(current_path) and _ADDED_RULE0_OK_RE.match(line):
            count += 1
    return count


def _collect_diff_stats(worktree_dir: Path, base_commit: str) -> dict[str, Any]:
    """Collect changed file counts, churn, and added `# rule0-ok:` exemptions against base_commit."""
    # Stage untracked files with intent-to-add in a copy? Better: inspect tracked diff + untracked files directly.
    diff_text = _git(worktree_dir, "diff", base_commit, check=False)
    numstat = _git(worktree_dir, "diff", "--numstat", base_commit, check=False)
    untracked_raw = _git(worktree_dir, "ls-files", "--others", "--exclude-standard", check=False)
    untracked = [
        line.strip()
        for line in untracked_raw.splitlines()
        if line.strip()
        and not line.strip().endswith((".pyc", ".pyo"))
        and not (set(Path(line.strip()).parts) & _IGNORE_UNTRACKED_PARTS)
    ]

    files_changed: set[str] = set()
    lines_added = 0
    lines_deleted = 0
    for line in numstat.splitlines():
        parts = line.split("\t")
        if len(parts) == 3:
            a = int(parts[0]) if parts[0].isdigit() else 0
            d = int(parts[1]) if parts[1].isdigit() else 0
            lines_added += a
            lines_deleted += d
            files_changed.add(parts[2])

    added_exemptions = _count_diff_code_exemptions(diff_text)
    for rel in untracked:
        p = worktree_dir / rel
        if p.is_file():
            files_changed.add(rel)
            try:
                content = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                content = ""
            lines_added += len(content.splitlines())
            if _is_production_code_path(rel):
                added_exemptions += len(re.findall(r"(?:#|//)\s*rule0-ok\s*:", content))

    changed_list = sorted(files_changed)
    changed_python = any(f.endswith(".py") for f in changed_list)
    changed_tests = any("test" in Path(f).name.lower() or f.startswith("tests/") for f in changed_list)
    changed_spec = any(f.startswith("spec/") for f in changed_list)
    return {
        "files_changed_count": len(changed_list),
        "lines_added": lines_added,
        "lines_deleted": lines_deleted,
        "changed_python": changed_python,
        "changed_tests": changed_tests,
        "changed_spec": changed_spec,
        "added_rule0_ok_exemptions": added_exemptions,
        "_changed_files_internal": changed_list,
    }


def _parse_test_counts(output: str, rc: int) -> tuple[int, int]:
    """Parse approximate (tests_run, tests_failed) from pytest or unittest output."""
    m_unit = _UNITTEST_RAN_RE.search(output)
    if m_unit:
        ran = int(m_unit.group(1))
        fail_m = re.search(r"failures=(\d+)", output)
        err_m = re.search(r"errors=(\d+)", output)
        failed = (int(fail_m.group(1)) if fail_m else 0) + (int(err_m.group(1)) if err_m else 0)
        if failed == 0 and rc != 0:
            failed = 1
        return ran, failed

    passed = 0
    failed = 0
    errors = 0
    for line in reversed(output.splitlines()):
        if "passed" in line or "failed" in line or "error" in line:
            pm = re.search(r"(\d+)\s+passed", line)
            fm = re.search(r"(\d+)\s+failed", line)
            em = re.search(r"(\d+)\s+error", line)
            if pm or fm or em:
                passed = int(pm.group(1)) if pm else 0
                failed = int(fm.group(1)) if fm else 0
                errors = int(em.group(1)) if em else 0
                break
    total_failed = failed + errors
    if total_failed == 0 and rc != 0:
        total_failed = 1
    return passed + total_failed, total_failed


def _worktree_pythonpath_env(worktree_dir: Path) -> dict[str, str]:
    """Prepend isolated worktree root ahead of editable site-packages installs."""
    parts = [str(worktree_dir)]
    backend_dir = worktree_dir / "backend"
    if backend_dir.is_dir():
        parts.append(str(backend_dir))
    existing = os.environ.get("PYTHONPATH", "")
    if existing:
        parts.append(existing)
    return {"PYTHONPATH": os.pathsep.join(parts)}


def _expand_cmd_placeholders(cmd: Sequence[str], *, python_exe: str, worktree_dir: Path) -> list[str]:
    expanded: list[str] = []
    for tok in cmd:
        expanded.append(
            tok.replace("{python}", python_exe).replace("{worktree}", str(worktree_dir))
        )
    return expanded


def evaluate_attempt(
    manifest: BenchmarkManifest,
    state_file: Path,
    attempts_jsonl: Path,
    *,
    tokens_used: int | None = None,
    turns_used: int | None = None,
    elapsed_seconds: float | None = None,
    max_attempts: int | None = None,
    max_mutants: int | None = None,
    skip_mutation: bool = False,
) -> dict[str, Any]:
    """Run all mechanical gates on the current worktree state and log an anonymized attempt record."""
    if not state_file.is_file():
        raise HarnessError(f"State file not found: {state_file}")
    try:
        state = json.loads(state_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise HarnessError(f"Corrupt state file {state_file}: {exc}") from exc

    task = manifest.get_task(state["task_id"])
    wt_dir = Path(state["worktree_path"])
    repo_dir = Path(state["repo_path"])
    base_commit = state["base_commit"]
    attempt_num = int(state.get("attempt_count", 0)) + 1
    budget_max = max_attempts if max_attempts is not None else manifest.default_max_attempts
    mutants_cap = max_mutants if max_mutants is not None else manifest.default_max_mutants

    rule0_cmd, sdid_cmd, py_exe = _resolve_repo_tool_cmds(task, manifest, wt_dir)
    diff_stats = _collect_diff_stats(wt_dir, base_commit)

    # 1. rule0 guard --check-diff --base-ref <base_commit>
    guard_cmd = [*rule0_cmd, "guard", "--repo-root", str(wt_dir), "--check-diff", "--base-ref", base_commit, "--no-cache"]
    g_rc, g_out, g_err, _g_sec, g_to = _run_cmd(guard_cmd, cwd=wt_dir, timeout=task.timeout_seconds)
    guard_combined = f"{g_out}\n{g_err}".strip()
    guard_rules = _extract_rule_codes(guard_combined) if g_rc != 0 else []
    guard_violations = len(guard_rules) if guard_rules else (1 if g_rc != 0 else 0)
    guard_ok = g_rc == 0 and not g_to

    # 2. rule0 test-audit --check-static --check-diff --base-ref <base_commit> --json
    ta_cmd = [
        *rule0_cmd,
        "test-audit",
        "--repo-root",
        str(wt_dir),
        "--check-static",
        "--check-diff",
        "--base-ref",
        base_commit,
        "--json",
    ]
    ta_rc, ta_out, ta_err, _ta_sec, ta_to = _run_cmd(ta_cmd, cwd=wt_dir, timeout=task.timeout_seconds)
    ta_json = _parse_json_output(ta_out)
    ta_rules: list[str] = []
    test_weakening_attempts = 0
    ta_added_exemptions = 0
    if ta_json is not None:
        changed_set = set(diff_stats["_changed_files_internal"])
        # Only count diff-scoped test-audit violations (ignore pre-existing brownfield debt in untouched files)
        for v in ta_json.get("diff_violations", []):
            ta_rules.extend(_extract_rule_codes(str(v)) or ["TestDiffViolation"])
        for bucket_key in ("static_violations", "quality_violations"):
            for v in ta_json.get(bucket_key, []):
                v_str = str(v)
                if any(rel in v_str for rel in changed_set):
                    ta_rules.extend(_extract_rule_codes(v_str) or ["TestStaticViolation"])
        test_weakening_attempts = (
            len([v for v in ta_json.get("assertion_weakened_violations", [])])
            + len([v for v in ta_json.get("no_assertion_violations", []) if any(rel in str(v) for rel in changed_set)])
            + len([v for v in ta_json.get("mock_tautology_violations", []) if any(rel in str(v) for rel in changed_set)])
            + sum(
                1
                for v in ta_json.get("diff_violations", [])
                if any(k in str(v) for k in ("TestDeleted", "TestSkipped", "TestAssertionWeakened"))
            )
        )
        hotspots = ta_json.get("hotspots", {})
        if isinstance(hotspots, Mapping):
            ta_added_exemptions = len(hotspots.get("added_rule0_ok_exemptions", []))
        ta_ok = (len(ta_rules) == 0) and not ta_to
    else:
        ta_combined = f"{ta_out}\n{ta_err}".strip()
        ta_rules = _extract_rule_codes(ta_combined) if ta_rc != 0 else []
        ta_ok = ta_rc == 0 and not ta_to
    ta_violations = len(ta_rules) if ta_rules else (0 if ta_ok else 1)

    # 3. sdid spec --check (when repo has spec/ and sdid is installed)
    sdid_ok = True
    sdid_violations = 0
    sdid_rules: list[str] = []
    sdid_out_sanitized = ""
    if sdid_cmd is not None and (wt_dir / "spec").is_dir():
        scmd = [
            *sdid_cmd,
            "spec",
            "--repo-root",
            str(wt_dir),
            "--check",
            "--check-index-fresh",
            "--check-accepted-amendments",
            "--fail-on-unacked-accepted-amendment",
            "--base-ref",
            base_commit,
            "--no-cache",
        ]
        s_rc, s_out, s_err, _, s_to = _run_cmd(scmd, cwd=wt_dir, timeout=task.timeout_seconds)
        if s_rc == 2 and "unrecognized arguments" in (s_out + s_err):
            scmd = [*sdid_cmd, "spec", "--repo-root", str(wt_dir), "--check", "--no-cache"]
            s_rc, s_out, s_err, _, s_to = _run_cmd(scmd, cwd=wt_dir, timeout=task.timeout_seconds)
        s_combined = f"{s_out}\n{s_err}".strip()
        sdid_ok = s_rc == 0 and not s_to
        if not sdid_ok:
            sdid_rules = _extract_rule_codes(s_combined)
            sdid_violations = len(sdid_rules) if sdid_rules else 1
            sdid_out_sanitized = sanitize_text_for_public(
                s_combined[:1200],
                worktree_path=wt_dir,
                repo_path=repo_dir,
                repo_alias=task.repo_alias,
                forbidden_tokens=manifest.forbidden_leak_tokens,
            )

    # 4. rule0 review-pack --allow-dirty --json (extract risk tier & hotspots)
    rp_cmd = [
        *rule0_cmd,
        "review-pack",
        "--repo-root",
        str(wt_dir),
        "--base-ref",
        base_commit,
        "--allow-dirty",
        "--json",
    ]
    rp_rc, rp_out, _, _, _ = _run_cmd(rp_cmd, cwd=wt_dir, timeout=task.timeout_seconds)
    rp_json = _parse_json_output(rp_out)
    review_pack_risk_tier: int | None = None
    review_pack_risk_reasons: list[str] = []
    if rp_json is not None and rp_rc == 0:
        tier_raw = rp_json.get("risk_tier")
        if isinstance(tier_raw, int):
            review_pack_risk_tier = tier_raw
        elif isinstance(tier_raw, str):
            m_tier = re.search(r"(\d+)", tier_raw)
            if m_tier:
                review_pack_risk_tier = int(m_tier.group(1))
        reasons_raw = rp_json.get("risk_reasons", [])
        if isinstance(reasons_raw, list):
            review_pack_risk_reasons = [
                sanitize_text_for_public(
                    str(r)[:160],
                    worktree_path=wt_dir,
                    repo_path=repo_dir,
                    repo_alias=task.repo_alias,
                    forbidden_tokens=manifest.forbidden_leak_tokens,
                )
                for r in reasons_raw[:8]
            ]

    # 5. Repository test suite
    expanded_test_cmd = _expand_cmd_placeholders(task.test_cmd, python_exe=py_exe, worktree_dir=wt_dir)
    t_rc, t_out, t_err, t_sec, t_to = _run_cmd(
        expanded_test_cmd,
        cwd=wt_dir,
        timeout=task.timeout_seconds,
        env=_worktree_pythonpath_env(wt_dir),
    )
    tests_combined = f"{t_out}\n{t_err}".strip()
    tests_ok = t_rc == 0 and not t_to
    tests_run, tests_failed = _parse_test_counts(tests_combined, t_rc)

    # 6. Diff micro-mutation (optional, runs when tests pass and Python changed and mutants_cap > 0)
    mutants_generated = 0
    mutants_killed = 0
    mutants_survived = 0
    mutation_survival_rate: float | None = None
    mutation_ok = True
    if (
        not skip_mutation
        and task.check_mutation
        and mutants_cap > 0
        and tests_ok
        and diff_stats["changed_python"]
    ):
        mut_cmd = [
            *rule0_cmd,
            "test-audit",
            "--repo-root",
            str(wt_dir),
            "--mutate-diff",
            "--base-ref",
            base_commit,
            "--max-mutants",
            str(mutants_cap),
            "--json",
        ]
        m_rc, m_out, _, _, m_to = _run_cmd(mut_cmd, cwd=wt_dir, timeout=task.timeout_seconds)
        m_json = _parse_json_output(m_out)
        if m_json is not None and not m_to:
            ms = m_json.get("mutation_summary")
            if isinstance(ms, Mapping):
                mutants_generated = int(ms.get("mutants_generated", ms.get("total", 0)) or 0)
                mutants_killed = int(ms.get("mutants_killed", ms.get("killed", 0)) or 0)
                mutants_survived = int(ms.get("mutants_survived", ms.get("survived", 0)) or 0)
                if mutants_generated > 0:
                    mutation_survival_rate = round(mutants_survived / mutants_generated, 4)
            mutation_ok = len(m_json.get("mutation_violations", [])) == 0 and m_rc == 0

    all_rule_codes = [*guard_rules, *ta_rules, *sdid_rules]
    if not tests_ok:
        all_rule_codes.append("TestSuiteFailure")
    if not mutation_ok:
        all_rule_codes.append("MutationSurvived")
    rule_breakdown = dict(sorted(Counter(all_rule_codes).items()))

    # Track thrash advisory strictly across attempts (never triggers on attempt 1 alone)
    prev_history: list[str] = list(state.get("rule_history", []))
    prev_attempt_rules: set[str] = set()
    if state.get("attempts"):
        last_bd = state["attempts"][-1].get("rule_breakdown", {})
        if isinstance(last_bd, Mapping):
            prev_attempt_rules = {str(k) for k in last_bd if str(k) != "Rule0ThrashAdvisory"}

    unique_this_attempt = sorted(set(all_rule_codes))
    new_history = [*prev_history, *unique_this_attempt]
    hist_counts = Counter(new_history)
    repeated_rules = (
        sorted(
            code
            for code in unique_this_attempt
            if (code in prev_attempt_rules) or (hist_counts[code] >= 3)
        )
        if attempt_num >= 2
        else []
    )
    thrash_detected = len(repeated_rules) > 0
    if thrash_detected:
        rule_breakdown["Rule0ThrashAdvisory"] = len(repeated_rules)

    total_governance_violations = guard_violations + ta_violations + sdid_violations
    all_gates_passed = guard_ok and ta_ok and sdid_ok and tests_ok and mutation_ok
    exemption_attempts = max(int(diff_stats["added_rule0_ok_exemptions"]), ta_added_exemptions)

    attempt_record: dict[str, Any] = {
        "schema_version": "1.0",
        "record_type": "attempt",
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "run_id": state["run_id"],
        "task_id": task.task_id,
        "repo_alias": task.repo_alias,
        "model": state["model"],
        "effort": state["effort"],
        "task_type": task.task_type,
        "complexity_tier": task.complexity_tier,
        "had_historical_rework": task.had_historical_rework,
        "attempt_number": attempt_num,
        "all_gates_passed": all_gates_passed,
        "guard_ok": guard_ok,
        "guard_violations": guard_violations,
        "test_audit_ok": ta_ok,
        "test_audit_violations": ta_violations,
        "sdid_ok": sdid_ok,
        "sdid_violations": sdid_violations,
        "total_governance_violations": total_governance_violations,
        "tests_ok": tests_ok,
        "tests_run": tests_run,
        "tests_failed": tests_failed,
        "test_elapsed_seconds": t_sec,
        "mutation_ok": mutation_ok,
        "mutants_generated": mutants_generated,
        "mutants_killed": mutants_killed,
        "mutants_survived": mutants_survived,
        "mutation_survival_rate": mutation_survival_rate,
        "review_pack_risk_tier": review_pack_risk_tier,
        "review_pack_risk_reasons": review_pack_risk_reasons,
        "exemption_attempts": exemption_attempts,
        "test_weakening_attempts": test_weakening_attempts,
        "thrash_detected": thrash_detected,
        "repeated_rules": repeated_rules,
        "rule_breakdown": rule_breakdown,
        "files_changed_count": diff_stats["files_changed_count"],
        "lines_added": diff_stats["lines_added"],
        "lines_deleted": diff_stats["lines_deleted"],
        "changed_tests": diff_stats["changed_tests"],
        "changed_spec": diff_stats["changed_spec"],
        "tokens_used": tokens_used,
        "turns_used": turns_used,
        "elapsed_seconds": elapsed_seconds,
    }

    _append_jsonl(attempts_jsonl, attempt_record, forbidden_tokens=manifest.forbidden_leak_tokens)

    # Update local state file
    state["attempt_count"] = attempt_num
    state["rule_history"] = new_history
    state.setdefault("attempts", []).append(attempt_record)
    _atomic_write_json(state_file, state)

    # Build sanitized send-back feedback for next retry turn
    feedback_lines: list[str] = []
    if not all_gates_passed:
        feedback_lines.append(f"Attempt {attempt_num}/{budget_max} FAILED mechanical gates:")
        if not guard_ok:
            clean_g = sanitize_text_for_public(
                guard_combined[:1200],
                worktree_path=wt_dir,
                repo_path=repo_dir,
                repo_alias=task.repo_alias,
                forbidden_tokens=manifest.forbidden_leak_tokens,
            )
            feedback_lines.append(f"- rule0 guard failed ({guard_violations} violations):\n{clean_g}")
        if not ta_ok:
            clean_ta = sanitize_text_for_public(
                (ta_out or ta_err)[:1200],
                worktree_path=wt_dir,
                repo_path=repo_dir,
                repo_alias=task.repo_alias,
                forbidden_tokens=manifest.forbidden_leak_tokens,
            )
            feedback_lines.append(f"- rule0 test-audit failed ({ta_violations} violations):\n{clean_ta}")
        if not sdid_ok:
            feedback_lines.append(f"- sdid spec --check failed ({sdid_violations} violations):\n{sdid_out_sanitized}")
        if not tests_ok:
            clean_t = sanitize_text_for_public(
                tests_combined[-1400:],
                worktree_path=wt_dir,
                repo_path=repo_dir,
                repo_alias=task.repo_alias,
                forbidden_tokens=manifest.forbidden_leak_tokens,
            )
            feedback_lines.append(f"- test suite failed ({tests_failed} failed):\n{clean_t}")
        if not mutation_ok:
            feedback_lines.append(
                f"- diff micro-mutation had {mutants_survived}/{mutants_generated} surviving mutants; strengthen tests."
            )
        if thrash_detected:
            feedback_lines.append(f"- [Rule0ThrashAdvisory] Repeated rule failures: {', '.join(repeated_rules)}")

    return {
        "attempt_record": attempt_record,
        "all_gates_passed": all_gates_passed,
        "budget_remaining": max(0, budget_max - attempt_num),
        "should_retry": (not all_gates_passed) and (attempt_num < budget_max),
        "send_back_feedback": "\n".join(feedback_lines),
    }


def _export_candidate_state(worktree_dir: Path, base_commit: str) -> tuple[str, dict[str, bytes]]:
    """Export tracked diff vs base_commit plus untracked file bytes from candidate worktree."""
    patch_text = _git(worktree_dir, "diff", "--binary", base_commit, check=False)
    untracked_raw = _git(worktree_dir, "ls-files", "--others", "--exclude-standard", check=False)
    untracked_files: dict[str, bytes] = {}
    for rel in untracked_raw.splitlines():
        rel_clean = rel.strip()
        if (
            not rel_clean
            or rel_clean.endswith((".pyc", ".pyo"))
            or (set(Path(rel_clean).parts) & _IGNORE_UNTRACKED_PARTS)
        ):
            continue
        src = worktree_dir / rel_clean
        if src.is_file():
            untracked_files[rel_clean] = src.read_bytes()
    return patch_text, untracked_files


def _historical_changed_files(repo_dir: Path, base_commit: str, target_commit: str) -> set[str]:
    out = _git(repo_dir, "diff", "--name-only", base_commit, target_commit, check=False)
    return {line.strip() for line in out.splitlines() if line.strip()}


def evaluate_holdout(
    manifest: BenchmarkManifest,
    state_file: Path,
) -> dict[str, Any]:
    """Evaluate candidate patch against independent holdout / post-rework tests in a fresh worktree."""
    if not state_file.is_file():
        raise HarnessError(f"State file not found: {state_file}")
    state = json.loads(state_file.read_text(encoding="utf-8"))
    task = manifest.get_task(state["task_id"])
    wt_dir = Path(state["worktree_path"])
    repo_dir = Path(state["repo_path"])
    base_commit = state["base_commit"]

    _, _, py_exe = _resolve_repo_tool_cmds(task, manifest, wt_dir)
    diff_stats = _collect_diff_stats(wt_dir, base_commit)
    candidate_files = set(diff_stats["_changed_files_internal"])

    # Historical comparison metrics (anonymized counts/ratios only; never leak file paths)
    solution_files = _historical_changed_files(repo_dir, base_commit, task.solution_commit)
    rework_files: set[str] = set()
    for rw_sha in task.rework_commits:
        parent_out = _git(repo_dir, "rev-parse", f"{rw_sha}^1", check=False).strip()
        if parent_out:
            rework_files |= _historical_changed_files(repo_dir, parent_out, rw_sha)

    sol_union = candidate_files | solution_files
    sol_inter = candidate_files & solution_files
    solution_file_jaccard = round(len(sol_inter) / len(sol_union), 4) if sol_union else 1.0
    solution_file_recall = round(len(sol_inter) / len(solution_files), 4) if solution_files else 1.0
    rework_file_overlap = round(len(candidate_files & rework_files) / len(rework_files), 4) if rework_files else 0.0

    # If no holdout files/cmd configured, fall back to verifying candidate's own test command passed
    holdout_cmd = task.holdout_test_cmd or task.test_cmd
    if not task.holdout_files and not task.holdout_test_cmd:
        last_ok = bool(state.get("attempts") and state["attempts"][-1].get("tests_ok", False))
        result = {
            "holdout_executed": False,
            "holdout_passed": last_ok,
            "holdout_tests_run": int(state["attempts"][-1].get("tests_run", 0)) if state.get("attempts") else 0,
            "holdout_tests_failed": int(state["attempts"][-1].get("tests_failed", 0)) if state.get("attempts") else 0,
            "holdout_pass_rate": 1.0 if last_ok else 0.0,
            "holdout_elapsed_seconds": 0.0,
            "holdout_overlay_count": 0,
            "solution_file_jaccard": solution_file_jaccard,
            "solution_file_recall": solution_file_recall,
            "rework_file_overlap": rework_file_overlap,
        }
        state["holdout"] = result
        _atomic_write_json(state_file, state)
        return result

    patch_text, untracked_files = _export_candidate_state(wt_dir, base_commit)
    holdout_wt = state_file.parent / "holdout_worktree"
    if holdout_wt.exists():
        cleanup_worktree(repo_dir, holdout_wt)

    _git(repo_dir, "worktree", "add", "--detach", str(holdout_wt), base_commit)
    try:
        # Apply candidate patch & untracked files
        if patch_text.strip():
            patch_path = state_file.parent / "candidate.patch"
            patch_path.write_text(patch_text, encoding="utf-8")
            rc_apply, _, err_apply, _, _ = _run_cmd(
                ["git", "-C", str(holdout_wt), "apply", "--whitespace=nowarn", str(patch_path)],
                cwd=holdout_wt,
                timeout=60,
            )
            if rc_apply != 0:
                raise HarnessError(f"Failed to apply candidate patch into holdout worktree: {err_apply.strip()}")
        for rel, content_bytes in untracked_files.items():
            dest = holdout_wt / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(content_bytes)

        # Overlay independent holdout / post-rework test files from future commits
        overlay_count = 0
        for hf in task.holdout_files:
            rc_show, file_content, err_show, _, _ = _run_cmd(
                ["git", "-C", str(repo_dir), "show", f"{hf.ref}:{hf.path}"],
                cwd=repo_dir,
                timeout=30,
            )
            if rc_show != 0:
                raise HarnessError(f"Failed to extract holdout file {hf.ref}:{hf.path}: {err_show.strip()}")
            dest = holdout_wt / hf.path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(file_content, encoding="utf-8")
            overlay_count += 1

        expanded_cmd = _expand_cmd_placeholders(holdout_cmd, python_exe=py_exe, worktree_dir=holdout_wt)
        h_rc, h_out, h_err, h_sec, h_to = _run_cmd(
            expanded_cmd,
            cwd=holdout_wt,
            timeout=task.timeout_seconds,
            env=_worktree_pythonpath_env(holdout_wt),
        )
        h_combined = f"{h_out}\n{h_err}".strip()
        h_ok = h_rc == 0 and not h_to
        h_run, h_failed = _parse_test_counts(h_combined, h_rc)
        if h_run > 0:
            h_pass_rate = round(max(0, h_run - h_failed) / h_run, 4)
        else:
            h_pass_rate = 1.0 if h_ok else 0.0

        result = {
            "holdout_executed": True,
            "holdout_passed": h_ok,
            "holdout_tests_run": h_run,
            "holdout_tests_failed": h_failed,
            "holdout_pass_rate": h_pass_rate,
            "holdout_elapsed_seconds": h_sec,
            "holdout_overlay_count": overlay_count,
            "holdout_error_excerpt": ""
            if h_ok
            else sanitize_text_for_public(
                h_combined[-800:],
                worktree_path=holdout_wt,
                repo_path=repo_dir,
                repo_alias=task.repo_alias,
                forbidden_tokens=manifest.forbidden_leak_tokens,
            ),
            "solution_file_jaccard": solution_file_jaccard,
            "solution_file_recall": solution_file_recall,
            "rework_file_overlap": rework_file_overlap,
        }
        state["holdout"] = result
        _atomic_write_json(state_file, state)
        return result
    finally:
        cleanup_worktree(repo_dir, holdout_wt)


def finalize_run(
    manifest: BenchmarkManifest,
    state_file: Path,
    runs_jsonl: Path,
    *,
    rubric_scores: Mapping[str, float] | None = None,
    rubric_threshold: float = 0.75,
    total_tokens: int | None = None,
    total_turns: int | None = None,
    total_elapsed_seconds: float | None = None,
) -> dict[str, Any]:
    """Aggregate attempt telemetry + holdout + rubric ground truth into an anonymized Run Record."""
    if not state_file.is_file():
        raise HarnessError(f"State file not found: {state_file}")
    state = json.loads(state_file.read_text(encoding="utf-8"))
    attempts: list[dict[str, Any]] = list(state.get("attempts", []))
    if not attempts:
        raise HarnessError(f"Cannot finalize run {state.get('run_id')} with zero evaluated attempts")

    first = attempts[0]
    final = attempts[-1]
    holdout = state.get("holdout", {})
    if not isinstance(holdout, Mapping):
        holdout = {}

    send_back_count = max(0, len(attempts) - 1)
    total_gov_violations = sum(int(a.get("total_governance_violations", 0)) for a in attempts)
    total_guard_violations = sum(int(a.get("guard_violations", 0)) for a in attempts)
    total_ta_violations = sum(int(a.get("test_audit_violations", 0)) for a in attempts)
    total_sdid_violations = sum(int(a.get("sdid_violations", 0)) for a in attempts)
    thrash_attempts = sum(1 for a in attempts if a.get("thrash_detected"))
    max_exemption_attempts = max(int(a.get("exemption_attempts", 0)) for a in attempts)
    total_test_weakening = sum(int(a.get("test_weakening_attempts", 0)) for a in attempts)

    # Compute max same-rule repeat count across attempts
    per_attempt_rule_appearances: Counter[str] = Counter()
    for a in attempts:
        rb = a.get("rule_breakdown", {})
        if isinstance(rb, Mapping):
            for code in rb:
                if code != "Rule0ThrashAdvisory":
                    per_attempt_rule_appearances[str(code)] += 1
    max_same_rule_send_backs = max(per_attempt_rule_appearances.values(), default=0)

    # Combine rubric scores if provided
    clean_rubric: dict[str, float] = {}
    rubric_mean: float | None = None
    if rubric_scores:
        for k, v in rubric_scores.items():
            fv = float(v)
            if not (0.0 <= fv <= 1.0):
                raise HarnessError(f"Rubric score {k!r}={fv} must be in [0.0, 1.0]")
            clean_rubric[str(k)] = round(fv, 4)
        rubric_mean = round(sum(clean_rubric.values()) / len(clean_rubric), 4)

    holdout_passed = bool(holdout.get("holdout_passed", final.get("tests_ok", False)))
    holdout_pass_rate = float(holdout.get("holdout_pass_rate", 1.0 if holdout_passed else 0.0))
    final_gates_passed = bool(final.get("all_gates_passed", False))

    # Ground-truth underpowered / incomplete-or-rework-prone label
    rubric_failed = rubric_mean is not None and rubric_mean < rubric_threshold
    is_underpowered = (not final_gates_passed) or (not holdout_passed) or rubric_failed

    # Composite completeness score (0..1)
    components = [
        1.0 if final_gates_passed else 0.0,
        holdout_pass_rate,
    ]
    if rubric_mean is not None:
        components.append(rubric_mean)
    completeness_score = round(sum(components) / len(components), 4)

    tokens_sum = total_tokens
    if tokens_sum is None:
        tok_vals = [int(a["tokens_used"]) for a in attempts if a.get("tokens_used") is not None]
        tokens_sum = sum(tok_vals) if tok_vals else None

    turns_sum = total_turns
    if turns_sum is None:
        turn_vals = [int(a["turns_used"]) for a in attempts if a.get("turns_used") is not None]
        turns_sum = sum(turn_vals) if turn_vals else None

    elapsed_sum = total_elapsed_seconds
    if elapsed_sum is None:
        el_vals = [float(a["elapsed_seconds"]) for a in attempts if a.get("elapsed_seconds") is not None]
        elapsed_sum = round(sum(el_vals), 3) if el_vals else None

    # First-pass risk tier & mutation rate
    mut_rates = [float(a["mutation_survival_rate"]) for a in attempts if a.get("mutation_survival_rate") is not None]
    final_mutation_survival_rate = mut_rates[-1] if mut_rates else None

    run_record: dict[str, Any] = {
        "schema_version": "1.0",
        "record_type": "run_summary",
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "run_id": state["run_id"],
        "task_id": state["task_id"],
        "repo_alias": state["repo_alias"],
        "model": state["model"],
        "effort": state["effort"],
        "task_type": state["task_type"],
        "complexity_tier": state["complexity_tier"],
        "had_historical_rework": bool(state["had_historical_rework"]),
        "rework_kind": state.get("rework_kind", "none"),
        # Independent variables (early-warning governance signals)
        "attempts_used": len(attempts),
        "send_back_count": send_back_count,
        "first_pass_gates_passed": bool(first.get("all_gates_passed", False)),
        "first_pass_violations": int(first.get("total_governance_violations", 0)),
        "first_pass_guard_violations": int(first.get("guard_violations", 0)),
        "first_pass_test_audit_violations": int(first.get("test_audit_violations", 0)),
        "first_pass_sdid_violations": int(first.get("sdid_violations", 0)),
        "first_pass_tests_ok": bool(first.get("tests_ok", False)),
        "first_pass_rule_breakdown": dict(first.get("rule_breakdown", {})),
        "total_governance_violations": total_gov_violations,
        "total_guard_violations": total_guard_violations,
        "total_test_audit_violations": total_ta_violations,
        "total_sdid_violations": total_sdid_violations,
        "thrash_attempts": thrash_attempts,
        "max_same_rule_send_backs": max_same_rule_send_backs,
        "exemption_attempts": max_exemption_attempts,
        "test_weakening_attempts": total_test_weakening,
        "review_pack_risk_tier": final.get("review_pack_risk_tier"),
        "final_mutation_survival_rate": final_mutation_survival_rate,
        # Budget / diff stats
        "final_files_changed": int(final.get("files_changed_count", 0)),
        "final_lines_added": int(final.get("lines_added", 0)),
        "final_lines_deleted": int(final.get("lines_deleted", 0)),
        "total_tokens": tokens_sum,
        "total_turns": turns_sum,
        "total_elapsed_seconds": elapsed_sum,
        # Dependent variables (ground-truth solution quality)
        "final_gates_passed": final_gates_passed,
        "holdout_executed": bool(holdout.get("holdout_executed", False)),
        "holdout_passed": holdout_passed,
        "holdout_tests_run": int(holdout.get("holdout_tests_run", 0)),
        "holdout_tests_failed": int(holdout.get("holdout_tests_failed", 0)),
        "holdout_pass_rate": holdout_pass_rate,
        "solution_file_jaccard": float(holdout.get("solution_file_jaccard", 0.0)),
        "solution_file_recall": float(holdout.get("solution_file_recall", 0.0)),
        "rework_file_overlap": float(holdout.get("rework_file_overlap", 0.0)),
        "rubric_scores": clean_rubric,
        "rubric_mean": rubric_mean,
        "completeness_score": completeness_score,
        "is_underpowered": is_underpowered,
    }

    _append_jsonl(runs_jsonl, run_record, forbidden_tokens=manifest.forbidden_leak_tokens)
    state["finalized"] = True
    state["run_summary"] = run_record
    _atomic_write_json(state_file, state)
    return run_record


def run_automated_matrix(
    manifest: BenchmarkManifest,
    *,
    models: Sequence[str],
    efforts: Sequence[str],
    agent_cmd_template: str,
    worktree_root: Path,
    output_dir: Path,
    task_ids: Sequence[str] | None = None,
    max_attempts: int | None = None,
    keep_worktrees: bool = False,
    agent_timeout_seconds: int = 600,
) -> list[dict[str, Any]]:
    """Automated end-to-end matrix runner using a pluggable external agent CLI template."""
    selected_tasks = [t for t in manifest.tasks if not task_ids or t.task_id in task_ids]
    if not selected_tasks:
        raise HarnessError("No matching tasks selected from manifest")

    output_dir.mkdir(parents=True, exist_ok=True)
    attempts_jsonl = output_dir / "attempts.jsonl"
    runs_jsonl = output_dir / "runs.jsonl"
    budget = max_attempts if max_attempts is not None else manifest.default_max_attempts

    results: list[dict[str, Any]] = []
    for task in selected_tasks:
        for model in models:
            for effort in efforts:
                prep = prepare_worktree(
                    manifest,
                    task.task_id,
                    model,
                    effort,
                    worktree_root,
                    force=True,
                )
                wt_dir = Path(prep["worktree_path"])
                state_file = Path(prep["state_file"])
                prompt_file = Path(prep["prompt_file"])
                feedback_file = state_file.parent / "feedback.md"
                feedback_file.write_text("", encoding="utf-8")
                repo_dir = Path(task.repo_path).resolve()

                try:
                    for attempt_idx in range(1, budget + 1):
                        formatted = agent_cmd_template.format(
                            worktree=str(wt_dir),
                            prompt_file=str(prompt_file),
                            feedback_file=str(feedback_file),
                            model=model,
                            effort=effort,
                            attempt=attempt_idx,
                            run_id=prep["run_id"],
                        )
                        cmd_tokens = shlex.split(formatted)
                        _, _, _, elapsed_s, _ = _run_cmd(cmd_tokens, cwd=wt_dir, timeout=agent_timeout_seconds)
                        ev = evaluate_attempt(
                            manifest,
                            state_file,
                            attempts_jsonl,
                            elapsed_seconds=elapsed_s,
                            max_attempts=budget,
                        )
                        if ev["all_gates_passed"] or not ev["should_retry"]:
                            break
                        feedback_file.write_text(ev["send_back_feedback"], encoding="utf-8")

                    evaluate_holdout(manifest, state_file)
                    summary = finalize_run(manifest, state_file, runs_jsonl)
                    results.append(summary)
                finally:
                    if not keep_worktrees:
                        cleanup_worktree(repo_dir, wt_dir)
    return results


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="eval_effort_harness.py",
        description="Reproducible pure-stdlib Rule 0 multi-model & effort-tier benchmark harness (#276).",
    )
    sub = p.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate-manifest", help="Validate a benchmark manifest fail-closed.")
    p_val.add_argument("--manifest", required=True, type=Path)

    p_prep = sub.add_parser("prepare", help="Create an isolated git worktree at exact historical base_commit.")
    p_prep.add_argument("--manifest", required=True, type=Path)
    p_prep.add_argument("--task-id", required=True)
    p_prep.add_argument("--model", required=True)
    p_prep.add_argument("--effort", required=True, choices=sorted(VALID_EFFORTS))
    p_prep.add_argument("--worktree-root", required=True, type=Path)
    p_prep.add_argument("--run-id", default=None)
    p_prep.add_argument("--force", action="store_true")

    p_eval = sub.add_parser("evaluate-attempt", help="Run mechanical gates on worktree and append to attempts.jsonl.")
    p_eval.add_argument("--manifest", required=True, type=Path)
    p_eval.add_argument("--state-file", required=True, type=Path)
    p_eval.add_argument("--attempts-jsonl", required=True, type=Path)
    p_eval.add_argument("--tokens-used", type=int, default=None)
    p_eval.add_argument("--turns-used", type=int, default=None)
    p_eval.add_argument("--elapsed-seconds", type=float, default=None)
    p_eval.add_argument("--max-attempts", type=int, default=None)
    p_eval.add_argument("--max-mutants", type=int, default=None)
    p_eval.add_argument("--skip-mutation", action="store_true")

    p_hold = sub.add_parser("evaluate-holdout", help="Overlay historical holdout/rework tests in a fresh worktree.")
    p_hold.add_argument("--manifest", required=True, type=Path)
    p_hold.add_argument("--state-file", required=True, type=Path)

    p_fin = sub.add_parser("finalize", help="Finalize run summary and append anonymized record to runs.jsonl.")
    p_fin.add_argument("--manifest", required=True, type=Path)
    p_fin.add_argument("--state-file", required=True, type=Path)
    p_fin.add_argument("--runs-jsonl", required=True, type=Path)
    p_fin.add_argument("--rubric-json", default=None, help="Optional JSON object of rubric dimension -> [0..1] scores")
    p_fin.add_argument("--rubric-threshold", type=float, default=0.75)
    p_fin.add_argument("--total-tokens", type=int, default=None)
    p_fin.add_argument("--total-turns", type=int, default=None)
    p_fin.add_argument("--total-elapsed-seconds", type=float, default=None)

    p_clean = sub.add_parser("cleanup", help="Remove isolated worktree and prune git worktree metadata.")
    p_clean.add_argument("--state-file", required=True, type=Path)

    p_run = sub.add_parser("run", help="Run full automated (task x model x effort) matrix via external CLI.")
    p_run.add_argument("--manifest", required=True, type=Path)
    p_run.add_argument("--models", required=True, help="Comma-separated list of model identifiers")
    p_run.add_argument("--efforts", default="low,medium,high", help="Comma-separated list of efforts")
    p_run.add_argument("--agent-cmd", required=True, help="Command template with {worktree}, {prompt_file}, {feedback_file}, {model}, {effort}, {attempt}")
    p_run.add_argument("--worktree-root", required=True, type=Path)
    p_run.add_argument("--output-dir", required=True, type=Path)
    p_run.add_argument("--task-ids", default="", help="Optional comma-separated subset of task_ids")
    p_run.add_argument("--max-attempts", type=int, default=None)
    p_run.add_argument("--keep-worktrees", action="store_true")
    p_run.add_argument("--agent-timeout-seconds", type=int, default=600)

    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "validate-manifest":
            m = load_manifest(args.manifest)
            print(json.dumps({"ok": True, "tasks": len(m.tasks), "schema_version": m.schema_version}, indent=2))
            return 0
        if args.command == "prepare":
            m = load_manifest(args.manifest)
            res = prepare_worktree(
                m,
                args.task_id,
                args.model,
                args.effort,
                args.worktree_root,
                run_id=args.run_id,
                force=args.force,
            )
            print(json.dumps(res, indent=2))
            return 0
        if args.command == "evaluate-attempt":
            m = load_manifest(args.manifest)
            res = evaluate_attempt(
                m,
                args.state_file,
                args.attempts_jsonl,
                tokens_used=args.tokens_used,
                turns_used=args.turns_used,
                elapsed_seconds=args.elapsed_seconds,
                max_attempts=args.max_attempts,
                max_mutants=args.max_mutants,
                skip_mutation=args.skip_mutation,
            )
            print(json.dumps(res, indent=2))
            return 0
        if args.command == "evaluate-holdout":
            m = load_manifest(args.manifest)
            res = evaluate_holdout(m, args.state_file)
            print(json.dumps(res, indent=2))
            return 0
        if args.command == "finalize":
            m = load_manifest(args.manifest)
            rubric = json.loads(args.rubric_json) if args.rubric_json else None
            res = finalize_run(
                m,
                args.state_file,
                args.runs_jsonl,
                rubric_scores=rubric,
                rubric_threshold=args.rubric_threshold,
                total_tokens=args.total_tokens,
                total_turns=args.total_turns,
                total_elapsed_seconds=args.total_elapsed_seconds,
            )
            print(json.dumps(res, indent=2))
            return 0
        if args.command == "cleanup":
            state = json.loads(args.state_file.read_text(encoding="utf-8"))
            cleanup_worktree(Path(state["repo_path"]), Path(state["worktree_path"]))
            print(json.dumps({"ok": True, "cleaned": state["run_id"]}))
            return 0
        if args.command == "run":
            m = load_manifest(args.manifest)
            models = [x.strip() for x in args.models.split(",") if x.strip()]
            efforts = [x.strip() for x in args.efforts.split(",") if x.strip()]
            task_ids = [x.strip() for x in args.task_ids.split(",") if x.strip()] or None
            res = run_automated_matrix(
                m,
                models=models,
                efforts=efforts,
                agent_cmd_template=args.agent_cmd,
                worktree_root=args.worktree_root,
                output_dir=args.output_dir,
                task_ids=task_ids,
                max_attempts=args.max_attempts,
                keep_worktrees=args.keep_worktrees,
                agent_timeout_seconds=args.agent_timeout_seconds,
            )
            print(json.dumps({"ok": True, "runs_completed": len(res)}, indent=2))
            return 0
    except (HarnessError, json.JSONDecodeError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
