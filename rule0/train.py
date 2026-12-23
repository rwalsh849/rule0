"""Deterministic, config-driven, fail-closed merge-train sweep CLI (Rule 0).

Automates the rolling integration batch sweep in one command:
  1. Fail-closed clean-tree check, `git fetch origin --prune`, `origin/main` out-of-band drift
     detection, and local `<base>` sync to `origin/<base>`.
  2. `rule0/queue.py retarget-pr <pr> --base <base>` (optional), `git fetch origin pull/<pr>/head:pr-<pr>`,
     `git merge --no-ff pr-<pr>` (aborting cleanly with structured conflict diagnostics on failure), and
     fail-closed `git submodule update --init --recursive` whenever `.gitmodules` is present.
  3. Combined-tree validation (`compileall`, cold `rule0/guard.py --check --no-cache`, pytest, and any
     repo-configured `train.extra_validation_commands`).
  4. Optional `git push origin <base>` and `rule0/queue.py mark-integrated` unlock.
  5. Compact structured JSON summary for coordinators, workers, or CI.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

if __package__ in (None, ""):
    _THIS_DIR = str(Path(__file__).resolve().parent)
    _THIS_ROOT = str(Path(__file__).resolve().parent.parent)
    # Remove script directory so modules like `rule0/queue.py` cannot shadow stdlib `queue`.
    sys.path[:] = [p for p in sys.path if p and str(Path(p).resolve()) != _THIS_DIR]
    if _THIS_ROOT not in sys.path:
        sys.path.insert(0, _THIS_ROOT)

from rule0.config import ProjectConfig, load_config
from rule0.plugins import PluginLoadError, resolve_plugin_spec_cli

def _is_default_branch_merge_subject(subject: str, default_ref: str) -> bool:
    names = {"main", "master"}
    clean_default = default_ref.strip().removeprefix("origin/").removeprefix("refs/heads/").strip()
    if clean_default:
        names.add(clean_default)
    alt = "|".join(re.escape(n) for n in sorted(names))
    pat = rf"^Merge (?:remote-tracking branch 'origin/(?:{alt})'|branch '(?:{alt})'|origin/(?:{alt}))\b"
    return bool(re.match(pat, subject))
_PYTEST_SUMMARY_COUNT_RE = re.compile(r"(\d+)\s+(passed|failed|skipped|errors?|xfailed|xpassed)\b")
_FENCED_CODE_BLOCK_RE = re.compile(r"(?ms)^[ \t]*(?:```|~~~).*?^[ \t]*(?:```|~~~)[ \t]*$")
_CLOSING_KEYWORD_PREFIX = r"\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\s*:?\s*"
_NON_CLOSING_KEYWORD_PREFIX = r"\b(?:refs?|part\s+of|related\s+to|see|tracks|mentions)\s*:?\s*"
_ISSUE_TARGET_NUMERIC_PATTERN = (
    r"(?:"
    r"\[[^\]\r\n]*\]\(https?://github\.com/(?P<md_url_repo>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/issues/(?P<md_url_num>\d+)(?:[/?#][^)\r\n]*)?\)"
    r"|https?://github\.com/(?P<url_repo>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/issues/(?P<url_num>\d+)\b"
    r"|(?P<qual_repo>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)#(?P<qual_num>\d+)\b"
    r"|(?<![A-Za-z0-9_.-])#(?P<local_num>\d+)\b"
    r")"
)
_ISSUE_TARGET_ALPHA_PATTERN = r"\[?(?P<alpha_key>\b[A-Z][A-Z0-9]{1,15}-\d+\b)"
_CLOSING_NUMERIC_RE = re.compile(_CLOSING_KEYWORD_PREFIX + _ISSUE_TARGET_NUMERIC_PATTERN, re.IGNORECASE)
_NON_CLOSING_NUMERIC_RE = re.compile(_NON_CLOSING_KEYWORD_PREFIX + _ISSUE_TARGET_NUMERIC_PATTERN, re.IGNORECASE)
_CLOSING_ALPHA_RE = re.compile(
    r"(?i:(?:\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?))\s*:?\s*)" + _ISSUE_TARGET_ALPHA_PATTERN
)
_NON_CLOSING_ALPHA_RE = re.compile(
    r"(?i:(?:\b(?:refs?|part\s+of|related\s+to|see|tracks|mentions))\s*:?\s*)" + _ISSUE_TARGET_ALPHA_PATTERN
)
_MERGE_PR_SUBJECT_RE = re.compile(
    r"\bMerge\s+(?:PR|pull\s+request)\s+#(\d+)\b",
    re.IGNORECASE,
)
_SQUASH_PR_SUBJECT_RE = re.compile(r"\(#(\d+)\)\s*$")
_GH_NOT_A_PR_RE = re.compile(
    r"Could not resolve to a PullRequest\b|no pull requests? found\b|pull request .* not found\b",
    re.IGNORECASE,
)
_GITHUB_REMOTE_SLUG_RE = re.compile(
    r"(?:github\.com[:/])([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$",
    re.IGNORECASE,
)


class TrainSweepError(RuntimeError):
    """Fail-closed error raised when any merge-train precondition, merge, or check fails."""

    def __init__(self, message: str, *, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message)
        self.details: Dict[str, Any] = dict(details or {})


@dataclass(frozen=True)
class CommandResult:
    """Captured result from a subprocess invocation."""

    returncode: int
    stdout: str = ""
    stderr: str = ""


CommandRunner = Callable[[Sequence[str], Path, Optional[Dict[str, str]]], CommandResult]


def default_command_runner(
    cmd: Sequence[str],
    cwd: Path,
    env: Optional[Dict[str, str]] = None,
    *,
    timeout: float = 600.0,
) -> CommandResult:
    """Execute a subprocess command without shell interpolation and capture output."""
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    try:
        proc = subprocess.run(
            list(cmd),
            cwd=str(cwd),
            env=merged_env,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise TrainSweepError(f"Failed to execute {' '.join(cmd)}: {exc}") from exc
    return CommandResult(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)


def _format_cmd_failure(cmd: Sequence[str], res: CommandResult) -> str:
    detail = (res.stderr or res.stdout or "").strip()
    suffix = f": {detail}" if detail else ""
    return f"Command exited {res.returncode} ({' '.join(cmd)}){suffix}"


def _run_checked(
    runner: CommandRunner,
    cmd: Sequence[str],
    cwd: Path,
    *,
    env: Optional[Dict[str, str]] = None,
    details: Optional[Dict[str, Any]] = None,
) -> CommandResult:
    res = runner(cmd, cwd, env)
    if res.returncode != 0:
        raise TrainSweepError(_format_cmd_failure(cmd, res), details=details)
    return res


def _validate_inputs(
    prs: Sequence[int],
    base: str,
    xdist_workers: int,
    drift_cap_prs: int,
    mark_integrated: Sequence[int | str],
    *,
    push: bool,
    dry_run: bool,
    default_branch: Optional[str] = None,
) -> Tuple[List[int], str, List[str]]:
    clean_prs: List[int] = []
    for raw_pr in prs:
        pr_num = int(raw_pr)
        if pr_num <= 0:
            raise TrainSweepError(f"PR numbers must be positive integers (got {raw_pr}).")
        if pr_num not in clean_prs:
            clean_prs.append(pr_num)
    if not clean_prs:
        raise TrainSweepError("At least one PR number is required via --prs.")

    clean_base = str(base or "").strip().removeprefix("refs/heads/")
    protected_bases = {"main", "master"}
    if default_branch and default_branch.strip():
        clean_default = default_branch.strip().removeprefix("origin/").removeprefix("refs/heads/").strip()
        if clean_default:
            protected_bases.add(clean_default)
    if not clean_base or clean_base.startswith("origin/") or clean_base in protected_bases:
        raise TrainSweepError(f"--base must be a non-default local integration branch name (got {base!r}).")

    if int(xdist_workers) < 0:
        raise TrainSweepError(f"--xdist-workers must be >= 0 (got {xdist_workers}).")
    if int(drift_cap_prs) < 1:
        raise TrainSweepError(f"--drift-cap-prs must be >= 1 (got {drift_cap_prs}).")

    clean_issues: List[str] = []
    for raw_issue in mark_integrated:
        issue_key = str(raw_issue).strip()
        if not issue_key:
            raise TrainSweepError(f"Issue IDs must be non-empty strings (got {raw_issue!r}).")
        if re.fullmatch(r"-?\d+", issue_key) and int(issue_key) <= 0:
            raise TrainSweepError(f"Numeric issue IDs must be positive (got {raw_issue!r}).")
        if issue_key not in clean_issues:
            clean_issues.append(issue_key)

    if clean_issues and (not push) and (not dry_run):
        raise TrainSweepError(
            "--mark-integrated requires --push so origin/<base> contains the train commit for --verify-on-branch."
        )
    return clean_prs, clean_base, clean_issues


def _resolve_origin_default_ref(
    runner: CommandRunner,
    repo_dir: Path,
    *,
    default_branch: Optional[str] = None,
) -> str:
    candidates: List[str] = []
    if default_branch and default_branch.strip():
        clean = default_branch.strip().removeprefix("origin/").removeprefix("refs/heads/").strip()
        if clean:
            candidates.append(f"origin/{clean}")
    sym = runner(["git", "symbolic-ref", "--short", "refs/remotes/origin/HEAD"], repo_dir, None)
    if sym.returncode == 0 and sym.stdout.strip().startswith("origin/"):
        ref = sym.stdout.strip()
        if ref not in candidates:
            candidates.append(ref)
    for fallback in ("origin/main", "origin/master"):
        if fallback not in candidates:
            candidates.append(fallback)
    for cand in candidates:
        chk = runner(["git", "rev-parse", "--verify", cand], repo_dir, None)
        if chk.returncode == 0:
            return cand
    return candidates[0]


def _ensure_clean_tree(runner: CommandRunner, repo_dir: Path) -> None:
    res = _run_checked(runner, ["git", "status", "--porcelain"], repo_dir)
    dirty_lines = [line for line in res.stdout.splitlines() if line.strip()]
    if dirty_lines:
        raise TrainSweepError(
            f"Working tree is dirty ({len(dirty_lines)} path(s)); commit, stash, or clean before sweeping.",
            details={"dirty_paths": dirty_lines[:20]},
        )


def _count_prs_ahead_of_main(
    runner: CommandRunner,
    repo_dir: Path,
    ref: str,
    default_ref: str,
) -> int:
    res = _run_checked(
        runner,
        ["git", "log", "--format=%s", "--merges", "--first-parent", f"{default_ref}..{ref}"],
        repo_dir,
    )
    subjects = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    return sum(1 for subj in subjects if not _is_default_branch_merge_subject(subj, default_ref))


def _collect_conflicts_and_abort(runner: CommandRunner, repo_dir: Path) -> List[str]:
    diff_res = runner(["git", "diff", "--name-only", "--diff-filter=U"], repo_dir, None)
    conflicted_files = [line.strip() for line in diff_res.stdout.splitlines() if line.strip()]
    abort_res = runner(["git", "merge", "--abort"], repo_dir, None)
    if abort_res.returncode != 0:
        raise TrainSweepError(
            f"git merge --abort failed after merge conflict: {_format_cmd_failure(['git', 'merge', '--abort'], abort_res)}",
            details={"conflicted_files": conflicted_files, "aborted": False},
        )
    return conflicted_files


def _sync_submodules_if_present(
    runner: CommandRunner,
    repo_dir: Path,
    *,
    details: Optional[Dict[str, Any]] = None,
) -> None:
    if not (repo_dir / ".gitmodules").is_file():
        return
    _run_checked(
        runner,
        ["git", "submodule", "update", "--init", "--recursive"],
        repo_dir,
        details=details,
    )


def _rollback_branch(runner: CommandRunner, repo_dir: Path, target_sha: str) -> bool:
    if not target_sha:
        return False
    if runner(["git", "reset", "--hard", target_sha], repo_dir, None).returncode != 0:
        return False
    if (repo_dir / ".gitmodules").is_file():
        runner(["git", "submodule", "update", "--init", "--recursive"], repo_dir, None)
    return True


def _sync_origin_and_check_drift(
    runner: CommandRunner,
    repo_dir: Path,
    base: str,
    *,
    dry_run: bool,
    merge_main: bool,
    default_branch: Optional[str] = None,
) -> Dict[str, Any]:
    _run_checked(runner, ["git", "fetch", "origin", "--prune"], repo_dir)
    default_ref = _resolve_origin_default_ref(runner, repo_dir, default_branch=default_branch)
    _run_checked(runner, ["git", "rev-parse", "--verify", default_ref], repo_dir)
    origin_base = f"origin/{base}"
    pre_sweep_sha = _run_checked(runner, ["git", "rev-parse", "--verify", origin_base], repo_dir).stdout.strip()

    ahead_res = _run_checked(runner, ["git", "rev-list", "--count", f"{origin_base}..{default_ref}"], repo_dir)
    origin_main_ahead = int(ahead_res.stdout.strip() or "0")
    if origin_main_ahead > 0 and not merge_main:
        raise TrainSweepError(
            f"{default_ref} is ahead of {origin_base} by {origin_main_ahead} commit(s); "
            f"merge {default_ref} into {base} first or pass --merge-main.",
            details={"origin_main_ahead": origin_main_ahead, "base": base, "default_ref": default_ref},
        )

    local_ref_check = runner(["git", "show-ref", "--verify", "--quiet", f"refs/heads/{base}"], repo_dir, None)
    if local_ref_check.returncode == 0:
        unpushed_res = _run_checked(runner, ["git", "rev-list", "--count", f"{origin_base}..{base}"], repo_dir)
        unpushed_count = int(unpushed_res.stdout.strip() or "0")
        if unpushed_count > 0:
            raise TrainSweepError(
                f"Local branch '{base}' has {unpushed_count} unpushed commit(s) ahead of {origin_base}; "
                "push or reset explicitly before running a sweep.",
                details={"local_unpushed_commits": unpushed_count, "base": base},
            )

    prs_ahead_before = _count_prs_ahead_of_main(runner, repo_dir, origin_base, default_ref=default_ref)
    if not dry_run:
        _run_checked(runner, ["git", "checkout", "-B", base, origin_base], repo_dir)
        if origin_main_ahead > 0 and merge_main:
            merge_res = runner(
                ["git", "merge", "--no-ff", default_ref, "-m", f"Merge {default_ref} into {base}"],
                repo_dir,
                None,
            )
            if merge_res.returncode != 0:
                conflicted = _collect_conflicts_and_abort(runner, repo_dir)
                raise TrainSweepError(
                    f"Merge conflict while syncing {default_ref} into {base}.",
                    details={"conflicted_ref": default_ref, "conflicted_files": conflicted, "aborted": True},
                )
            try:
                _sync_submodules_if_present(
                    runner,
                    repo_dir,
                    details={"stage": "submodule_sync", "synced_ref": default_ref},
                )
            except TrainSweepError as exc:
                rolled_back = _rollback_branch(runner, repo_dir, pre_sweep_sha)
                details = dict(exc.details)
                details["rolled_back_to"] = pre_sweep_sha if rolled_back else None
                raise TrainSweepError(str(exc), details=details) from exc
            pre_sweep_sha = _run_checked(runner, ["git", "rev-parse", "HEAD"], repo_dir).stdout.strip()

    return {
        "pre_sweep_sha": pre_sweep_sha,
        "origin_main_ahead": origin_main_ahead,
        "prs_ahead_before": prs_ahead_before,
        "default_ref": default_ref,
    }


def _resolve_helper_script(repo_dir: Path, configured: Optional[str], default_sibling: str) -> Path:
    if configured:
        cand = Path(configured)
        return cand if cand.is_absolute() else (repo_dir / cand)
    return Path(__file__).resolve().with_name(default_sibling)


def _retarget_and_merge_pr(
    runner: CommandRunner,
    repo_dir: Path,
    pr: int,
    base: str,
    python_exe: str,
    queue_script: Optional[Path],
    *,
    pr_refspec_template: str = "pull/{pr}/head",
    config_path: Optional[Path] = None,
) -> str:
    if queue_script is not None:
        if not queue_script.is_file():
            raise TrainSweepError(
                f"Configured queue_script not found: {queue_script}",
                details={"failed_pr": pr, "stage": "retarget-pr"},
            )
        retarget_cmd = [python_exe, str(queue_script)]
        if config_path is not None:
            retarget_cmd.extend(["--config", str(config_path)])
        retarget_cmd.extend(["retarget-pr", str(pr), "--base", base])
        _run_checked(
            runner,
            retarget_cmd,
            repo_dir,
            details={"failed_pr": pr, "stage": "retarget-pr"},
        )

    pr_branch = f"pr-{pr}"
    if runner(["git", "show-ref", "--verify", "--quiet", f"refs/heads/{pr_branch}"], repo_dir, None).returncode == 0:
        _run_checked(runner, ["git", "branch", "-D", pr_branch], repo_dir)

    remote_ref = pr_refspec_template.format(pr=pr)
    _run_checked(
        runner,
        ["git", "fetch", "origin", f"{remote_ref}:{pr_branch}"],
        repo_dir,
        details={"failed_pr": pr, "stage": "fetch-pr"},
    )
    merge_res = runner(["git", "merge", "--no-ff", pr_branch, "-m", f"Merge PR #{pr} into {base}"], repo_dir, None)
    if merge_res.returncode != 0:
        conflicted_files = _collect_conflicts_and_abort(runner, repo_dir)
        raise TrainSweepError(
            f"Merge conflict on PR #{pr} into {base} ({len(conflicted_files)} file(s)); merge aborted.",
            details={
                "conflicted_pr": pr,
                "conflicted_files": conflicted_files,
                "aborted": True,
                "merge_stderr": (merge_res.stderr or merge_res.stdout or "").strip(),
            },
        )
    return _run_checked(runner, ["git", "rev-parse", "HEAD"], repo_dir).stdout.strip()


def _parse_pytest_summary(stdout: str, command: Sequence[str], *, status: str) -> Dict[str, Any]:
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    summary_line = lines[-1] if lines else ""
    counts: Dict[str, int] = {}
    for line in reversed(lines):
        matches = _PYTEST_SUMMARY_COUNT_RE.findall(line)
        if matches:
            summary_line = line
            for raw_n, label in matches:
                key = "errors" if label.startswith("error") else label
                counts[key] = int(raw_n)
            break
    return {"status": status, "command": list(command), "summary_line": summary_line, **counts}


def _run_validation_suite(
    runner: CommandRunner,
    repo_dir: Path,
    python_exe: str,
    cfg: ProjectConfig,
    tests: Sequence[str],
    xdist_workers: int,
    skip_full_tests: bool,
    *,
    skip_pending_check: bool = False,
) -> Tuple[bool, Dict[str, Any]]:
    tcfg = cfg.train
    existing_targets = [t for t in tcfg.compileall_targets if (repo_dir / t).exists()]
    if existing_targets:
        _run_checked(
            runner,
            [python_exe, "-m", "compileall", "-q", *existing_targets],
            repo_dir,
            details={"stage": "compileall"},
        )

    rule0_script = _resolve_helper_script(repo_dir, tcfg.guard_script, "guard.py")
    rule0_cmd = [python_exe, str(rule0_script), "--repo-root", str(repo_dir), "--check", "--no-cache"]
    if cfg.config_path is not None:
        rule0_cmd.extend(["--config", str(cfg.config_path)])
    rule0_res = runner(rule0_cmd, repo_dir, None)
    if rule0_res.returncode != 0:
        raise TrainSweepError(
            _format_cmd_failure(rule0_cmd, rule0_res),
            details={"stage": "rule0", "rule0_ok": False},
        )

    if cfg.spec.enforce_promotion_sdid_gate and not skip_pending_check:
        spec_cli_prefix = _resolve_spec_cli_prefix(repo_dir, cfg, python_exe=python_exe, stage="pending_fragments")
        pending_cmd: List[str] = [*spec_cli_prefix, "--repo-root", str(repo_dir)]
        if cfg.config_path is not None:
            pending_cmd.extend(["--config", str(cfg.config_path)])
        pending_cmd.append("--check-pending-fragments")
        pending_res = runner(pending_cmd, repo_dir, None)
        if pending_res.returncode != 0:
            raise TrainSweepError(
                _format_cmd_failure(pending_cmd, pending_res),
                details={"stage": "pending_fragments", "rule0_ok": True},
            )

    for cmd_tokens in tcfg.extra_validation_commands:
        _run_checked(
            runner,
            list(cmd_tokens),
            repo_dir,
            details={"stage": "extra_validation", "command": " ".join(cmd_tokens)},
        )

    if skip_full_tests and not tests:
        return True, {"status": "skipped", "reason": "--skip-full-tests", "command": []}

    test_env = {
        "OMP_NUM_THREADS": "1",
        "MKL_NUM_THREADS": "1",
        "OPENBLAS_NUM_THREADS": "1",
        **tcfg.pytest_env,
    }
    if tcfg.test_command is not None:
        test_cmd: List[str] = [*tcfg.test_command, *tests]
        test_res = runner(test_cmd, repo_dir, test_env)
        summary = {
            "status": "passed" if test_res.returncode == 0 else "failed",
            "command": test_cmd,
            "output_tail": "\n".join((test_res.stdout or test_res.stderr or "").splitlines()[-5:]),
        }
        if test_res.returncode != 0:
            raise TrainSweepError(
                _format_cmd_failure(test_cmd, test_res),
                details={"stage": "tests", "rule0_ok": True, "test_summary": summary},
            )
        return True, summary

    pytest_cmd: List[str] = [python_exe, "-m", "pytest"]
    if xdist_workers > 0:
        pytest_cmd.extend(["-n", str(xdist_workers)])
    pytest_cmd.extend(tcfg.pytest_extra_args)
    pytest_cmd.extend(tests)

    pytest_res = runner(pytest_cmd, repo_dir, test_env)
    summary = _parse_pytest_summary(
        pytest_res.stdout or pytest_res.stderr,
        pytest_cmd,
        status="passed" if pytest_res.returncode == 0 else "failed",
    )
    if pytest_res.returncode != 0:
        raise TrainSweepError(
            _format_cmd_failure(pytest_cmd, pytest_res),
            details={"stage": "pytest", "rule0_ok": True, "pytest_summary": summary},
        )
    return True, summary


def _resolve_spec_cli_prefix(
    repo_dir: Path,
    cfg: ProjectConfig,
    *,
    python_exe: str,
    stage: str,
) -> List[str]:
    try:
        plugin_argv = resolve_plugin_spec_cli(repo_dir, cfg)
    except PluginLoadError as exc:
        raise TrainSweepError(
            f"SDID spec plugin failed to load: {exc}",
            details={"stage": stage, "promotion_sdid_ok": False},
        ) from exc
    if plugin_argv:
        cmd = list(plugin_argv)
        if len(cmd) >= 2 and cmd[0] == sys.executable and python_exe:
            cmd[0] = python_exe
        return cmd
    spec_script = _resolve_helper_script(repo_dir, None, "spec.py")
    if spec_script.is_file():
        return [python_exe, str(spec_script)]
    raise TrainSweepError(
        "No SDID spec CLI provider found (install an sdid plugin or configure rule0.plugin_modules)",
        details={"stage": stage, "promotion_sdid_ok": False},
    )


def run_promotion_sdid_gate(
    *,
    repo_dir: Optional[Path] = None,
    config: Optional[ProjectConfig] = None,
    base_ref: Optional[str] = None,
    check_api_drift: bool = False,
    fail_on_unacked_accepted_amendment: bool = False,
    python_exe: Optional[str] = None,
    runner: CommandRunner = default_command_runner,
) -> Dict[str, Any]:
    """Run fail-closed SDID promotion-gate checks (`spec.py`) before promoting to the default branch."""
    resolved_repo = Path(repo_dir or ".").resolve()
    cfg = config if config is not None else load_config(resolved_repo)
    py = python_exe or sys.executable
    spec_cli_prefix = _resolve_spec_cli_prefix(resolved_repo, cfg, python_exe=py, stage="promotion_sdid_gate")
    eff_base_ref = base_ref or _resolve_origin_default_ref(
        runner, resolved_repo, default_branch=cfg.worktree.default_branch
    )
    spec_cmd: List[str] = [*spec_cli_prefix, "--repo-root", str(resolved_repo)]
    if cfg.config_path is not None:
        spec_cmd.extend(["--config", str(cfg.config_path)])
    spec_cmd.extend(
        [
            "--check",
            "--check-index-fresh",
            "--check-graph-imports",
            "--strict-undeclared-deps",
            "--check-module-coverage",
        ]
    )
    if cfg.spec.enforce_unique_module_ownership or cfg.spec.enforce_promotion_sdid_gate:
        spec_cmd.append("--disallow-ambiguous-ownership")
    spec_cmd.extend(["--check-polyglot-roots", "--check-pending-fragments", "--fail-on-pending-fragments"])
    if check_api_drift:
        spec_cmd.append("--check-api-drift")
    spec_cmd.extend(["--check-accepted-amendments", "--base-ref", eff_base_ref])
    if fail_on_unacked_accepted_amendment:
        spec_cmd.append("--fail-on-unacked-accepted-amendment")
    spec_cmd.append("--json")

    spec_res = runner(spec_cmd, resolved_repo, None)
    raw_out = (spec_res.stdout or "").strip()
    spec_payload: Optional[Dict[str, Any]] = None
    parse_error: Optional[str] = None
    if raw_out:
        try:
            loaded = json.loads(raw_out)
        except json.JSONDecodeError as exc:
            parse_error = f"spec.py --json returned invalid JSON: {exc}"
        else:
            if isinstance(loaded, dict):
                spec_payload = loaded
            else:
                parse_error = f"spec.py --json returned {type(loaded).__name__}, expected JSON object"
    else:
        parse_error = "spec.py --json produced empty stdout"

    am_block = spec_payload.get("check_accepted_amendments") if isinstance(spec_payload, dict) else None
    amended_accepted_specs: List[Dict[str, Any]] = (
        list(am_block.get("amended_accepted_specs") or ()) if isinstance(am_block, dict) else []
    )
    conformance_promotions: List[Dict[str, Any]] = (
        list(am_block.get("conformance_promotions") or ()) if isinstance(am_block, dict) else []
    )

    if spec_res.returncode != 0:
        remediation = (
            f"Promotion SDID gate refused promotion. If unmerged fragments remain in {cfg.spec.pending_dir!r}, "
            f"run `{' '.join(spec_cli_prefix)} --repo-root . --defrag --base-ref {eff_base_ref}` "
            "(and fold any prose fragments) before promoting."
        )
        raise TrainSweepError(
            f"{_format_cmd_failure(spec_cmd, spec_res)}\n{remediation}",
            details={
                "stage": "promotion_sdid_gate",
                "promotion_sdid_ok": False,
                "spec_command": spec_cmd,
                "remediation": remediation,
                "amended_accepted_specs": amended_accepted_specs,
                "conformance_promotions": conformance_promotions,
            },
        )
    if spec_payload is None:
        raise TrainSweepError(
            f"Promotion SDID gate failed closed: {parse_error}",
            details={
                "stage": "promotion_sdid_gate",
                "promotion_sdid_ok": False,
                "spec_command": spec_cmd,
            },
        )
    if not isinstance(am_block, dict):
        raise TrainSweepError(
            "Promotion SDID gate failed closed: spec.py --json output missing 'check_accepted_amendments' object.",
            details={
                "stage": "promotion_sdid_gate",
                "promotion_sdid_ok": False,
                "spec_command": spec_cmd,
            },
        )
    if not am_block.get("ok", False):
        raise TrainSweepError(
            "Promotion SDID gate check_accepted_amendments failed: "
            + "; ".join(str(e) for e in (am_block.get("errors") or ())),
            details={
                "stage": "promotion_sdid_gate",
                "promotion_sdid_ok": False,
                "spec_command": spec_cmd,
                "amended_accepted_specs": amended_accepted_specs,
                "conformance_promotions": conformance_promotions,
            },
        )
    return {
        "status": "passed",
        "promotion_sdid_ok": True,
        "command": spec_cmd,
        "base_ref": eff_base_ref,
        "check_api_drift": bool(check_api_drift),
        "fail_on_unacked_accepted_amendment": bool(fail_on_unacked_accepted_amendment),
        "amended_accepted_specs": amended_accepted_specs,
        "conformance_promotions": conformance_promotions,
    }


def run_sweep(
    *,
    prs: Sequence[int],
    base: Optional[str] = None,
    tests: Sequence[str] = (),
    xdist_workers: Optional[int] = None,
    skip_full_tests: bool = False,
    skip_retarget: bool = False,
    push: bool = False,
    mark_integrated: Sequence[int | str] = (),
    dry_run: bool = False,
    merge_main: bool = False,
    check_promotion_gate: bool = False,
    check_api_drift: bool = False,
    fail_on_unacked_accepted_amendment: bool = False,
    base_ref: Optional[str] = None,
    drift_cap_prs: Optional[int] = None,
    repo_dir: Optional[Path] = None,
    config: Optional[ProjectConfig] = None,
    python_exe: Optional[str] = None,
    runner: CommandRunner = default_command_runner,
) -> Dict[str, Any]:
    """Execute a deterministic, fail-closed merge-train sweep and return structured JSON telemetry."""
    resolved_repo = Path(repo_dir or ".").resolve()
    cfg = config if config is not None else load_config(resolved_repo)
    eff_base = base if base is not None else cfg.train.base_branch
    eff_xdist = xdist_workers if xdist_workers is not None else cfg.train.xdist_workers
    eff_drift = drift_cap_prs if drift_cap_prs is not None else cfg.train.drift_cap_prs

    clean_prs, clean_base, clean_issues = _validate_inputs(
        prs,
        eff_base,
        eff_xdist,
        eff_drift,
        mark_integrated,
        push=push,
        dry_run=dry_run,
        default_branch=cfg.worktree.default_branch,
    )
    py = python_exe or sys.executable
    queue_script = None if skip_retarget else _resolve_helper_script(
        resolved_repo, cfg.train.queue_script, "queue.py"
    )

    _ensure_clean_tree(runner, resolved_repo)
    sync_info = _sync_origin_and_check_drift(
        runner,
        resolved_repo,
        clean_base,
        dry_run=dry_run,
        merge_main=merge_main,
        default_branch=cfg.worktree.default_branch,
    )
    pre_sweep_sha = str(sync_info["pre_sweep_sha"])
    prs_ahead_before = int(sync_info["prs_ahead_before"])

    if dry_run:
        projected = prs_ahead_before + len(clean_prs)
        return {
            "status": "dry_run",
            "dry_run": True,
            "base": clean_base,
            "merged_prs": [],
            "planned_prs": clean_prs,
            "train_sha": pre_sweep_sha,
            "prs_ahead_of_main": projected,
            "drift_cap_prs": int(eff_drift),
            "drift_cap_reached": projected >= int(eff_drift),
            "origin_main_ahead": int(sync_info["origin_main_ahead"]),
            "rule0_ok": None,
            "promotion_sdid_gate_required": bool(cfg.spec.enforce_promotion_sdid_gate and not check_promotion_gate),
            "pushed": False,
            "planned_push": bool(push),
            "planned_mark_integrated": clean_issues,
        }

    merged_prs: List[int] = []
    train_sha = pre_sweep_sha
    promotion_sdid_gate: Optional[Dict[str, Any]] = None
    run_sdid_gate = bool(check_promotion_gate)
    try:
        for pr in clean_prs:
            train_sha = _retarget_and_merge_pr(
                runner,
                resolved_repo,
                pr,
                clean_base,
                py,
                queue_script,
                pr_refspec_template=cfg.train.pr_refspec_template,
                config_path=cfg.config_path,
            )
            merged_prs.append(pr)
            _sync_submodules_if_present(
                runner,
                resolved_repo,
                details={"failed_pr": pr, "stage": "submodule_sync"},
            )
        rule0_ok, pytest_summary = _run_validation_suite(
            runner,
            resolved_repo,
            py,
            cfg,
            tests,
            int(eff_xdist),
            skip_full_tests,
            skip_pending_check=run_sdid_gate,
        )
        if run_sdid_gate:
            promotion_sdid_gate = run_promotion_sdid_gate(
                repo_dir=resolved_repo,
                config=cfg,
                base_ref=base_ref or str(sync_info["default_ref"]),
                check_api_drift=check_api_drift,
                fail_on_unacked_accepted_amendment=fail_on_unacked_accepted_amendment,
                python_exe=py,
                runner=runner,
            )
    except TrainSweepError as exc:
        rolled_back = False
        if merged_prs or train_sha != pre_sweep_sha:
            rolled_back = _rollback_branch(runner, resolved_repo, pre_sweep_sha)
        details = dict(exc.details)
        details["merged_prs_before_failure"] = list(merged_prs)
        details["rolled_back_to"] = pre_sweep_sha if rolled_back else None
        raise TrainSweepError(str(exc), details=details) from exc

    default_ref = _resolve_origin_default_ref(runner, resolved_repo, default_branch=cfg.worktree.default_branch)
    prs_ahead_of_main = _count_prs_ahead_of_main(runner, resolved_repo, "HEAD", default_ref=default_ref)
    pushed = False
    if push:
        _run_checked(runner, ["git", "push", "origin", clean_base], resolved_repo, details={"stage": "push"})
        pushed = True

    unlocked_issues: List[Dict[str, Any]] = []
    marked_issues: List[str] = []
    if clean_issues:
        eff_q = _resolve_helper_script(resolved_repo, cfg.train.queue_script, "queue.py")
        if not eff_q.is_file():
            raise TrainSweepError(
                f"Configured queue_script not found: {eff_q}",
                details={"stage": "mark-integrated"},
            )
        cmd = [py, str(eff_q)]
        if cfg.config_path is not None:
            cmd.extend(["--config", str(cfg.config_path)])
        cmd.extend(
            [
                "mark-integrated",
                *[str(i) for i in clean_issues],
                "--branch",
                clean_base,
                "--commit",
                train_sha,
                "--verify-on-branch",
            ]
        )
        if len(merged_prs) == 1:
            cmd.extend(["--pr", str(merged_prs[0])])
        else:
            cmd.extend(["--summary", "Swept PRs: " + ", ".join(f"#{p}" for p in merged_prs)])
        res = _run_checked(runner, cmd, resolved_repo, details={"stage": "mark-integrated"})
        payload = json.loads(res.stdout or "{}")
        unlocked_issues = [x for x in (payload.get("newly_unblocked_on_train") or []) if isinstance(x, dict)]
        marked_issues = [str(x["number"]) for x in (payload.get("issues") or []) if isinstance(x, dict) and "number" in x]

    return {
        "status": "swept",
        "dry_run": False,
        "base": clean_base,
        "merged_prs": merged_prs,
        "train_sha": train_sha,
        "prs_ahead_of_main": prs_ahead_of_main,
        "drift_cap_prs": int(eff_drift),
        "drift_cap_reached": prs_ahead_of_main >= int(eff_drift),
        "origin_main_ahead": int(sync_info["origin_main_ahead"]),
        "rule0_ok": rule0_ok,
        "worker_verify_mode": cfg.train.worker_verify_mode,
        "pytest_summary": pytest_summary,
        "promotion_sdid_gate": promotion_sdid_gate,
        "promotion_sdid_gate_required": bool(cfg.spec.enforce_promotion_sdid_gate and not run_sdid_gate),
        "pushed": pushed,
        "marked_issues": marked_issues,
        "unlocked_issues": unlocked_issues,
    }


def _strip_fenced_code_blocks(text: str) -> str:
    return _FENCED_CODE_BLOCK_RE.sub("", str(text or ""))


def _extract_issue_ids_for_pattern(
    text: str,
    numeric_re: re.Pattern[str],
    alpha_re: re.Pattern[str],
    *,
    github_repo: str = "",
    allow_alphanumeric: bool = False,
) -> List[str]:
    clean_repo = github_repo.strip().lower()
    hits: List[Tuple[int, str]] = []
    for m in numeric_re.finditer(text):
        md_url_num = m.group("md_url_num")
        url_num = m.group("url_num")
        qual_num = m.group("qual_num")
        local_num = m.group("local_num")
        if md_url_num is not None:
            ref_repo = (m.group("md_url_repo") or "").strip().lower()
            if clean_repo and ref_repo != clean_repo:
                continue
            num = int(md_url_num)
            if num > 0:
                hits.append((m.start(), str(num)))
        elif url_num is not None:
            ref_repo = (m.group("url_repo") or "").strip().lower()
            if clean_repo and ref_repo != clean_repo:
                continue
            num = int(url_num)
            if num > 0:
                hits.append((m.start(), str(num)))
        elif qual_num is not None:
            ref_repo = (m.group("qual_repo") or "").strip().lower()
            if clean_repo and ref_repo != clean_repo:
                continue
            num = int(qual_num)
            if num > 0:
                hits.append((m.start(), str(num)))
        elif local_num is not None:
            num = int(local_num)
            if num > 0:
                hits.append((m.start(), str(num)))
    if allow_alphanumeric:
        for m in alpha_re.finditer(text):
            key = m.group("alpha_key").strip()
            if key:
                hits.append((m.start(), key))
    hits.sort(key=lambda item: item[0])
    ordered: List[str] = []
    seen: set[str] = set()
    for _pos, issue_id in hits:
        if issue_id not in seen:
            seen.add(issue_id)
            ordered.append(issue_id)
    return ordered


def extract_issue_references(
    text: str,
    *,
    github_repo: str = "",
    allow_alphanumeric: bool = False,
) -> Tuple[List[str], List[str]]:
    """Parse ``(closing_issues, skipped_ref_issues)`` from commit or PR text.

    Strictly separates closing keywords (``Closes`` / ``Fixes`` / ``Resolves``) from
    non-closing references (``Refs`` / ``Part of`` / ``Related to`` / ``See``).
    """
    cleaned = _strip_fenced_code_blocks(text)
    closing = _extract_issue_ids_for_pattern(
        cleaned,
        _CLOSING_NUMERIC_RE,
        _CLOSING_ALPHA_RE,
        github_repo=github_repo,
        allow_alphanumeric=allow_alphanumeric,
    )
    non_closing = _extract_issue_ids_for_pattern(
        cleaned,
        _NON_CLOSING_NUMERIC_RE,
        _NON_CLOSING_ALPHA_RE,
        github_repo=github_repo,
        allow_alphanumeric=allow_alphanumeric,
    )
    closing_set = set(closing)
    skipped_refs = [iid for iid in non_closing if iid not in closing_set]
    return closing, skipped_refs


def _infer_github_repo_from_origin(runner: CommandRunner, repo_dir: Path) -> str:
    res = runner(["git", "remote", "get-url", "origin"], repo_dir, None)
    if res.returncode != 0:
        return ""
    m = _GITHUB_REMOTE_SLUG_RE.search(res.stdout.strip())
    return m.group(1) if m else ""


def discover_promotion_issue_references(
    *,
    repo_dir: Path,
    old_sha: str,
    new_sha: str,
    config: Optional[ProjectConfig] = None,
    github_repo: Optional[str] = None,
    runner: CommandRunner = default_command_runner,
) -> Dict[str, Any]:
    """Inspect commits and merged PR bodies in ``old_sha..new_sha`` for closing vs non-closing issue refs."""
    resolved_repo = Path(repo_dir).resolve()
    cfg = config if config is not None else load_config(resolved_repo)
    allow_alphanumeric = cfg.queue.tracker_backend != "github"
    eff_repo = (
        (github_repo or "").strip()
        or cfg.github_repo.strip()
        or _infer_github_repo_from_origin(runner, resolved_repo)
    )

    if old_sha == new_sha:
        return {
            "commit_count": 0,
            "merged_prs": [],
            "closing_issues": [],
            "skipped_ref_issues": [],
        }

    log_res = _run_checked(
        runner,
        ["git", "log", "--format=%H%x1f%P%x1f%s%x1f%B%x1e", f"{old_sha}..{new_sha}"],
        resolved_repo,
        details={"stage": "inspect_commits"},
    )
    fp_res = _run_checked(
        runner,
        ["git", "log", "--first-parent", "--format=%H", f"{old_sha}..{new_sha}"],
        resolved_repo,
        details={"stage": "inspect_commits"},
    )
    first_parent_shas = {line.strip() for line in fp_res.stdout.splitlines() if line.strip()}
    raw_records = [rec for rec in log_res.stdout.split("\x1e") if rec.strip()]
    commit_count = len(raw_records)
    pr_candidates: Dict[int, bool] = {}  # pr_num -> is_candidate (False = definite merge PR)
    pr_order: List[int] = []
    closing_ordered: List[str] = []
    closing_seen: set[str] = set()
    ref_ordered: List[str] = []
    ref_seen: set[str] = set()

    def _merge_refs(text_blob: str) -> None:
        c_list, r_list = extract_issue_references(
            text_blob,
            github_repo=eff_repo,
            allow_alphanumeric=allow_alphanumeric,
        )
        for cid in c_list:
            if cid not in closing_seen:
                closing_seen.add(cid)
                closing_ordered.append(cid)
        for rid in r_list:
            if rid not in ref_seen:
                ref_seen.add(rid)
                ref_ordered.append(rid)

    for rec in raw_records:
        parts = rec.split("\x1f", 3)
        if len(parts) < 4:
            raise TrainSweepError(
                f"Unexpected git log record format while inspecting {old_sha}..{new_sha}.",
                details={"stage": "inspect_commits"},
            )
        commit_sha = parts[0].strip()
        parents = parts[1].strip().split()
        subject = parts[2].strip()
        body = parts[3]

        if len(parents) >= 2:
            for pr_match in _MERGE_PR_SUBJECT_RE.finditer(subject):
                pr_num = int(pr_match.group(1))
                if pr_num > 0:
                    if pr_num not in pr_candidates:
                        pr_order.append(pr_num)
                    pr_candidates[pr_num] = False
        elif len(parents) == 1 and commit_sha in first_parent_shas:
            sq_match = _SQUASH_PR_SUBJECT_RE.search(subject)
            if sq_match:
                pr_num = int(sq_match.group(1))
                if pr_num > 0 and pr_num not in pr_candidates:
                    pr_order.append(pr_num)
                    pr_candidates[pr_num] = True
        _merge_refs(body)

    merged_prs: List[int] = []
    if cfg.queue.tracker_backend == "github" and eff_repo and pr_order:
        for pr_num in pr_order:
            is_candidate = pr_candidates[pr_num]
            pr_cmd = ["gh", "pr", "view", str(pr_num), "--repo", eff_repo, "--json", "number,title,body"]
            pr_res = runner(pr_cmd, resolved_repo, None)
            if pr_res.returncode != 0:
                combined_err = f"{pr_res.stderr}\n{pr_res.stdout}"
                if is_candidate and _GH_NOT_A_PR_RE.search(combined_err):
                    continue
                raise TrainSweepError(
                    f"Failed to inspect merged PR #{pr_num} via gh pr view: {_format_cmd_failure(pr_cmd, pr_res)}",
                    details={"stage": "inspect_pr_bodies", "failed_pr": pr_num, "repo": eff_repo},
                )
            try:
                pr_data = json.loads(pr_res.stdout or "{}")
            except json.JSONDecodeError as exc:
                raise TrainSweepError(
                    f"Invalid JSON from `gh pr view {pr_num}`: {exc}",
                    details={"stage": "inspect_pr_bodies", "failed_pr": pr_num},
                ) from exc
            if not isinstance(pr_data, dict):
                raise TrainSweepError(
                    f"Unexpected JSON type from `gh pr view {pr_num}`: {type(pr_data).__name__}",
                    details={"stage": "inspect_pr_bodies", "failed_pr": pr_num},
                )
            merged_prs.append(pr_num)
            pr_blob = f"{pr_data.get('title') or ''}\n\n{pr_data.get('body') or ''}"
            _merge_refs(pr_blob)
    else:
        merged_prs = [pr_num for pr_num in pr_order if not pr_candidates[pr_num]]

    skipped_refs = [rid for rid in ref_ordered if rid not in closing_seen]
    return {
        "commit_count": commit_count,
        "merged_prs": merged_prs,
        "closing_issues": closing_ordered,
        "skipped_ref_issues": skipped_refs,
    }


def _validate_integration_base(base: str, *, default_branch: Optional[str] = None) -> str:
    clean_base = str(base or "").strip().removeprefix("refs/heads/")
    protected_bases = {"main", "master"}
    if default_branch and default_branch.strip():
        clean_default = default_branch.strip().removeprefix("origin/").removeprefix("refs/heads/").strip()
        if clean_default:
            protected_bases.add(clean_default)
    if not clean_base or clean_base.startswith("origin/") or clean_base in protected_bases:
        raise TrainSweepError(f"--base must be a non-default local integration branch name (got {base!r}).")
    return clean_base


def _should_run_promotion_sdid_gate(
    resolved_repo: Path,
    cfg: ProjectConfig,
    *,
    check_api_drift: bool,
    fail_on_unacked_accepted_amendment: bool = False,
) -> bool:
    """Return True when SDID promotion-gate checks should run for ``resolved_repo``."""
    scfg = cfg.spec
    if check_api_drift or fail_on_unacked_accepted_amendment:
        return True
    if (
        scfg.enforce_promotion_sdid_gate
        or scfg.enforce_graph_imports
        or scfg.enforce_module_coverage
        or scfg.enforce_unique_module_ownership
        or scfg.enforce_declared_depends_on
        or scfg.enforce_polyglot_roots
        or scfg.require_spec_touch_on_new_module
    ):
        return True
    return (resolved_repo / scfg.spec_dir).exists()


def promote_main(
    *,
    base: Optional[str] = None,
    dry_run: bool = False,
    check_api_drift: bool = False,
    fail_on_unacked_accepted_amendment: bool = False,
    base_ref: Optional[str] = None,
    repo_dir: Optional[Path] = None,
    config: Optional[ProjectConfig] = None,
    python_exe: Optional[str] = None,
    runner: CommandRunner = default_command_runner,
) -> Dict[str, Any]:
    """Atomically promote `<base>` to `<default_branch>` (fast-forward only) and auto-resolve closing issues."""
    resolved_repo = Path(repo_dir or ".").resolve()
    cfg = config if config is not None else load_config(resolved_repo)
    py = python_exe or sys.executable
    eff_base = base if base is not None else cfg.train.base_branch
    clean_base = _validate_integration_base(eff_base, default_branch=cfg.worktree.default_branch)

    _ensure_clean_tree(runner, resolved_repo)
    _run_checked(runner, ["git", "fetch", "origin", "--prune"], resolved_repo, details={"stage": "fetch"})

    default_ref = base_ref or _resolve_origin_default_ref(
        runner, resolved_repo, default_branch=cfg.worktree.default_branch
    )
    default_branch_name = default_ref.strip().removeprefix("origin/").removeprefix("refs/heads/").strip()
    if not default_branch_name or default_branch_name == clean_base:
        raise TrainSweepError(
            f"Resolved default branch {default_branch_name!r} is invalid or matches integration base {clean_base!r}.",
            details={"stage": "resolve_refs", "default_ref": default_ref, "base": clean_base},
        )
    old_main_sha = _run_checked(
        runner,
        ["git", "rev-parse", "--verify", default_ref],
        resolved_repo,
        details={"stage": "resolve_refs", "default_ref": default_ref},
    ).stdout.strip()

    origin_base = f"origin/{clean_base}"
    has_local_base = (
        runner(["git", "show-ref", "--verify", "--quiet", f"refs/heads/{clean_base}"], resolved_repo, None).returncode
        == 0
    )
    has_origin_base = (
        runner(["git", "rev-parse", "--verify", origin_base], resolved_repo, None).returncode == 0
    )
    if has_local_base:
        if has_origin_base:
            behind_res = _run_checked(
                runner,
                ["git", "rev-list", "--count", f"{clean_base}..{origin_base}"],
                resolved_repo,
                details={"stage": "resolve_refs"},
            )
            behind_count = int(behind_res.stdout.strip() or "0")
            if behind_count > 0:
                raise TrainSweepError(
                    f"Local branch '{clean_base}' is behind {origin_base} by {behind_count} commit(s); "
                    f"sync '{clean_base}' with {origin_base} before running --promote-main.",
                    details={"stage": "resolve_refs", "behind_count": behind_count, "base": clean_base},
                )
        source_ref = clean_base
        promoted_sha = _run_checked(
            runner,
            ["git", "rev-parse", "--verify", clean_base],
            resolved_repo,
            details={"stage": "resolve_refs"},
        ).stdout.strip()
        push_refspec = f"{clean_base}:{default_branch_name}"
    elif has_origin_base:
        source_ref = origin_base
        promoted_sha = _run_checked(
            runner,
            ["git", "rev-parse", "--verify", origin_base],
            resolved_repo,
            details={"stage": "resolve_refs"},
        ).stdout.strip()
        push_refspec = f"{promoted_sha}:refs/heads/{default_branch_name}"
    else:
        raise TrainSweepError(
            f"Integration branch '{clean_base}' was not found locally or at '{origin_base}'.",
            details={"stage": "resolve_refs", "base": clean_base},
        )

    head_sha = _run_checked(
        runner,
        ["git", "rev-parse", "HEAD"],
        resolved_repo,
        details={"stage": "resolve_refs"},
    ).stdout.strip()
    if head_sha != promoted_sha:
        raise TrainSweepError(
            f"Checked-out HEAD ({head_sha[:10]}) does not match {source_ref} ({promoted_sha[:10]}); "
            f"checkout '{clean_base}' before running --promote-main so promotion gates validate the exact promoted tree.",
            details={
                "stage": "head_alignment",
                "head_sha": head_sha,
                "promoted_sha": promoted_sha,
                "base": clean_base,
            },
        )

    ff_res = runner(["git", "merge-base", "--is-ancestor", default_ref, source_ref], resolved_repo, None)
    if ff_res.returncode != 0:
        raise TrainSweepError(
            f"Cannot fast-forward {default_ref} ({old_main_sha[:10]}) to {source_ref} ({promoted_sha[:10]}): "
            f"{default_ref} is not an ancestor of {source_ref}. "
            f"Sync {default_ref} into '{clean_base}' first via `--merge-main` before promoting.",
            details={
                "stage": "fast_forward_check",
                "old_main_sha": old_main_sha,
                "promoted_sha": promoted_sha,
                "default_ref": default_ref,
                "base": clean_base,
            },
        )

    promotion_gate_ok: Optional[bool]
    if _should_run_promotion_sdid_gate(
        resolved_repo,
        cfg,
        check_api_drift=check_api_drift,
        fail_on_unacked_accepted_amendment=fail_on_unacked_accepted_amendment,
    ):
        promotion_gate = run_promotion_sdid_gate(
            repo_dir=resolved_repo,
            config=cfg,
            base_ref=default_ref,
            check_api_drift=check_api_drift,
            fail_on_unacked_accepted_amendment=fail_on_unacked_accepted_amendment,
            python_exe=py,
            runner=runner,
        )
        promotion_gate_ok = bool(promotion_gate.get("promotion_sdid_ok"))
    else:
        promotion_gate = {
            "status": "skipped",
            "reason": "no_spec_dir_or_sdid_gates",
        }
        promotion_gate_ok = None
    amended_accepted_specs: List[Dict[str, Any]] = list(promotion_gate.get("amended_accepted_specs") or ())

    refs_info = discover_promotion_issue_references(
        repo_dir=resolved_repo,
        old_sha=old_main_sha,
        new_sha=promoted_sha,
        config=cfg,
        runner=runner,
    )
    closing_issues: List[str] = list(refs_info["closing_issues"])
    skipped_ref_issues: List[str] = list(refs_info["skipped_ref_issues"])
    merged_prs: List[int] = list(refs_info["merged_prs"])
    commit_count = int(refs_info["commit_count"])

    if dry_run:
        diff_stat = ""
        if old_main_sha != promoted_sha:
            diff_stat = _run_checked(
                runner,
                ["git", "diff", "--stat", f"{old_main_sha}..{promoted_sha}"],
                resolved_repo,
                details={"stage": "diff_preview"},
            ).stdout.strip()
        return {
            "status": "dry_run",
            "dry_run": True,
            "base": clean_base,
            "default_branch": default_branch_name,
            "default_ref": default_ref,
            "old_main_sha": old_main_sha,
            "promoted_sha": promoted_sha,
            "commits_to_promote": commit_count,
            "diff_stat": diff_stat,
            "merged_prs": merged_prs,
            "promotion_gate_ok": promotion_gate_ok,
            "promotion_sdid_gate": promotion_gate,
            "amended_accepted_specs": amended_accepted_specs,
            "pushed": False,
            "planned_resolve_issues": closing_issues,
            "resolved_issues": [],
            "skipped_ref_issues": skipped_ref_issues,
        }

    pushed = False
    if old_main_sha != promoted_sha:
        _run_checked(
            runner,
            ["git", "push", "origin", push_refspec],
            resolved_repo,
            details={"stage": "push_main", "old_main_sha": old_main_sha, "promoted_sha": promoted_sha},
        )
        pushed = True
        _run_checked(
            runner,
            ["git", "fetch", "origin", default_branch_name],
            resolved_repo,
            details={"stage": "fetch_after_push", "promoted_sha": promoted_sha},
        )

    resolved_issues: List[str] = []
    already_resolved_issues: List[str] = []
    if closing_issues:
        eff_q = _resolve_helper_script(resolved_repo, cfg.train.queue_script, "queue.py")
        if not eff_q.is_file():
            raise TrainSweepError(
                f"Configured queue_script not found: {eff_q}",
                details={"stage": "resolve", "old_main_sha": old_main_sha, "promoted_sha": promoted_sha},
            )
        resolve_cmd: List[str] = [py, str(eff_q), "--repo-dir", str(resolved_repo)]
        if cfg.config_path is not None:
            resolve_cmd.extend(["--config", str(cfg.config_path)])
        resolve_cmd.extend(
            [
                "resolve",
                *closing_issues,
                "--commit",
                promoted_sha,
                "--verify-on-main",
            ]
        )
        if merged_prs:
            resolve_cmd.extend(
                [
                    "--summary",
                    f"Promoted {clean_base} -> {default_branch_name} (PRs: "
                    + ", ".join(f"#{p}" for p in merged_prs)
                    + ")",
                ]
            )
        else:
            resolve_cmd.extend(["--summary", f"Promoted {clean_base} -> {default_branch_name}"])
        res = _run_checked(
            runner,
            resolve_cmd,
            resolved_repo,
            details={"stage": "resolve", "old_main_sha": old_main_sha, "promoted_sha": promoted_sha},
        )
        payload = json.loads(res.stdout or "{}")
        resolved_issues = [str(x) for x in (payload.get("resolved") or [])]
        already_resolved_issues = [str(x) for x in (payload.get("already_resolved") or [])]

    return {
        "status": "promoted",
        "dry_run": False,
        "base": clean_base,
        "default_branch": default_branch_name,
        "default_ref": default_ref,
        "old_main_sha": old_main_sha,
        "promoted_sha": promoted_sha,
        "commits_promoted": commit_count,
        "merged_prs": merged_prs,
        "promotion_gate_ok": promotion_gate_ok,
        "promotion_sdid_gate": promotion_gate,
        "amended_accepted_specs": amended_accepted_specs,
        "pushed": pushed,
        "resolved_issues": resolved_issues,
        "already_resolved_issues": already_resolved_issues,
        "skipped_ref_issues": skipped_ref_issues,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Deterministic, fail-closed merge-train sweep CLI (Rule 0).")
    parser.add_argument("--prs", nargs="+", type=int, default=None)
    parser.add_argument("--base", default=None)
    parser.add_argument("--tests", nargs="*", default=[])
    parser.add_argument("--xdist-workers", type=int, default=None)
    parser.add_argument("--skip-full-tests", dest="skip_full_tests", action="store_true")
    parser.add_argument("--skip-retarget", action="store_true")
    parser.add_argument("--push", action="store_true")
    parser.add_argument("--mark-integrated", nargs="*", type=str, default=[])
    parser.add_argument("--merge-main", action="store_true", help="Sync origin/<default_branch> into <base> via --no-ff merge when ahead mid-sprint")
    parser.add_argument("--check-promotion-gate", action="store_true", help="Run fail-closed SDID promotion gate checks before promoting <base> to the default branch")
    parser.add_argument("--promote-main", action="store_true", help="Explicitly fast-forward <base> onto <default_branch> after passing promotion gates and auto-resolve closing-keyword issues (supports --dry-run)")
    parser.add_argument("--check-api-drift", action="store_true", help="With --check-promotion-gate or --promote-main, also enforce spec.py --check-api-drift against --base-ref (or origin/<default_branch>)")
    parser.add_argument("--fail-on-unacked-accepted-amendment", action="store_true", help="With --check-promotion-gate or --promote-main, fail closed if an already-accepted spec changed without evidence-backed rationale")
    parser.add_argument("--base-ref", default=None, help="Optional base git ref for --check-promotion-gate / --promote-main / --check-api-drift (default: origin/<default_branch>)")
    parser.add_argument("--drift-cap-prs", type=int, default=None)
    parser.add_argument("--repo-dir", default=".")
    parser.add_argument("--config", default=None)
    parser.add_argument("--dry-run", action="store_true")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.promote_main and args.prs:
        parser.error("--promote-main cannot be combined with --prs; sweep PRs first, obtain human approval, then run --promote-main explicitly")
    if args.promote_main and (args.merge_main or args.mark_integrated):
        parser.error("--promote-main cannot be combined with --merge-main or --mark-integrated")
    if not args.prs and not args.check_promotion_gate and not args.promote_main:
        parser.error("--prs is required unless --check-promotion-gate or --promote-main is specified")
    if args.check_api_drift and not (args.check_promotion_gate or args.promote_main):
        parser.error("--check-api-drift requires --check-promotion-gate or --promote-main")
    if args.fail_on_unacked_accepted_amendment and not (args.check_promotion_gate or args.promote_main):
        parser.error("--fail-on-unacked-accepted-amendment requires --check-promotion-gate or --promote-main")
    if args.base_ref and not (args.check_promotion_gate or args.promote_main):
        parser.error("--base-ref requires --check-promotion-gate or --promote-main")
    try:
        repo_path = Path(args.repo_dir).resolve()
        cfg = load_config(repo_path, config_path=Path(args.config) if args.config else None)
        if args.promote_main:
            summary = promote_main(
                base=args.base,
                dry_run=args.dry_run,
                check_api_drift=args.check_api_drift,
                fail_on_unacked_accepted_amendment=args.fail_on_unacked_accepted_amendment,
                base_ref=args.base_ref,
                repo_dir=repo_path,
                config=cfg,
            )
        elif args.check_promotion_gate and not args.prs:
            summary = run_promotion_sdid_gate(
                repo_dir=repo_path,
                config=cfg,
                base_ref=args.base_ref,
                check_api_drift=args.check_api_drift,
                fail_on_unacked_accepted_amendment=args.fail_on_unacked_accepted_amendment,
            )
        else:
            summary = run_sweep(
                prs=args.prs or (),
                base=args.base,
                tests=args.tests,
                xdist_workers=args.xdist_workers,
                skip_full_tests=args.skip_full_tests,
                skip_retarget=args.skip_retarget,
                push=args.push,
                mark_integrated=args.mark_integrated,
                dry_run=args.dry_run,
                merge_main=args.merge_main,
                check_promotion_gate=args.check_promotion_gate,
                check_api_drift=args.check_api_drift,
                fail_on_unacked_accepted_amendment=args.fail_on_unacked_accepted_amendment,
                base_ref=args.base_ref,
                drift_cap_prs=args.drift_cap_prs,
                repo_dir=repo_path,
                config=cfg,
            )
    except (TrainSweepError, ValueError, json.JSONDecodeError) as exc:
        details = exc.details if isinstance(exc, TrainSweepError) else {}
        print(json.dumps({"status": "error", "error": str(exc), **details}, indent=2), file=sys.stderr)
        return 1
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
