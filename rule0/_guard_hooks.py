"""Shell tokenizer, PR integration train guard, and release-command classifier for `rule0.guard`.

Pure Python standard library; depends only on `rule0.config`.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
from typing import Dict, List, Optional, Sequence, Set, Tuple

from rule0._guard_gh_leak import (
    VisibilityResolver,
    advance_shell_cwd,
    check_cross_repo_gh_leak_guard_impl,
    exe_stem,
    extract_flag_inline_value,
    normalize_github_repo_slug,
    parse_gh_write_cmd,
    resolve_cmd_dir,
    resolve_origin_github_repo,
    split_shell_commands,
    split_shell_commands_with_env,
)
from rule0.config import ProjectConfig, find_config_path, load_config

_CONSOLIDATION_BRANCH_RE = re.compile(r"(?:^|/)(?:integrate|batch|consolidate|dependabot)", re.IGNORECASE)

_GH_PR_MERGE_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "-R",
        "--repo",
        "-t",
        "--subject",
        "-b",
        "--body",
        "-F",
        "--body-file",
        "-A",
        "--author-email",
        "--match-head-commit",
    }
)
_GH_PR_CLOSE_VALUE_FLAGS: frozenset[str] = frozenset({"-R", "--repo", "-c", "--comment"})
_GIT_GLOBAL_VALUE_FLAGS: frozenset[str] = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace"})
_GIT_MERGE_VALUE_FLAGS: frozenset[str] = frozenset(
    {"-m", "-F", "--file", "-s", "--strategy", "-X", "--strategy-option", "-S"}
)
_GIT_PUSH_VALUE_FLAGS: frozenset[str] = frozenset(
    {"--repo", "-o", "--push-option", "--receive-pack", "--exec"}
)
CHECKOUT_PATHSPEC_FLAGS: frozenset[str] = frozenset({"-p", "--patch", "--ours", "--theirs", "-m", "--merge"})



def _parse_gh_pr_subcmd(tokens: Sequence[str]) -> Optional[Tuple[str, List[str]]]:
    """Return ``(pr_subcmd, pr_args)`` for ``gh [<global flags>] pr <subcmd> ...``, or ``None``."""
    gh_idx = 1
    while gh_idx < len(tokens):
        gtok = tokens[gh_idx]
        if gtok in ("-R", "--repo", "--hostname") and gh_idx + 1 < len(tokens):
            gh_idx += 2
            continue
        if gtok.startswith("-"):
            gh_idx += 1
            continue
        break
    if gh_idx + 1 >= len(tokens) or tokens[gh_idx] != "pr":
        return None
    return tokens[gh_idx + 1], list(tokens[gh_idx + 2 :])



def extract_first_positional(args_seq: Sequence[str], value_flags: frozenset[str]) -> Optional[str]:
    i = 0
    while i < len(args_seq):
        tok = args_seq[i]
        if tok == "--":
            return args_seq[i + 1] if i + 1 < len(args_seq) else None
        if tok in value_flags:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return tok
    return None


def resolve_git_branch(worktree_dir: Path) -> str:
    """Return the active Git branch name for ``worktree_dir``, or empty string."""
    if not worktree_dir.exists():
        return ""
    try:
        proc = subprocess.run(
            ["git", "-C", str(worktree_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5.0,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return proc.stdout.strip() if proc.returncode == 0 else ""


def resolve_upstream_default_ref(
    worktree_dir: Path,
    default_branch: Optional[str] = None,
) -> str:
    """Resolve the upstream default branch (`default_branch`, `origin/HEAD`, `origin/main`, `origin/master`)."""
    candidates: List[str] = []
    if default_branch and default_branch.strip():
        clean = default_branch.strip().removeprefix("origin/").removeprefix("refs/heads/").strip()
        if clean:
            candidates.append(f"origin/{clean}")
    try:
        sym = subprocess.run(
            ["git", "-C", str(worktree_dir), "symbolic-ref", "--short", "refs/remotes/origin/HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5.0,
        )
        if sym.returncode == 0 and sym.stdout.strip().startswith("origin/"):
            ref = sym.stdout.strip()
            if ref not in candidates:
                candidates.append(ref)
    except (OSError, subprocess.TimeoutExpired):
        pass  # rule0-ok: fall back to configured/conventional upstream refs on hook timeout
    for fallback in ("origin/main", "origin/master"):
        if fallback not in candidates:
            candidates.append(fallback)
    for cand in candidates:
        try:
            chk = subprocess.run(
                ["git", "-C", str(worktree_dir), "rev-parse", "--verify", cand],
                capture_output=True,
                text=True,
                check=False,
                timeout=5.0,
            )
            if chk.returncode == 0:
                return cand
        except (OSError, subprocess.TimeoutExpired):
            continue
    return candidates[0]


def branch_not_yet_landed_on_main(
    worktree_dir: Path,
    branch_name: str,
    *,
    default_branch: Optional[str] = None,
) -> bool:
    """Return True when ``HEAD`` in ``worktree_dir`` is not yet an ancestor of the upstream default branch."""
    if not worktree_dir.exists():
        return True
    upstream_ref = resolve_upstream_default_ref(worktree_dir, default_branch=default_branch)
    try:
        proc = subprocess.run(
            ["git", "-C", str(worktree_dir), "merge-base", "--is-ancestor", "HEAD", upstream_ref],
            capture_output=True,
            text=True,
            check=False,
            timeout=5.0,
        )
    except (OSError, subprocess.TimeoutExpired):
        return bool(branch_name)
    if proc.returncode == 0:
        return False
    return bool(branch_name)


def parse_git_prefix(tokens: Sequence[str], base_dir: Path) -> Tuple[Path, Optional[str], Sequence[str]]:
    seg_dir = base_dir
    idx = 1
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "-C" and idx + 1 < len(tokens):
            seg_dir = resolve_cmd_dir(seg_dir, tokens[idx + 1])
            idx += 2
            continue
        if tok in _GIT_GLOBAL_VALUE_FLAGS and idx + 1 < len(tokens):
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        break
    if idx >= len(tokens):
        return seg_dir, None, ()
    return seg_dir, tokens[idx], tokens[idx + 1 :]


def _is_ff_only_git_merge(sub_args: Sequence[str]) -> bool:
    has_ff_only = False
    i = 0
    while i < len(sub_args):
        arg = sub_args[i]
        if arg == "--":
            break
        if arg in _GIT_MERGE_VALUE_FLAGS:
            i += 2
            continue
        if arg == "--ff-only":
            has_ff_only = True
        elif arg in ("--no-ff", "--ff", "--squash") or arg.startswith("--squash="):
            return False
        i += 1
    return has_ff_only


def _resolve_git_upstream(worktree_dir: Path) -> str:
    """Return the upstream tracking ref (e.g. ``origin/main``) for HEAD, or empty string."""
    if not worktree_dir.exists():
        return ""
    try:
        proc = subprocess.run(
            ["git", "-C", str(worktree_dir), "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5.0,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return proc.stdout.strip() if proc.returncode == 0 else ""


def _resolve_default_branch_targets(
    seg_dir: Path,
    default_branch: Optional[str],
) -> Tuple[str, Set[str]]:
    if default_branch and default_branch.strip():
        clean = default_branch.strip().removeprefix("origin/").removeprefix("refs/heads/").strip()
        if clean:
            return clean, {clean}
    if seg_dir.exists():
        for check_cmd in (
            ["git", "-C", str(seg_dir), "symbolic-ref", "--short", "refs/remotes/origin/HEAD"],
            ["git", "-C", str(seg_dir), "rev-parse", "--verify", "origin/main"],
            ["git", "-C", str(seg_dir), "rev-parse", "--verify", "origin/master"],
        ):
            try:
                proc = subprocess.run(
                    check_cmd,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=5.0,
                )
            except (OSError, subprocess.TimeoutExpired):
                continue
            if proc.returncode == 0:
                if check_cmd[3] == "symbolic-ref":
                    out = proc.stdout.strip()
                    if out.startswith("origin/"):
                        name = out.removeprefix("origin/").strip()
                        if name:
                            return name, {name}
                else:
                    name = check_cmd[-1].removeprefix("origin/")
                    return name, {name}
    return "main", {"main", "master"}


def _git_branch_exists(worktree_dir: Path, branch_name: str) -> bool:
    """Return True if ``branch_name`` exists as a local branch or ``origin/<branch_name>`` ref."""
    clean = branch_name.strip().removeprefix("origin/").removeprefix("refs/heads/").strip()
    if not clean or not worktree_dir.exists():
        return False
    for full_ref in (f"refs/heads/{clean}", f"refs/remotes/origin/{clean}"):
        try:
            proc = subprocess.run(
                ["git", "-C", str(worktree_dir), "show-ref", "--verify", "--quiet", full_ref],
                capture_output=True,
                text=True,
                check=False,
                timeout=5.0,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        if proc.returncode == 0:
            return True
    return False


def _resolve_train_config_branches(
    seg_dir: Path,
    base_dir: Path,
    *,
    default_branch: Optional[str],
    integration_branch: Optional[str],
) -> Tuple[str, Optional[str]]:
    """Return ``(configured_integration_branch, effective_default_branch)``."""
    eff_default = default_branch
    if integration_branch is not None:
        clean_int = integration_branch.strip().removeprefix("origin/").removeprefix("refs/heads/").strip()
        return clean_int, eff_default
    git_dir = seg_dir if seg_dir.exists() else base_dir
    fallback_candidate = "integrate/train"
    cand_dirs = (seg_dir,) if seg_dir == base_dir else (seg_dir, base_dir)
    for cand_dir in cand_dirs:
        if not cand_dir.exists():
            continue
        cfg_path = find_config_path(cand_dir)
        if cfg_path is not None:
            cfg = load_config(cand_dir, config_path=cfg_path)
            if not eff_default and cfg.worktree.default_branch:
                eff_default = cfg.worktree.default_branch
            raw_doc = json.loads(cfg_path.read_text(encoding="utf-8"))
            raw_train = raw_doc.get("train") if isinstance(raw_doc, dict) else None
            raw_queue = raw_doc.get("queue") if isinstance(raw_doc, dict) else None
            explicit_raw = ""
            if isinstance(raw_train, dict) and "base_branch" in raw_train:
                explicit_raw = cfg.train.base_branch
            elif isinstance(raw_queue, dict) and "integration_branch" in raw_queue:
                explicit_raw = cfg.queue.integration_branch
            if explicit_raw:
                clean_int = explicit_raw.strip().removeprefix("origin/").removeprefix("refs/heads/").strip()
                return clean_int, eff_default
            fallback_candidate = (cfg.train.base_branch or cfg.queue.integration_branch or "").strip()
            fallback_candidate = fallback_candidate.removeprefix("origin/").removeprefix("refs/heads/").strip()
            break
    if fallback_candidate and _git_branch_exists(git_dir, fallback_candidate):
        return fallback_candidate, eff_default
    return "", eff_default


def parse_git_push_args(sub_args: Sequence[str]) -> Tuple[List[str], Dict[str, bool]]:
    """Parse ``git push`` refspecs and key flags (excluding the remote positional arg)."""
    flags: Dict[str, bool] = {"tags": False, "mirror": False, "all": False, "branches": False, "delete": False}
    has_repo_flag = False
    positionals: List[str] = []
    i = 0
    while i < len(sub_args):
        tok = sub_args[i]
        if tok == "--":
            positionals.extend(sub_args[i + 1 :])
            break
        if tok in _GIT_PUSH_VALUE_FLAGS:
            if tok == "--repo":
                has_repo_flag = True
            i += 2
            continue
        if tok.startswith("--repo="):
            has_repo_flag = True
            i += 1
            continue
        if tok == "--tags":
            flags["tags"] = True
            i += 1
            continue
        if tok == "--mirror":
            flags["mirror"] = True
            i += 1
            continue
        if tok == "--all":
            flags["all"] = True
            i += 1
            continue
        if tok == "--branches":
            flags["branches"] = True
            i += 1
            continue
        if tok in ("-d", "--delete"):
            flags["delete"] = True
            i += 1
            continue
        if tok.startswith("-"):
            i += 1
            continue
        positionals.append(tok)
        i += 1
    refspecs = positionals if has_repo_flag else positionals[1:]
    return refspecs, flags


def _check_raw_default_branch_push(
    sub_args: Sequence[str],
    seg_dir: Path,
    base_dir: Path,
    eff_br: str,
    *,
    default_branch: Optional[str],
    integration_branch: Optional[str],
) -> Optional[str]:
    configured_integration, eff_default = _resolve_train_config_branches(
        seg_dir,
        base_dir,
        default_branch=default_branch,
        integration_branch=integration_branch,
    )
    primary_default, default_targets = _resolve_default_branch_targets(seg_dir, eff_default)
    train_mode_active = bool(configured_integration) and configured_integration not in default_targets
    is_train_branch = eff_br.startswith(("integrate/", "batch/")) or (
        train_mode_active and eff_br == configured_integration
    )

    refspecs, flags = parse_git_push_args(sub_args)
    bulk_push_flag = (
        "--mirror"
        if flags["mirror"]
        else "--all"
        if flags["all"]
        else "--branches"
        if flags["branches"]
        else None
    )
    if bulk_push_flag and (train_mode_active or is_train_branch):
        return (
            f"[PR Integration Gate] Raw `git push {bulk_push_flag}` targeting default branch `{primary_default}` "
            "is blocked while integration-train mode is active. "
            "Promote atomically via `poweruser train --promote-main` (preview first with `--dry-run`)."
        )

    blocked_target: Optional[str] = None
    if refspecs:
        for raw_spec in refspecs:
            spec = raw_spec.lstrip("+").strip()
            if not spec:
                continue
            if ":" in spec:
                src_ref, dst_ref = spec.split(":", 1)
                if dst_ref.strip().startswith("refs/tags/"):
                    continue
                src_clean = src_ref.strip().removeprefix("refs/heads/").strip()
                dst_clean = dst_ref.strip().removeprefix("refs/heads/").strip()
                if dst_clean in default_targets:
                    src_is_train = src_clean.startswith(("integrate/", "batch/")) or (
                        train_mode_active and src_clean == configured_integration
                    )
                    if train_mode_active or is_train_branch or src_is_train:
                        blocked_target = dst_clean
                        break
            else:
                if spec.startswith("refs/tags/"):
                    continue
                ref_clean = spec.removeprefix("refs/heads/").strip()
                if ref_clean == "HEAD":
                    if eff_br in default_targets and train_mode_active:
                        blocked_target = eff_br
                        break
                elif ref_clean in default_targets:
                    if train_mode_active or is_train_branch:
                        blocked_target = ref_clean
                        break
    elif not flags["tags"]:
        if eff_br in default_targets and train_mode_active:
            blocked_target = eff_br
        elif is_train_branch:
            upstream = _resolve_git_upstream(seg_dir)
            if upstream:
                up_branch = upstream.split("/", 1)[1] if "/" in upstream else upstream
                if up_branch in default_targets:
                    blocked_target = up_branch

    if blocked_target:
        return (
            f"[PR Integration Gate] Raw `git push` to default branch `{blocked_target}` is blocked while "
            "integration-train mode is active: raw pushes bypass the SDID promotion gate and leave "
            "`Closes #N` issues open with stale `integrated:train` labels. "
            "Promote atomically via `poweruser train --promote-main` (preview first with `--dry-run`)."
        )
    return None


def check_pr_integration_command_guard(
    cmd_line: str,
    worktree_dir: Path,
    *,
    enforce_pr_integration: bool = True,
    enforce_dependabot_gate: bool = True,
    default_branch: Optional[str] = None,
    integration_branch: Optional[str] = None,
) -> Optional[str]:
    """Enforce mechanical `--no-ff` integration train, atomic promotion & Dependabot-first PR close invariants."""
    if not enforce_pr_integration and not enforce_dependabot_gate:
        return None
    base_dir = Path(os.path.abspath(str(worktree_dir)))
    if base_dir.exists():
        base_dir = base_dir.resolve()
    inline_branches: Dict[Path, str] = {}
    created_inline: Set[Path] = set()

    cur_dir = base_dir
    for tokens in split_shell_commands(cmd_line):
        next_dir = advance_shell_cwd(tokens, cur_dir)
        if next_dir is not None:
            cur_dir = next_dir
            continue
        exe = exe_stem(tokens[0])
        if exe == "git":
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
                    created_inline.add(wt_dir)
                continue
            if subcmd in ("checkout", "switch"):
                create_flags = ("-b", "-B") if subcmd == "checkout" else ("-c", "-C")
                target_br: Optional[str] = None
                for j, arg in enumerate(sub_args):
                    if arg in create_flags and j + 1 < len(sub_args):
                        target_br = sub_args[j + 1]
                        created_inline.add(seg_dir)
                        break
                if target_br is None:
                    if "--" in sub_args or any(a in CHECKOUT_PATHSPEC_FLAGS for a in sub_args):
                        continue
                    target_br = extract_first_positional(sub_args, frozenset())
                if target_br:
                    inline_branches[seg_dir] = target_br
                continue
            if enforce_pr_integration and subcmd == "push":
                eff_br = inline_branches.get(seg_dir) or resolve_git_branch(seg_dir)
                push_err = _check_raw_default_branch_push(
                    sub_args,
                    seg_dir,
                    base_dir,
                    eff_br,
                    default_branch=default_branch,
                    integration_branch=integration_branch,
                )
                if push_err:
                    return push_err
                continue
            if enforce_pr_integration and subcmd == "merge" and any(
                a == "--squash" or a.startswith("--squash=") for a in sub_args
            ):
                eff_br = inline_branches.get(seg_dir) or resolve_git_branch(seg_dir)
                if eff_br.startswith(("integrate/", "batch/")):
                    return (
                        f"[PR Integration Gate] Never run `git merge --squash` into `{eff_br}`: "
                        "squashing rewrites constituent PR commit SHAs so GitHub will not auto-mark "
                        "them as Merged. Use `git merge --no-ff` instead."
                    )
            continue

        if exe == "gh":
            parsed_gh = _parse_gh_pr_subcmd(tokens)
            if parsed_gh is None:
                continue
            pr_subcmd, pr_args = parsed_gh
            eff_br = inline_branches.get(cur_dir) or resolve_git_branch(cur_dir)

            if enforce_pr_integration and pr_subcmd == "merge":
                has_squash = False
                k = 0
                while k < len(pr_args):
                    atok = pr_args[k]
                    if atok == "--":
                        break
                    if atok in _GH_PR_MERGE_VALUE_FLAGS:
                        k += 2
                        continue
                    if atok == "--squash" or atok.startswith("--squash="):
                        has_squash = True
                        break
                    if atok.startswith("-") and not atok.startswith("--") and "s" in atok[1:]:
                        has_squash = True
                        break
                    k += 1
                if has_squash:
                    pr_target = extract_first_positional(pr_args, _GH_PR_MERGE_VALUE_FLAGS)
                    targets_train = (
                        pr_target is not None and pr_target.startswith(("integrate/", "batch/"))
                    ) or (pr_target is None and eff_br.startswith(("integrate/", "batch/")))
                    if targets_train:
                        label = pr_target or eff_br
                        return (
                            f"[PR Integration Gate] Never `--squash` integration train PR `{label}`. "
                            "Promote via `poweruser train --promote-main` (or `gh pr merge --merge`)."
                        )

            elif enforce_dependabot_gate and pr_subcmd == "close":
                close_target = extract_first_positional(pr_args, _GH_PR_CLOSE_VALUE_FLAGS)
                if _CONSOLIDATION_BRANCH_RE.search(eff_br) and close_target != eff_br:
                    if cur_dir in created_inline or branch_not_yet_landed_on_main(
                        cur_dir, eff_br, default_branch=default_branch
                    ):
                        upstream_ref = resolve_upstream_default_ref(cur_dir, default_branch=default_branch)
                        return (
                            f"[Dependabot Consolidation Gate] Do not run `gh pr close` while `{eff_br}` "
                            f"has not yet landed on `{upstream_ref}`. Merge into the default branch first so Dependabot "
                            "auto-closes superseded PRs without muting future version alerts."
                        )
    return None


_GIT_COMMIT_LONG_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "--message",
        "--file",
        "--reuse-message",
        "--reedit-message",
        "--fixup",
        "--squash",
        "--author",
        "--date",
        "--cleanup",
        "--gpg-sign",
        "--template",
        "--untracked-files",
        "--pathspec-from-file",
    }
)
_GIT_COMMIT_SHORT_VALUE_CHARS: frozenset[str] = frozenset({"m", "F", "C", "c", "S", "t", "u"})



def _git_commit_uses_all_flag(sub_args: Sequence[str]) -> bool:
    i = 0
    while i < len(sub_args):
        tok = sub_args[i]
        if tok == "--":
            return False
        if tok == "--all":
            return True
        if tok in _GIT_COMMIT_LONG_VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith("--"):
            i += 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            chars = tok[1:]
            for idx, ch in enumerate(chars):
                if ch == "a":
                    return True
                if ch in _GIT_COMMIT_SHORT_VALUE_CHARS:
                    if idx == len(chars) - 1:
                        i += 1
                    break
            i += 1
            continue
        i += 1
    return False


def classify_diff_guard_mode(cmd_line: str, cmd_worktree: Path) -> Optional[str]:
    """Return ``'staged'``, ``'working_tree'``, or ``None`` for a shell command line.

    Standalone ``git [-C <dir>] commit`` runs against the staged index (matching Git's
    ``pre-commit`` hook), whereas ``git commit -a``, ``git add ... && git commit``,
    ``git push``, non-``--ff-only`` ``git merge``, and ``gh pr create/merge`` inspect
    the working tree.
    """
    saw_commit = False
    saw_add_before_commit = False
    saw_commit_all = False
    saw_working_tree_release = False
    saw_git_add = False
    cur_dir = cmd_worktree
    for tokens in split_shell_commands(cmd_line):
        next_dir = advance_shell_cwd(tokens, cur_dir)
        if next_dir is not None:
            cur_dir = next_dir
            continue
        exe = exe_stem(tokens[0])
        if exe == "git":
            _seg_dir, subcmd, sub_args = parse_git_prefix(tokens, cur_dir)
            if subcmd == "add":
                saw_git_add = True
            elif subcmd == "commit":
                saw_commit = True
                if saw_git_add:
                    saw_add_before_commit = True
                if _git_commit_uses_all_flag(sub_args):
                    saw_commit_all = True
            elif subcmd == "push":
                saw_working_tree_release = True
            elif subcmd == "merge" and not _is_ff_only_git_merge(sub_args):
                saw_working_tree_release = True
        elif exe == "gh":
            parsed_gh = _parse_gh_pr_subcmd(tokens)
            if parsed_gh is not None and parsed_gh[0] in ("merge", "create"):
                saw_working_tree_release = True
    if saw_working_tree_release or saw_commit_all or saw_add_before_commit:
        return "working_tree"
    if saw_commit:
        return "staged"
    return None


_READ_ONLY_INSPECT_EXES: frozenset[str] = frozenset(
    {
        "rg",
        "grep",
        "egrep",
        "fgrep",
        "ag",
        "ack",
        "cat",
        "head",
        "tail",
        "wc",
        "ls",
        "stat",
        "file",
        "which",
        "type",
        "echo",
        "printf",
        "nl",
        "cut",
        "uniq",
        "tr",
        "diff",
        "cmp",
        "readlink",
        "realpath",
        "dirname",
        "basename",
        "pwd",
        "printenv",
    }
)
_READ_ONLY_GIT_SUBCMDS: frozenset[str] = frozenset(
    {
        "diff",
        "log",
        "status",
        "show",
        "grep",
        "rev-parse",
        "ls-files",
        "ls-tree",
        "blame",
        "shortlog",
        "describe",
        "rev-list",
        "cat-file",
        "merge-base",
        "name-rev",
        "for-each-ref",
    }
)
_SAFE_NULL_OR_FD_REDIR_RE = re.compile(r"^(?:[0-9]*>&[0-9]+|[0-9]*>>?/dev/null|&>>?/dev/null)$")


def _segment_has_mutating_redirection(tokens: Sequence[str]) -> bool:
    for idx, tok in enumerate(tokens):
        if ">" not in tok:
            continue
        if _SAFE_NULL_OR_FD_REDIR_RE.match(tok):
            continue
        if tok.endswith(">") and idx + 1 < len(tokens) and tokens[idx + 1] == "/dev/null":
            continue
        return True
    return False


def is_read_only_shell_segment(
    tokens: Sequence[str],
    cur_dir: Path,
    *,
    has_subst: bool = False,
) -> bool:
    """Return True when a parsed shell segment is a provably read-only inspection command."""
    if not tokens or has_subst or _segment_has_mutating_redirection(tokens):
        return False
    exe = exe_stem(tokens[0])
    if exe in _READ_ONLY_INSPECT_EXES:
        if exe == "rg" and any(t == "--pre" or t.startswith("--pre=") for t in tokens[1:]):
            return False
        return True
    if exe == "git":
        if any(t == "-c" or t.startswith(("-c", "--config-env", "--ext-diff")) for t in tokens[1:]):
            return False
        _seg_dir, subcmd, sub_args = parse_git_prefix(tokens, cur_dir)
        if subcmd in _READ_ONLY_GIT_SUBCMDS:
            return not any(arg == "--output" or arg.startswith("--output=") for arg in sub_args)
    return False


def matches_non_readonly_shell_patterns(
    cmd_line: str,
    patterns: Sequence[str],
    *,
    cmd_worktree: Optional[Path] = None,
) -> bool:
    """Return True if any regex in ``patterns`` matches a non-read-only shell segment of ``cmd_line``."""
    if not patterns or not cmd_line.strip():
        return False
    segments = split_shell_commands_with_env(cmd_line)
    if not segments:
        return any(re.search(pat, cmd_line, re.IGNORECASE) for pat in patterns)
    cur_dir = cmd_worktree if cmd_worktree is not None else Path.cwd()
    for seg_env, tokens, tok_substs in segments:
        env_prefix = " ".join(f"{k}={v}" for k, v in seg_env.items()) if seg_env else ""
        if not tokens:
            if env_prefix and any(re.search(pat, env_prefix, re.IGNORECASE) for pat in patterns):
                return True
            continue
        next_dir = advance_shell_cwd(tokens, cur_dir)
        if next_dir is not None and not env_prefix and not any(tok_substs):
            cur_dir = next_dir
            continue
        if not env_prefix and is_read_only_shell_segment(tokens, cur_dir, has_subst=any(tok_substs)):
            continue
        seg_text = f"{env_prefix} {' '.join(tokens)}".strip() if env_prefix else " ".join(tokens)
        if any(re.search(pat, seg_text, re.IGNORECASE) for pat in patterns):
            return True
    return False


def _is_git_repo_root(cand: Path) -> bool:
    return cand.is_dir() and ((cand / ".git").exists() or (cand / "AGENTS.md").is_file())


def classify_release_cmd(
    cmd_line: str,
    cmd_worktree: Path,
    fallback_root: Path,
    *,
    config: Optional[ProjectConfig] = None,
) -> Tuple[bool, bool, Path]:
    """Classify a shell command into ``(is_mutating_release, force_full_sweep, audit_root)``."""
    cfg = config if config is not None else load_config(fallback_root)
    is_mutating = matches_non_readonly_shell_patterns(
        cmd_line,
        cfg.rule0.mutating_release_patterns,
        cmd_worktree=cmd_worktree,
    )
    force_full = matches_non_readonly_shell_patterns(
        cmd_line,
        cfg.rule0.full_sweep_patterns,
        cmd_worktree=cmd_worktree,
    )
    if force_full:
        is_mutating = True

    audit_root = cmd_worktree if _is_git_repo_root(cmd_worktree) else fallback_root
    locked_root = False
    cur_dir = cmd_worktree
    for tokens in split_shell_commands(cmd_line):
        next_dir = advance_shell_cwd(tokens, cur_dir)
        if next_dir is not None:
            cur_dir = next_dir
            if _is_git_repo_root(cur_dir) and not locked_root:
                audit_root = cur_dir
            continue
        exe = exe_stem(tokens[0])
        if exe == "git":
            seg_dir, subcmd, sub_args = parse_git_prefix(tokens, cur_dir)
            is_ff_merge = subcmd == "merge" and _is_ff_only_git_merge(sub_args)
            if _is_git_repo_root(seg_dir) and not is_ff_merge and not locked_root:
                audit_root = seg_dir
            if subcmd == "commit":
                is_mutating = True
                if _is_git_repo_root(seg_dir):
                    audit_root = seg_dir
                    locked_root = True
            elif subcmd == "push":
                is_mutating = True
                force_full = True
                if _is_git_repo_root(seg_dir):
                    audit_root = seg_dir
                    locked_root = True
            elif subcmd == "merge":
                is_mutating = True
                if not is_ff_merge:
                    force_full = True
                if _is_git_repo_root(seg_dir):
                    audit_root = seg_dir
                    locked_root = True
            elif subcmd == "rebase":
                rebase_targets = {"main", "master"}
                if cfg.worktree.default_branch:
                    clean_default = (
                        cfg.worktree.default_branch.removeprefix("origin/").removeprefix("refs/heads/").strip()
                    )
                    if clean_default:
                        rebase_targets.add(clean_default)
                if any(a == t or a.endswith(f"/{t}") for a in sub_args for t in rebase_targets):
                    is_mutating = True
                    force_full = True
                    if _is_git_repo_root(seg_dir):
                        audit_root = seg_dir
                        locked_root = True
        elif exe == "gh":
            parsed_gh = _parse_gh_pr_subcmd(tokens)
            if parsed_gh is not None and parsed_gh[0] in ("merge", "create"):
                is_mutating = True
                if parsed_gh[0] == "merge":
                    force_full = True

    return is_mutating, force_full, audit_root





def resolve_gh_repo_visibility(repo_slug: str) -> Optional[str]:
    """Resolve GitHub repo visibility (``PUBLIC``, ``PRIVATE``, ``INTERNAL``) or ``None``."""
    slug = repo_slug.strip()
    if not slug:
        return None
    try:
        proc = subprocess.run(
            ["gh", "repo", "view", slug, "--json", "visibility"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=5.0,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:  # rule0-ok: fail-closed visibility probe treats malformed gh output as UNKNOWN
        return None
    if not isinstance(payload, dict):
        return None
    raw_vis = payload.get("visibility")
    if not isinstance(raw_vis, str):
        return None
    norm = raw_vis.strip().upper()
    return norm if norm in ("PUBLIC", "PRIVATE", "INTERNAL") else None




def check_cross_repo_gh_leak_guard(
    cmd_line: str,
    worktree_dir: Path,
    *,
    config: Optional[ProjectConfig] = None,
    visibility_resolver: Optional[VisibilityResolver] = None,
    source_root: Optional[Path] = None,
) -> Optional[str]:
    """Fail-closed ``PreToolUse`` guard against leaking private repo details to public issues/PRs."""
    return check_cross_repo_gh_leak_guard_impl(
        cmd_line,
        worktree_dir,
        default_visibility_resolver=resolve_gh_repo_visibility,
        config=config,
        visibility_resolver=visibility_resolver,
        source_root=source_root,
    )



_ISSUE_TARGET_PATH_RE = re.compile(r"`([^`\n]+)`")


def _extract_issue_body_targets(body: str) -> List[str]:
    found: List[str] = []
    in_section = False
    for line in str(body or "").splitlines():
        stripped = line.strip()
        if re.match(r"^#{1,3}\s+target\s+files\b", stripped, re.IGNORECASE):
            in_section = True
            continue
        if in_section and re.match(r"^#{1,3}\s+", stripped):
            in_section = False
            continue
        if in_section or re.match(r"^[-*]\s+\*\*Files:\*\*", stripped, re.IGNORECASE):
            for match in _ISSUE_TARGET_PATH_RE.findall(stripped):
                cand = match.strip().strip("`'\"").replace("\\", "/")
                while cand.startswith("./"):
                    cand = cand[2:]
                cand = cand.rstrip("/")
                if cand and ("/" in cand or "." in cand) and " " not in cand and cand not in found:
                    found.append(cand)
            if in_section and stripped.startswith(("-", "*")) and "`" not in stripped:
                raw_tok = stripped.lstrip("-* ").split()[0] if stripped.lstrip("-* ").strip() else ""
                cand = raw_tok.strip().strip("`'\"").replace("\\", "/")
                while cand.startswith("./"):
                    cand = cand[2:]
                cand = cand.rstrip("/")
                if cand and ("/" in cand or "." in cand) and cand not in found:
                    found.append(cand)
    return found


_QUEUE_TOP_VALUE_FLAGS: frozenset[str] = frozenset({"--repo", "--repo-dir", "--config"})
_QUEUE_TOP_BOOL_FLAGS: frozenset[str] = frozenset({"--no-hydrate-blocked-by"})


def _skip_queue_top_flags(args: Sequence[str]) -> Tuple[Sequence[str], Optional[str]]:
    """Advance past top-level `rule0/queue.py` parser flags before subcommand dispatch."""
    i = 0
    repo_dir_override: Optional[str] = None
    while i < len(args):
        tok = args[i]
        if tok in _QUEUE_TOP_VALUE_FLAGS and i + 1 < len(args):
            if tok == "--repo-dir":
                repo_dir_override = args[i + 1]
            i += 2
            continue
        val_inline = extract_flag_inline_value(tok, tuple(_QUEUE_TOP_VALUE_FLAGS))
        if val_inline is not None:
            if tok.startswith("--repo-dir="):
                repo_dir_override = val_inline
            i += 1
            continue
        if tok in _QUEUE_TOP_BOOL_FLAGS:
            i += 1
            continue
        break
    return args[i:], repo_dir_override


def _parse_queue_create_targets(tokens: Sequence[str], cur_dir: Path) -> Optional[Tuple[List[str], Optional[str]]]:
    """Return ``(extracted_paths, repo_dir_override)`` if ``tokens`` invokes ``queue create``, else ``None``."""
    if not tokens:
        return None
    exe = exe_stem(tokens[0])
    rem_after_entry: Optional[Sequence[str]] = None

    if exe in ("rule0-queue", "poweruser-queue"):
        rem_after_entry = tokens[1:]
    elif exe in ("rule0", "poweruser"):
        if len(tokens) >= 2 and tokens[1] == "queue":
            rem_after_entry = tokens[2:]
    elif exe.startswith("python"):
        idx = 1
        while idx < len(tokens) and tokens[idx].startswith("-") and tokens[idx] != "-m":
            idx += 1
        if idx + 1 < len(tokens) and tokens[idx] == "-m":
            mod = tokens[idx + 1]
            rem = tokens[idx + 2 :]
            if mod in ("rule0.queue", "poweruser.queue"):
                rem_after_entry = rem
            elif mod in ("rule0.cli", "poweruser.cli") and rem and rem[0] == "queue":
                rem_after_entry = rem[1:]
        elif idx < len(tokens) and tokens[idx].replace("\\", "/").endswith(
            ("rule0/queue.py", "poweruser/queue.py")
        ):
            rem_after_entry = tokens[idx + 1 :]

    if rem_after_entry is None:
        return None

    after_top, repo_dir_override = _skip_queue_top_flags(rem_after_entry)
    if not after_top or after_top[0] != "create":
        return None
    sub_args = after_top[1:]

    direct_files: List[str] = []
    inline_bodies: List[str] = []
    i = 0
    while i < len(sub_args):
        tok = sub_args[i]
        if tok in ("--files", "-f") and i + 1 < len(sub_args):
            for part in sub_args[i + 1].split(","):
                p = part.strip()
                if p:
                    direct_files.append(p)
            i += 2
            continue
        val_files = extract_flag_inline_value(tok, ("--files",))
        if val_files is not None:
            for part in val_files.split(","):
                p = part.strip()
                if p:
                    direct_files.append(p)
            i += 1
            continue
        if tok in ("--body", "-b") and i + 1 < len(sub_args):
            inline_bodies.append(sub_args[i + 1])
            i += 2
            continue
        val_body = extract_flag_inline_value(tok, ("--body", "-b"))
        if val_body is not None:
            inline_bodies.append(val_body)
            i += 1
            continue
        i += 1

    extracted = list(direct_files)
    for text in inline_bodies:
        for t in _extract_issue_body_targets(text):
            if t not in extracted:
                extracted.append(t)
    return extracted, repo_dir_override


def _resolve_target_against_source_root(raw_path: str, cmd_dir: Path, source_base: Path) -> Optional[str]:
    cleaned = str(raw_path or "").strip().strip("`'\"")
    if not cleaned or "\x00" in cleaned:
        return None
    cand = Path(cleaned)
    try:
        resolved = cand.resolve() if cand.is_absolute() else (cmd_dir / cand).resolve()
        return resolved.relative_to(source_base).as_posix()
    except (OSError, ValueError):
        return None


def extract_issue_create_targets(
    cmd_line: str,
    worktree_dir: Path,
    *,
    config: Optional[ProjectConfig] = None,
    source_root: Optional[Path] = None,
) -> List[str]:
    """Extract repo-relative target paths from `rule0 queue create` or local `gh issue create` commands."""
    base_dir = Path(os.path.abspath(str(worktree_dir)))
    if base_dir.exists():
        base_dir = base_dir.resolve()
    source_base = (
        Path(os.path.abspath(str(source_root))).resolve()
        if source_root is not None and Path(os.path.abspath(str(source_root))).exists()
        else base_dir
    )
    cfg = config if config is not None else load_config(source_base)
    configured_source = normalize_github_repo_slug(cfg.github_repo) if cfg.github_repo else None
    local_origin = resolve_origin_github_repo(source_base)
    local_slug = configured_source or local_origin

    found: List[str] = []
    cur_dir = base_dir
    for _seg_env, tokens, tok_substs in split_shell_commands_with_env(cmd_line):
        if not tokens:
            continue
        next_dir = advance_shell_cwd(tokens, cur_dir)
        if next_dir is not None:
            cur_dir = next_dir
            continue

        q_parsed = _parse_queue_create_targets(tokens, cur_dir)
        if q_parsed is not None:
            q_items, q_repo_dir = q_parsed
            target_base = resolve_cmd_dir(cur_dir, q_repo_dir) if q_repo_dir else cur_dir
            for item in q_items:
                rel = _resolve_target_against_source_root(item, target_base, source_base)
                if rel and rel not in found:
                    found.append(rel)
            continue

        if exe_stem(tokens[0]) == "gh":
            gh_parsed = parse_gh_write_cmd(tokens, tok_substs, cur_dir=cur_dir)
            if gh_parsed is not None and gh_parsed.command_label == "gh issue create":
                if gh_parsed.target_slug is not None and (
                    local_slug is None or gh_parsed.target_slug.lower() != local_slug.lower()
                ):
                    continue
                if not cur_dir.is_relative_to(source_base):
                    continue
                texts = list(gh_parsed.inline_texts)
                for raw_bf in gh_parsed.body_files:
                    bf_clean = raw_bf.strip()
                    if not bf_clean or bf_clean == "-":
                        continue
                    bf_path = resolve_cmd_dir(cur_dir, bf_clean)
                    if bf_path.is_file():
                        try:
                            texts.append(bf_path.read_text(encoding="utf-8", errors="replace"))
                        except OSError:
                            pass
                for text in texts:
                    for item in _extract_issue_body_targets(text):
                        rel = _resolve_target_against_source_root(item, cur_dir, source_base)
                        if rel and rel not in found:
                            found.append(rel)
    return found

