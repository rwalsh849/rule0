"""Shell tokenizer, PR integration train guard, and release-command classifier for `rule0.guard`.

Pure Python standard library; depends only on `rule0.config`.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

from rule0.config import ProjectConfig, load_config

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
_SHELL_LEADING_KEYWORDS: frozenset[str] = frozenset({"do", "then", "else", "elif", "command", "env"})
_CHECKOUT_PATHSPEC_FLAGS: frozenset[str] = frozenset({"-p", "--patch", "--ours", "--theirs", "-m", "--merge"})
_WIN_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:[/\\]")


def _tokenize_shell_segment(seg: str) -> List[str]:
    tokens: List[str] = []
    cur: List[str] = []
    has_tok = False
    in_single = False
    in_double = False
    i = 0
    m = len(seg)
    while i < m:
        ch = seg[i]
        if in_single:
            if ch == "'":
                in_single = False
            else:
                cur.append(ch)
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < m and seg[i + 1] == '"':
                cur.append('"')
                i += 2
                continue
            if ch == '"':
                in_double = False
                i += 1
                continue
            cur.append(ch)
            i += 1
            continue
        if ch.isspace():
            if has_tok:
                tokens.append("".join(cur))
                cur = []
                has_tok = False
            i += 1
            continue
        if ch == "'":
            in_single = True
            has_tok = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            has_tok = True
            i += 1
            continue
        if ch == "\\" and i + 1 < m and seg[i + 1] in ('"', "'", " "):
            cur.append(seg[i + 1])
            has_tok = True
            i += 2
            continue
        cur.append(ch)
        has_tok = True
        i += 1
    if has_tok:
        tokens.append("".join(cur))
    return tokens


def _split_shell_commands(cmd_line: str) -> List[List[str]]:
    segments: List[str] = []
    cur: List[str] = []
    in_single = False
    in_double = False
    i = 0
    m = len(cmd_line)
    while i < m:
        ch = cmd_line[i]
        if in_single:
            cur.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < m and cmd_line[i + 1] == '"':
                cur.append('\\"')
                i += 2
                continue
            cur.append(ch)
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "'":
            in_single = True
            cur.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            cur.append(ch)
            i += 1
            continue
        if ch in (";", "\n", "|"):
            segments.append("".join(cur))
            cur = []
            if ch == "|" and i + 1 < m and cmd_line[i + 1] == "|":
                i += 2
            else:
                i += 1
            continue
        if ch == "&" and i + 1 < m and cmd_line[i + 1] == "&":
            segments.append("".join(cur))
            cur = []
            i += 2
            continue
        cur.append(ch)
        i += 1
    if cur:
        segments.append("".join(cur))

    out: List[List[str]] = []
    for seg in segments:
        toks = _tokenize_shell_segment(seg)
        while toks and (toks[0] in _SHELL_LEADING_KEYWORDS or toks[0] == "&" or ("=" in toks[0] and not toks[0].startswith("-"))):
            toks = toks[1:]
        if toks:
            out.append(toks)
    return out


def _exe_stem(raw_token: str) -> str:
    cleaned = raw_token.strip().strip("\"'")
    base = re.split(r"[/\\]", cleaned)[-1].lower()
    return base[:-4] if base.endswith(".exe") else base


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


def _resolve_cmd_dir(base_dir: Path, raw_arg: str) -> Path:
    if _WIN_DRIVE_PREFIX_RE.match(raw_arg) or raw_arg.startswith(("/", "\\")):
        cand = Path(raw_arg)
    else:
        cand = base_dir / raw_arg
    return cand.resolve() if cand.exists() else Path(os.path.abspath(str(cand)))


def _extract_first_positional(args_seq: Sequence[str], value_flags: frozenset[str]) -> Optional[str]:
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


def _parse_git_prefix(tokens: Sequence[str], base_dir: Path) -> Tuple[Path, Optional[str], Sequence[str]]:
    seg_dir = base_dir
    idx = 1
    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "-C" and idx + 1 < len(tokens):
            seg_dir = _resolve_cmd_dir(seg_dir, tokens[idx + 1])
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


def check_pr_integration_command_guard(
    cmd_line: str,
    worktree_dir: Path,
    *,
    enforce_pr_integration: bool = True,
    enforce_dependabot_gate: bool = True,
    default_branch: Optional[str] = None,
) -> Optional[str]:
    """Enforce mechanical `--no-ff` integration train & Dependabot-first PR close invariants."""
    if not enforce_pr_integration and not enforce_dependabot_gate:
        return None
    base_dir = Path(os.path.abspath(str(worktree_dir)))
    if base_dir.exists():
        base_dir = base_dir.resolve()
    inline_branches: Dict[Path, str] = {}
    created_inline: Set[Path] = set()

    cur_dir = base_dir
    for tokens in _split_shell_commands(cmd_line):
        next_dir = _advance_shell_cwd(tokens, cur_dir)
        if next_dir is not None:
            cur_dir = next_dir
            continue
        exe = _exe_stem(tokens[0])
        if exe == "git":
            seg_dir, subcmd, sub_args = _parse_git_prefix(tokens, cur_dir)
            if subcmd is None:
                continue
            if subcmd == "worktree" and sub_args and sub_args[0] == "add":
                wt_args = sub_args[1:]
                wt_branch: Optional[str] = None
                for j, arg in enumerate(wt_args):
                    if arg in ("-b", "-B") and j + 1 < len(wt_args):
                        wt_branch = wt_args[j + 1]
                        break
                wt_pos = _extract_first_positional(wt_args, frozenset({"-b", "-B"}))
                if wt_branch and wt_pos:
                    wt_dir = _resolve_cmd_dir(seg_dir, wt_pos)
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
                    if "--" in sub_args or any(a in _CHECKOUT_PATHSPEC_FLAGS for a in sub_args):
                        continue
                    target_br = _extract_first_positional(sub_args, frozenset())
                if target_br:
                    inline_branches[seg_dir] = target_br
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
                    pr_target = _extract_first_positional(pr_args, _GH_PR_MERGE_VALUE_FLAGS)
                    targets_train = (
                        pr_target is not None and pr_target.startswith(("integrate/", "batch/"))
                    ) or (pr_target is None and eff_br.startswith(("integrate/", "batch/")))
                    if targets_train:
                        label = pr_target or eff_br
                        return (
                            f"[PR Integration Gate] Never `--squash` integration train PR `{label}`. "
                            "Promote via `git push origin HEAD:main` or `gh pr merge --merge`."
                        )

            elif enforce_dependabot_gate and pr_subcmd == "close":
                close_target = _extract_first_positional(pr_args, _GH_PR_CLOSE_VALUE_FLAGS)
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


def _advance_shell_cwd(tokens: Sequence[str], cur_dir: Path) -> Optional[Path]:
    exe = _exe_stem(tokens[0])
    if exe not in ("cd", "pushd"):
        return None
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--":
            i += 1
            break
        if tok in ("-L", "-P", "-e", "-@"):
            i += 1
            continue
        break
    if i >= len(tokens):
        return None
    target = tokens[i].strip()
    if not target or target == "-" or target == "~" or target.startswith("~/"):
        return None
    return _resolve_cmd_dir(cur_dir, target)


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
    for tokens in _split_shell_commands(cmd_line):
        next_dir = _advance_shell_cwd(tokens, cur_dir)
        if next_dir is not None:
            cur_dir = next_dir
            continue
        exe = _exe_stem(tokens[0])
        if exe == "git":
            _seg_dir, subcmd, sub_args = _parse_git_prefix(tokens, cur_dir)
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
    is_mutating = False
    force_full = False
    for pat in cfg.rule0.mutating_release_patterns:
        if re.search(pat, cmd_line, re.IGNORECASE):
            is_mutating = True
    for pat in cfg.rule0.full_sweep_patterns:
        if re.search(pat, cmd_line, re.IGNORECASE):
            is_mutating = True
            force_full = True

    audit_root = cmd_worktree if _is_git_repo_root(cmd_worktree) else fallback_root
    locked_root = False
    cur_dir = cmd_worktree
    for tokens in _split_shell_commands(cmd_line):
        next_dir = _advance_shell_cwd(tokens, cur_dir)
        if next_dir is not None:
            cur_dir = next_dir
            if _is_git_repo_root(cur_dir) and not locked_root:
                audit_root = cur_dir
            continue
        exe = _exe_stem(tokens[0])
        if exe == "git":
            seg_dir, subcmd, sub_args = _parse_git_prefix(tokens, cur_dir)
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


VisibilityResolver = Callable[[str], Optional[str]]

_GH_WRITE_NOUNS: frozenset[str] = frozenset({"issue", "pr"})
_GH_WRITE_ACTIONS: frozenset[str] = frozenset({"create", "edit", "comment"})
_GH_WRITE_OTHER_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "-l",
        "--label",
        "--add-label",
        "--remove-label",
        "-a",
        "--assignee",
        "--add-assignee",
        "--remove-assignee",
        "-m",
        "--milestone",
        "--remove-milestone",
        "-p",
        "--project",
        "--add-project",
        "--remove-project",
        "-B",
        "--base",
        "-H",
        "--head",
        "-r",
        "--reviewer",
        "--add-reviewer",
        "--remove-reviewer",
        "-T",
        "--template",
        "--recover",
        "--hostname",
    }
)
_SLUG_PART_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_GH_URL_TARGET_RE = re.compile(
    r"^https?://[^/\s]+/([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)/(?:issues|pull|pulls)/\d+(?:[/?#].*)?$",
    re.IGNORECASE,
)
_CONCRETE_SPEC_ID_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:DEC|CAP|CONTRACT|HAZ)-\d+(?:-[A-Za-z0-9]+)*(?![A-Za-z0-9_-])"
)
_COMMON_NON_MODULE_EXTS: frozenset[str] = frozenset(
    {
        "py",
        "pyi",
        "md",
        "txt",
        "json",
        "jsonl",
        "yml",
        "yaml",
        "toml",
        "cfg",
        "ini",
        "sh",
        "ps1",
        "ts",
        "tsx",
        "js",
        "jsx",
        "css",
        "html",
        "sql",
        "csv",
        "xml",
    }
)
_EDIT_HISTORY_CAVEAT = (
    "Edit-history caveat: editing a public GitHub issue/PR afterward leaves prior revisions visible "
    "unless each revision is deleted in the web UI or the issue/PR is deleted and recreated."
)


def _normalize_github_repo_slug(raw: str) -> Optional[str]:
    cleaned = raw.strip().strip("\"'")
    if not cleaned:
        return None
    if cleaned.startswith("git@") and ":" in cleaned:
        cleaned = cleaned.split(":", 1)[1]
    elif "://" in cleaned:
        cleaned = cleaned.split("://", 1)[1]
        if "/" not in cleaned:
            return None
        cleaned = cleaned.split("/", 1)[1]
    parts = [p for p in cleaned.strip("/").split("/") if p]
    if len(parts) >= 3 and "." in parts[0]:
        parts = parts[1:]
    if len(parts) < 2:
        return None
    owner = parts[0]
    repo = parts[1].removesuffix(".git")
    if not owner or not repo or owner in (".", "..") or repo in (".", ".."):
        return None
    if not _SLUG_PART_RE.match(owner) or not _SLUG_PART_RE.match(repo):
        return None
    return f"{owner}/{repo}"


def _extract_flag_inline_value(tok: str, names: Sequence[str]) -> Optional[str]:
    for name in names:
        prefix = f"{name}="
        if tok.startswith(prefix):
            return tok[len(prefix) :]
    return None


def _parse_gh_write_cmd(
    tokens: Sequence[str],
) -> Optional[Tuple[str, str, Optional[str], List[str], List[str]]]:
    """Parse ``gh [<global flags>] (issue|pr) (create|edit|comment) ...``.

    Returns ``(noun, action, target_repo_slug, inline_texts, body_files)`` or ``None``.
    """
    raw_repo: Optional[str] = None
    gh_idx = 1
    while gh_idx < len(tokens):
        gtok = tokens[gh_idx]
        if gtok in ("-R", "--repo") and gh_idx + 1 < len(tokens):
            raw_repo = tokens[gh_idx + 1]
            gh_idx += 2
            continue
        inline_repo = _extract_flag_inline_value(gtok, ("--repo", "-R"))
        if inline_repo is not None:
            raw_repo = inline_repo
            gh_idx += 1
            continue
        if gtok.startswith("-R") and len(gtok) > 2 and ("/" in gtok[2:] or gtok[2:].startswith("http")):
            raw_repo = gtok[2:]
            gh_idx += 1
            continue
        if gtok == "--hostname" and gh_idx + 1 < len(tokens):
            gh_idx += 2
            continue
        if gtok.startswith("-"):
            gh_idx += 1
            continue
        break

    if gh_idx + 1 >= len(tokens):
        return None
    noun = tokens[gh_idx]
    action = tokens[gh_idx + 1]
    if noun not in _GH_WRITE_NOUNS or action not in _GH_WRITE_ACTIONS:
        return None

    inline_texts: List[str] = []
    body_files: List[str] = []
    positionals: List[str] = []
    sub_args = tokens[gh_idx + 2 :]
    i = 0
    while i < len(sub_args):
        tok = sub_args[i]
        if tok == "--":
            positionals.extend(sub_args[i + 1 :])
            break
        if tok in ("-R", "--repo") and i + 1 < len(sub_args):
            raw_repo = sub_args[i + 1]
            i += 2
            continue
        val_repo = _extract_flag_inline_value(tok, ("--repo", "-R"))
        if val_repo is not None:
            raw_repo = val_repo
            i += 1
            continue
        if tok.startswith("-R") and len(tok) > 2 and ("/" in tok[2:] or tok[2:].startswith("http")):
            raw_repo = tok[2:]
            i += 1
            continue
        if tok in ("-t", "--title", "-b", "--body", "--notes") and i + 1 < len(sub_args):
            inline_texts.append(sub_args[i + 1])
            i += 2
            continue
        val_text = _extract_flag_inline_value(tok, ("--title", "-t", "--body", "-b", "--notes"))
        if val_text is not None:
            inline_texts.append(val_text)
            i += 1
            continue
        if tok in ("-F", "--body-file") and i + 1 < len(sub_args):
            body_files.append(sub_args[i + 1])
            i += 2
            continue
        val_bf = _extract_flag_inline_value(tok, ("--body-file", "-F"))
        if val_bf is not None:
            body_files.append(val_bf)
            i += 1
            continue
        if tok in _GH_WRITE_OTHER_VALUE_FLAGS and i + 1 < len(sub_args):
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        positionals.append(tok)
        i += 1

    target_slug: Optional[str] = None
    if raw_repo is not None and raw_repo.strip():
        target_slug = _normalize_github_repo_slug(raw_repo) or raw_repo.strip()
    elif action in ("edit", "comment"):
        for pos in positionals:
            url_m = _GH_URL_TARGET_RE.match(pos.strip())
            if url_m:
                target_slug = f"{url_m.group(1)}/{url_m.group(2)}"
                break

    return noun, action, target_slug, inline_texts, body_files


def _resolve_origin_github_repo(worktree_dir: Path) -> Optional[str]:
    if not worktree_dir.exists():
        return None
    try:
        proc = subprocess.run(
            ["git", "-C", str(worktree_dir), "remote", "get-url", "origin"],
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
    return _normalize_github_repo_slug(proc.stdout.strip())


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


def _find_cross_repo_leak_matches(
    text: str,
    *,
    source_slug: Optional[str],
    cfg: ProjectConfig,
    base_dir: Path,
) -> List[str]:
    findings: List[str] = []
    seen: Set[str] = set()

    def _add(label: str) -> None:
        key = label.lower()
        if key not in seen:
            seen.add(key)
            findings.append(label)

    repo_part = ""
    if source_slug:
        url_re = re.compile(
            rf"https?://[^/\s]+/{re.escape(source_slug)}(?:/[^\s)\]`\"'<>]*)?",
            re.IGNORECASE,
        )
        for m in url_re.finditer(text):
            _add(f"private repo URL '{m.group(0)}'")
        slug_re = re.compile(
            rf"(?<![A-Za-z0-9._-]){re.escape(source_slug)}(?![A-Za-z0-9._-])",
            re.IGNORECASE,
        )
        if slug_re.search(text):
            _add(f"source repo slug '{source_slug}'")
        if "/" in source_slug:
            repo_part = source_slug.split("/", 1)[1]
            if repo_part:
                name_re = re.compile(
                    rf"(?<![A-Za-z0-9_-]){re.escape(repo_part)}(?![A-Za-z0-9_-])",
                    re.IGNORECASE,
                )
                if name_re.search(text):
                    _add(f"source repo name '{repo_part}'")

    cfg_repo_name = cfg.repo_name.strip()
    if (
        cfg_repo_name
        and cfg_repo_name.lower() != repo_part.lower()
        and (cfg_repo_name != base_dir.name or not repo_part)
    ):
        cfg_name_re = re.compile(
            rf"(?<![A-Za-z0-9_-]){re.escape(cfg_repo_name)}(?![A-Za-z0-9_-])",
            re.IGNORECASE,
        )
        if cfg_name_re.search(text):
            _add(f"source repo name '{cfg_repo_name}'")

    raw_dirs: List[str] = []
    seen_dirs: Set[str] = set()
    for raw_d in (*cfg.rule0.strict_src_dirs, *cfg.rule0.scan_dirs):
        norm_d = raw_d.strip().replace("\\", "/").lstrip("./").rstrip("/")
        if norm_d and norm_d != "." and norm_d not in seen_dirs:
            seen_dirs.add(norm_d)
            raw_dirs.append(norm_d)
    raw_dirs.sort(key=len, reverse=True)

    for norm_d in raw_dirs:
        dir_parts = norm_d.split("/")
        d_pat = r"[/\\]".join(re.escape(p) for p in dir_parts)
        path_re = re.compile(
            rf"(?<![A-Za-z0-9_./\\-])(?:\.[/\\])?{d_pat}[/\\]"
            r"(?:(?:[A-Za-z0-9_.-]+[/\\])*[A-Za-z0-9_-]+\.[A-Za-z0-9]{1,10}"
            r"|[A-Za-z0-9_-]+[/\\][A-Za-z0-9_.-]+(?:[/\\][A-Za-z0-9_.-]+)*)(?![A-Za-z0-9_])"
        )
        for m in path_re.finditer(text):
            _add(f"local path '{m.group(0)}'")

        dot_pat = r"\.".join(re.escape(p) for p in dir_parts)
        mod_re = re.compile(
            rf"(?<![A-Za-z0-9_./\\-]){dot_pat}\.([A-Za-z_][A-Za-z0-9_]*)((?:\.[A-Za-z_][A-Za-z0-9_]*)*)(?![A-Za-z0-9_])"
        )
        for m in mod_re.finditer(text):
            first_sub = m.group(1)
            rest_sub = m.group(2)
            if not rest_sub and first_sub.lower() in _COMMON_NON_MODULE_EXTS:
                continue
            _add(f"local module '{m.group(0)}'")

    for m in _CONCRETE_SPEC_ID_RE.finditer(text):
        _add(f"spec ID '{m.group(0)}'")

    for raw_tok in cfg.rule0.private_repo_tokens:
        tok = raw_tok.strip()
        if not tok:
            continue
        left = r"(?<![A-Za-z0-9])" if tok[0].isalnum() else ""
        right = r"(?![A-Za-z0-9])" if tok[-1].isalnum() else ""
        tok_re = re.compile(f"{left}{re.escape(tok)}{right}", re.IGNORECASE)
        if tok_re.search(text):
            _add(f"private token '{tok}'")

    return findings


def check_cross_repo_gh_leak_guard(
    cmd_line: str,
    worktree_dir: Path,
    *,
    config: Optional[ProjectConfig] = None,
    visibility_resolver: Optional[VisibilityResolver] = None,
) -> Optional[str]:
    """Fail-closed ``PreToolUse`` guard against leaking private repo details to public issues/PRs."""
    base_dir = Path(os.path.abspath(str(worktree_dir)))
    if base_dir.exists():
        base_dir = base_dir.resolve()
    cfg = config if config is not None else load_config(base_dir)
    if not cfg.rule0.enforce_cross_repo_leak_guard:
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

    configured_source = _normalize_github_repo_slug(cfg.github_repo) if cfg.github_repo else None
    origin_cache: Dict[Path, Optional[str]] = {}

    cur_dir = base_dir
    for tokens in _split_shell_commands(cmd_line):
        next_dir = _advance_shell_cwd(tokens, cur_dir)
        if next_dir is not None:
            cur_dir = next_dir
            continue
        if _exe_stem(tokens[0]) != "gh":
            continue
        parsed = _parse_gh_write_cmd(tokens)
        if parsed is None:
            continue
        noun, action, target_slug, inline_texts, body_files = parsed
        if not target_slug:
            continue

        source_slug = configured_source
        if source_slug is None:
            if cur_dir not in origin_cache:
                origin_cache[cur_dir] = _resolve_origin_github_repo(cur_dir)
            source_slug = origin_cache[cur_dir]

        if source_slug is not None and target_slug.lower() == source_slug.lower():
            continue

        source_vis = _get_vis(source_slug)
        if source_vis == "PUBLIC":
            continue
        target_vis = _get_vis(target_slug)
        if target_vis == "PRIVATE":
            continue

        source_label = source_slug or cfg.repo_name or base_dir.name
        texts_to_scan: List[str] = list(inline_texts)

        for raw_bf in body_files:
            bf_clean = raw_bf.strip()
            if not bf_clean or bf_clean == "-":
                return (
                    f"[CrossRepoLeakGuard] Blocked cross-repo `gh {noun} {action}` targeting "
                    f"`{target_slug}` ({target_vis}) from `{source_label}` ({source_vis}): "
                    f"cannot inspect body file `{raw_bf}` (stdin/empty path); failing closed. "
                    "Write sanitized text with abstract placeholders (e.g., `DEC-*`, `CAP-*`) to a readable "
                    "file or pass `--body` directly, or obtain explicit human sign-off. "
                    f"{_EDIT_HISTORY_CAVEAT}"
                )
            bf_path = _resolve_cmd_dir(cur_dir, bf_clean)
            if not bf_path.is_file():
                return (
                    f"[CrossRepoLeakGuard] Blocked cross-repo `gh {noun} {action}` targeting "
                    f"`{target_slug}` ({target_vis}) from `{source_label}` ({source_vis}): "
                    f"cannot inspect body file `{raw_bf}` (file not found or unreadable); failing closed. "
                    "Write sanitized text with abstract placeholders (e.g., `DEC-*`, `CAP-*`) to a readable "
                    "file or pass `--body` directly, or obtain explicit human sign-off. "
                    f"{_EDIT_HISTORY_CAVEAT}"
                )
            try:
                texts_to_scan.append(bf_path.read_text(encoding="utf-8", errors="replace"))
            except OSError as exc:
                return (
                    f"[CrossRepoLeakGuard] Blocked cross-repo `gh {noun} {action}` targeting "
                    f"`{target_slug}` ({target_vis}) from `{source_label}` ({source_vis}): "
                    f"cannot inspect body file `{raw_bf}` ({exc}); failing closed. "
                    "Write sanitized text with abstract placeholders (e.g., `DEC-*`, `CAP-*`) to a readable "
                    "file or pass `--body` directly, or obtain explicit human sign-off. "
                    f"{_EDIT_HISTORY_CAVEAT}"
                )

        combined = "\n".join(texts_to_scan)
        if not combined.strip():
            continue
        findings = _find_cross_repo_leak_matches(
            combined,
            source_slug=source_slug,
            cfg=cfg,
            base_dir=base_dir,
        )
        if findings:
            shown = ", ".join(findings[:8])
            if len(findings) > 8:
                shown += f", ... (+{len(findings) - 8} more)"
            return (
                f"[CrossRepoLeakGuard] Blocked cross-repo `gh {noun} {action}` targeting "
                f"`{target_slug}` ({target_vis}) from `{source_label}` ({source_vis}): "
                f"detected potential private identifier(s): {shown}. "
                "Generalize to abstract placeholders (e.g., `DEC-*`, `CAP-*`, `CONTRACT-*`, `HAZ-*`) "
                "or obtain explicit human sign-off before posting. "
                f"{_EDIT_HISTORY_CAVEAT}"
            )

    return None
