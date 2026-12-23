"""Shell tokenizer, PR integration train guard, and release-command classifier for `rule0.guard`.

Pure Python standard library; depends only on `rule0.config`.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import subprocess
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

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
_SHELL_LEADING_KEYWORDS: frozenset[str] = frozenset({"do", "then", "else", "elif", "command", "env", "{"})
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_ENV_VALUE_FLAGS: frozenset[str] = frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string", "-P"})
_CHECKOUT_PATHSPEC_FLAGS: frozenset[str] = frozenset({"-p", "--patch", "--ours", "--theirs", "-m", "--merge"})
_WIN_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:[/\\]")


def _strip_subshell_parens(seg: str) -> str:
    s = seg.strip()
    while s.startswith("("):
        s = s[1:].lstrip()
    if not s:
        return ""
    in_single = False
    in_double = False
    depth = 0
    i = 0
    m = len(s)
    while i < m:
        ch = s[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < m and s[i + 1] in ('"', "\\", "$", "`"):
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "\\" and i + 1 < m and s[i + 1] in ('"', "'", "\\", "(", ")"):
            i += 2
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            if depth > 0:
                depth -= 1
            else:
                return s[:i].rstrip()
        i += 1
    return s


def _tokenize_shell_segment_meta(seg: str) -> Tuple[List[str], List[bool]]:
    tokens: List[str] = []
    cmd_substs: List[bool] = []
    cur: List[str] = []
    has_tok = False
    tok_cmd_subst = False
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
            if ch == "\\" and i + 1 < m and seg[i + 1] in ('"', "\\", "$", "`"):
                cur.append(seg[i + 1])
                i += 2
                continue
            if ch == '"':
                in_double = False
                i += 1
                continue
            if (ch == "$" and i + 1 < m and seg[i + 1] == "(") or ch == "`":
                tok_cmd_subst = True
            cur.append(ch)
            i += 1
            continue
        if ch.isspace():
            if has_tok:
                tokens.append("".join(cur))
                cmd_substs.append(tok_cmd_subst)
                cur = []
                has_tok = False
                tok_cmd_subst = False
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
        if ch == "\\" and i + 1 < m and seg[i + 1] in ('"', "'", " ", "$", "`"):
            cur.append(seg[i + 1])
            has_tok = True
            i += 2
            continue
        if (ch == "$" and i + 1 < m and seg[i + 1] == "(") or ch == "`":
            tok_cmd_subst = True
        cur.append(ch)
        has_tok = True
        i += 1
    if has_tok:
        tokens.append("".join(cur))
        cmd_substs.append(tok_cmd_subst)
    return tokens, cmd_substs


def _tokenize_shell_segment(seg: str) -> List[str]:
    return _tokenize_shell_segment_meta(seg)[0]


def _split_shell_commands_with_env(
    cmd_line: str,
) -> List[Tuple[Dict[str, Optional[str]], List[str], List[bool]]]:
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
            if ch == "\\" and i + 1 < m and cmd_line[i + 1] in ('"', "\\", "$", "`"):
                cur.append(cmd_line[i : i + 2])
                i += 2
                continue
            cur.append(ch)
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "\\" and i + 1 < m and cmd_line[i + 1] in ('"', "'", "\\", ";", "|", "&"):
            cur.append(cmd_line[i : i + 2])
            i += 2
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

    out: List[Tuple[Dict[str, Optional[str]], List[str], List[bool]]] = []
    for raw_seg in segments:
        seg = _strip_subshell_parens(raw_seg)
        if not seg:
            continue
        toks, substs = _tokenize_shell_segment_meta(seg)
        seg_env: Dict[str, Optional[str]] = {}
        idx = 0
        while idx < len(toks):
            tok = toks[idx]
            if tok == "env":
                idx += 1
                while idx < len(toks):
                    etok = toks[idx]
                    if etok == "--":
                        idx += 1
                        break
                    if etok in ("-i", "--ignore-environment"):
                        seg_env["__CLEAR_ENV__"] = None
                        idx += 1
                        continue
                    if etok in ("-u", "--unset") and idx + 1 < len(toks):
                        seg_env[toks[idx + 1]] = None
                        idx += 2
                        continue
                    if etok.startswith("--unset="):
                        seg_env[etok.split("=", 1)[1]] = None
                        idx += 1
                        continue
                    if etok.startswith("-u") and len(etok) > 2:
                        seg_env[etok[2:]] = None
                        idx += 1
                        continue
                    if etok in _ENV_VALUE_FLAGS and idx + 1 < len(toks):
                        idx += 2
                        continue
                    if etok.startswith("-"):
                        idx += 1
                        continue
                    break
                continue
            if tok in _SHELL_LEADING_KEYWORDS or tok == "&":
                idx += 1
                continue
            if _ENV_ASSIGN_RE.match(tok):
                k, v = tok.split("=", 1)
                seg_env[k] = v
                idx += 1
                continue
            break
        rem_toks = toks[idx:]
        rem_substs = substs[idx:]
        if rem_toks and rem_toks[-1] == "}":
            rem_toks = rem_toks[:-1]
            rem_substs = rem_substs[:-1]
        if rem_toks or seg_env:
            out.append((seg_env, rem_toks, rem_substs))
    return out


def _split_shell_commands(cmd_line: str) -> List[List[str]]:
    return [toks for _env, toks, _substs in _split_shell_commands_with_env(cmd_line) if toks]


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


def _parse_git_push_args(sub_args: Sequence[str]) -> Tuple[List[str], Dict[str, bool]]:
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

    refspecs, flags = _parse_git_push_args(sub_args)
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
            "Promote atomically via `python3 rule0/train.py --promote-main` (preview first with `--dry-run`)."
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
            "Promote atomically via `python3 rule0/train.py --promote-main` (preview first with `--dry-run`)."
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
                    pr_target = _extract_first_positional(pr_args, _GH_PR_MERGE_VALUE_FLAGS)
                    targets_train = (
                        pr_target is not None and pr_target.startswith(("integrate/", "batch/"))
                    ) or (pr_target is None and eff_br.startswith(("integrate/", "batch/")))
                    if targets_train:
                        label = pr_target or eff_br
                        return (
                            f"[PR Integration Gate] Never `--squash` integration train PR `{label}`. "
                            "Promote via `python3 rule0/train.py --promote-main` (or `gh pr merge --merge`)."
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
_GH_WRITE_OTHER_SHORT_VALUE_CHARS: frozenset[str] = frozenset({"l", "a", "m", "p", "B", "H", "r", "T"})
_GH_FILL_LONG_FLAGS: frozenset[str] = frozenset({"--fill", "--fill-first", "--fill-verbose"})
_GH_API_OTHER_VALUE_FLAGS: frozenset[str] = frozenset(
    {"-H", "--header", "-q", "--jq", "-t", "--template", "--cache", "--hostname", "-p", "--preview"}
)
_GH_API_OTHER_SHORT_VALUE_CHARS: frozenset[str] = frozenset({"H", "q", "t", "p"})
_GH_API_MUTATING_METHODS: frozenset[str] = frozenset({"POST", "PATCH", "PUT"})
_GH_API_WRITE_ENDPOINT_RE = re.compile(
    r"^(?:https?://[^/\s]+/)?/?repos/([^/\s]+)/([^/\s]+)/(?:issues|pulls)(?:[/?].*)?$",
    re.IGNORECASE,
)
_GH_GRAPHQL_MUTATION_RE = re.compile(
    r"\b(?:createIssue|updateIssue|addComment|createPullRequest|updatePullRequest)\b"
)


@dataclass(frozen=True)
class _ParsedGhWrite:
    command_label: str
    target_slug: Optional[str]
    inline_texts: Tuple[str, ...]
    body_files: Tuple[str, ...]
    uses_fill: bool = False
    has_cmd_subst: bool = False
    allow_unknown_target: bool = False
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


def _record_gh_api_field(
    raw_val: str,
    *,
    is_typed: bool,
    tok_has_subst: bool,
    inline_texts: List[str],
    body_files: List[str],
) -> bool:
    if is_typed and "=" in raw_val:
        _k, v = raw_val.split("=", 1)
        if v.startswith("@"):
            body_files.append(v[1:])
            return tok_has_subst
        inline_texts.append(v)
        return tok_has_subst
    if "=" in raw_val:
        _k, v = raw_val.split("=", 1)
        inline_texts.append(v)
        return tok_has_subst
    inline_texts.append(raw_val)
    return tok_has_subst


def _parse_gh_api_write_cmd(
    sub_args: Sequence[str],
    sub_substs: Sequence[bool],
    *,
    raw_repo: Optional[str],
    cur_dir: Path,
) -> Optional[_ParsedGhWrite]:
    method: Optional[str] = None
    saw_body_arg = False
    inline_texts: List[str] = []
    body_files: List[str] = []
    positionals: List[str] = []
    has_cmd_subst = False

    i = 0
    while i < len(sub_args):
        tok = sub_args[i]
        tok_sub = sub_substs[i] if i < len(sub_substs) else False
        if tok == "--":
            positionals.extend(sub_args[i + 1 :])
            break
        if tok in ("-X", "--method") and i + 1 < len(sub_args):
            method = sub_args[i + 1].strip().upper()
            i += 2
            continue
        val_m = _extract_flag_inline_value(tok, ("--method", "-X"))
        if val_m is not None:
            method = val_m.strip().upper()
            i += 1
            continue
        if tok in ("-f", "--raw-field", "-F", "--field") and i + 1 < len(sub_args):
            saw_body_arg = True
            next_sub = sub_substs[i + 1] if i + 1 < len(sub_substs) else False
            if _record_gh_api_field(
                sub_args[i + 1],
                is_typed=tok in ("-F", "--field"),
                tok_has_subst=next_sub,
                inline_texts=inline_texts,
                body_files=body_files,
            ):
                has_cmd_subst = True
            i += 2
            continue
        val_raw_f = _extract_flag_inline_value(tok, ("--raw-field", "-f"))
        if val_raw_f is not None:
            saw_body_arg = True
            if _record_gh_api_field(
                val_raw_f,
                is_typed=False,
                tok_has_subst=tok_sub,
                inline_texts=inline_texts,
                body_files=body_files,
            ):
                has_cmd_subst = True
            i += 1
            continue
        val_typed_f = _extract_flag_inline_value(tok, ("--field", "-F"))
        if val_typed_f is not None:
            saw_body_arg = True
            if _record_gh_api_field(
                val_typed_f,
                is_typed=True,
                tok_has_subst=tok_sub,
                inline_texts=inline_texts,
                body_files=body_files,
            ):
                has_cmd_subst = True
            i += 1
            continue
        if tok == "--input" and i + 1 < len(sub_args):
            saw_body_arg = True
            body_files.append(sub_args[i + 1])
            if i + 1 < len(sub_substs) and sub_substs[i + 1]:
                has_cmd_subst = True
            i += 2
            continue
        val_in = _extract_flag_inline_value(tok, ("--input",))
        if val_in is not None:
            saw_body_arg = True
            body_files.append(val_in)
            if tok_sub:
                has_cmd_subst = True
            i += 1
            continue
        if tok in _GH_API_OTHER_VALUE_FLAGS and i + 1 < len(sub_args):
            i += 2
            continue
        if tok.startswith("--"):
            i += 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            chars = tok[1:]
            consumed_next = False
            for j, ch in enumerate(chars):
                rest = chars[j + 1 :]
                if ch in ("X", "f", "F"):
                    if rest:
                        val = rest[1:] if rest.startswith("=") else rest
                        val_sub = tok_sub
                    elif i + 1 < len(sub_args):
                        val = sub_args[i + 1]
                        val_sub = sub_substs[i + 1] if i + 1 < len(sub_substs) else False
                        consumed_next = True
                    else:
                        val = ""
                        val_sub = False
                    if ch == "X":
                        method = val.strip().upper()
                    else:
                        saw_body_arg = True
                        if _record_gh_api_field(
                            val,
                            is_typed=(ch == "F"),
                            tok_has_subst=val_sub,
                            inline_texts=inline_texts,
                            body_files=body_files,
                        ):
                            has_cmd_subst = True
                    break
                if ch in _GH_API_OTHER_SHORT_VALUE_CHARS:
                    if not rest and i + 1 < len(sub_args):
                        consumed_next = True
                    break
            i += 2 if consumed_next else 1
            continue
        positionals.append(tok)
        i += 1

    if not positionals:
        return None
    endpoint = positionals[0].strip()
    ep_lower = endpoint.lstrip("/").lower()

    if ep_lower == "graphql":
        eff_method = method or ("POST" if saw_body_arg else "GET")
        if eff_method not in _GH_API_MUTATING_METHODS:
            return None
        is_gql_mutation = any(_GH_GRAPHQL_MUTATION_RE.search(t) for t in inline_texts)
        if not is_gql_mutation and body_files:
            for raw_bf in body_files:
                bf_clean = raw_bf.strip()
                if not bf_clean or bf_clean == "-":
                    is_gql_mutation = True
                    break
                bf_path = _resolve_cmd_dir(cur_dir, bf_clean)
                if not bf_path.is_file():
                    is_gql_mutation = True
                    break
                try:
                    if _GH_GRAPHQL_MUTATION_RE.search(bf_path.read_text(encoding="utf-8", errors="replace")):
                        is_gql_mutation = True
                        break
                except OSError:
                    is_gql_mutation = True
                    break
        if not is_gql_mutation and not has_cmd_subst:
            return None
        target_slug = (
            (_normalize_github_repo_slug(raw_repo) or raw_repo.strip())
            if raw_repo is not None and raw_repo.strip()
            else None
        )
        return _ParsedGhWrite(
            command_label="gh api graphql",
            target_slug=target_slug,
            inline_texts=tuple(inline_texts),
            body_files=tuple(body_files),
            has_cmd_subst=has_cmd_subst,
            allow_unknown_target=True,
        )

    m = _GH_API_WRITE_ENDPOINT_RE.match(endpoint)
    if not m:
        return None
    eff_method = method or ("POST" if saw_body_arg else "GET")
    if eff_method not in _GH_API_MUTATING_METHODS:
        return None
    ep_owner, ep_repo = m.group(1), m.group(2)
    if ep_owner.startswith("{") or ep_repo.startswith("{"):
        target_slug = (
            (_normalize_github_repo_slug(raw_repo) or raw_repo.strip())
            if raw_repo is not None and raw_repo.strip()
            else None
        )
    else:
        target_slug = _normalize_github_repo_slug(f"{ep_owner}/{ep_repo}") or f"{ep_owner}/{ep_repo}"
    return _ParsedGhWrite(
        command_label="gh api",
        target_slug=target_slug,
        inline_texts=tuple(inline_texts),
        body_files=tuple(body_files),
        has_cmd_subst=has_cmd_subst,
    )


def _parse_gh_write_cmd(
    tokens: Sequence[str],
    token_substs: Optional[Sequence[bool]] = None,
    *,
    cur_dir: Optional[Path] = None,
) -> Optional[_ParsedGhWrite]:
    """Parse ``gh [<global flags>] (issue|pr) (create|edit|comment) ...`` and ``gh api`` writes."""
    substs = token_substs if token_substs is not None else [False] * len(tokens)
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
        if gtok.startswith("-R") and len(gtok) > 2:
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

    if gh_idx >= len(tokens):
        return None
    noun = tokens[gh_idx]
    if noun == "api":
        return _parse_gh_api_write_cmd(
            tokens[gh_idx + 1 :],
            substs[gh_idx + 1 :],
            raw_repo=raw_repo,
            cur_dir=cur_dir if cur_dir is not None else Path("."),
        )
    if gh_idx + 1 >= len(tokens):
        return None
    action = tokens[gh_idx + 1]
    if noun not in _GH_WRITE_NOUNS or action not in _GH_WRITE_ACTIONS:
        return None

    inline_texts: List[str] = []
    body_files: List[str] = []
    positionals: List[str] = []
    uses_fill = False
    has_cmd_subst = False
    sub_args = tokens[gh_idx + 2 :]
    sub_substs = substs[gh_idx + 2 :]
    i = 0
    while i < len(sub_args):
        tok = sub_args[i]
        tok_sub = sub_substs[i] if i < len(sub_substs) else False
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
        if tok in ("-t", "--title", "-b", "--body", "--notes") and i + 1 < len(sub_args):
            inline_texts.append(sub_args[i + 1])
            if i + 1 < len(sub_substs) and sub_substs[i + 1]:
                has_cmd_subst = True
            i += 2
            continue
        val_text = _extract_flag_inline_value(tok, ("--title", "-t", "--body", "-b", "--notes"))
        if val_text is not None:
            inline_texts.append(val_text)
            if tok_sub:
                has_cmd_subst = True
            i += 1
            continue
        if tok in ("-F", "--body-file") and i + 1 < len(sub_args):
            body_files.append(sub_args[i + 1])
            if i + 1 < len(sub_substs) and sub_substs[i + 1]:
                has_cmd_subst = True
            i += 2
            continue
        val_bf = _extract_flag_inline_value(tok, ("--body-file", "-F"))
        if val_bf is not None:
            body_files.append(val_bf)
            if tok_sub:
                has_cmd_subst = True
            i += 1
            continue
        if noun == "pr" and action == "create":
            if tok in _GH_FILL_LONG_FLAGS:
                uses_fill = True
                i += 1
                continue
            val_fill = _extract_flag_inline_value(tok, tuple(_GH_FILL_LONG_FLAGS))
            if val_fill is not None:
                if val_fill.strip().lower() not in ("false", "0", "no"):
                    uses_fill = True
                i += 1
                continue
        if tok in _GH_WRITE_OTHER_VALUE_FLAGS and i + 1 < len(sub_args):
            i += 2
            continue
        if tok.startswith("--"):
            i += 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            chars = tok[1:]
            consumed_next = False
            for j, ch in enumerate(chars):
                rest = chars[j + 1 :]
                if ch == "R":
                    if rest:
                        raw_repo = rest[1:] if rest.startswith("=") else rest
                    elif i + 1 < len(sub_args):
                        raw_repo = sub_args[i + 1]
                        consumed_next = True
                    break
                if ch in ("t", "b"):
                    if rest:
                        inline_texts.append(rest[1:] if rest.startswith("=") else rest)
                        if tok_sub:
                            has_cmd_subst = True
                    elif i + 1 < len(sub_args):
                        inline_texts.append(sub_args[i + 1])
                        if i + 1 < len(sub_substs) and sub_substs[i + 1]:
                            has_cmd_subst = True
                        consumed_next = True
                    break
                if ch == "F":
                    if rest:
                        body_files.append(rest[1:] if rest.startswith("=") else rest)
                        if tok_sub:
                            has_cmd_subst = True
                    elif i + 1 < len(sub_args):
                        body_files.append(sub_args[i + 1])
                        if i + 1 < len(sub_substs) and sub_substs[i + 1]:
                            has_cmd_subst = True
                        consumed_next = True
                    break
                if ch == "f" and noun == "pr" and action == "create":
                    uses_fill = True
                    continue
                if ch in _GH_WRITE_OTHER_SHORT_VALUE_CHARS:
                    if not rest and i + 1 < len(sub_args):
                        consumed_next = True
                    break
            i += 2 if consumed_next else 1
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

    return _ParsedGhWrite(
        command_label=f"gh {noun} {action}",
        target_slug=target_slug,
        inline_texts=tuple(inline_texts),
        body_files=tuple(body_files),
        uses_fill=uses_fill,
        has_cmd_subst=has_cmd_subst,
    )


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
    source_root: Optional[Path] = None,
) -> Optional[str]:
    """Fail-closed ``PreToolUse`` guard against leaking private repo details to public issues/PRs."""
    base_dir = Path(os.path.abspath(str(worktree_dir)))
    if base_dir.exists():
        base_dir = base_dir.resolve()
    if source_root is not None:
        source_base_dir = Path(os.path.abspath(str(source_root)))
        if source_base_dir.exists():
            source_base_dir = source_base_dir.resolve()
    else:
        source_base_dir = base_dir

    cfg = config if config is not None else load_config(source_base_dir)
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
    shell_vars: Dict[str, str] = {}
    exported_gh_repo: Optional[str] = None
    gh_repo_unset = False

    def _get_origin(d: Path) -> Optional[str]:
        if d not in origin_cache:
            origin_cache[d] = _resolve_origin_github_repo(d)
        return origin_cache[d]

    cur_dir = base_dir
    for seg_env, tokens, tok_substs in _split_shell_commands_with_env(cmd_line):
        if not tokens:
            for k, v in seg_env.items():
                if v is not None:
                    shell_vars[k] = v
                    if k == "GH_REPO" and (
                        exported_gh_repo is not None or (not gh_repo_unset and bool(os.environ.get("GH_REPO")))
                    ):
                        exported_gh_repo = v
            continue
        exe = _exe_stem(tokens[0])
        if exe == "export":
            for arg in tokens[1:]:
                if arg == "--" or arg.startswith("-"):
                    continue
                if "=" in arg:
                    k, v = arg.split("=", 1)
                    shell_vars[k] = v
                    if k == "GH_REPO":
                        exported_gh_repo = v
                        gh_repo_unset = False
                elif arg == "GH_REPO" and "GH_REPO" in shell_vars:
                    exported_gh_repo = shell_vars["GH_REPO"]
                    gh_repo_unset = False
            continue
        if exe == "unset":
            for arg in tokens[1:]:
                if arg == "GH_REPO":
                    shell_vars.pop("GH_REPO", None)
                    exported_gh_repo = None
                    gh_repo_unset = True
            continue
        next_dir = _advance_shell_cwd(tokens, cur_dir)
        if next_dir is not None:
            cur_dir = next_dir
            continue
        if exe != "gh":
            continue
        parsed = _parse_gh_write_cmd(tokens, tok_substs, cur_dir=cur_dir)
        if parsed is None:
            continue

        target_slug = parsed.target_slug
        if target_slug is None:
            raw_env_repo: Optional[str]
            if "GH_REPO" in seg_env:
                raw_env_repo = seg_env["GH_REPO"]
            elif "__CLEAR_ENV__" in seg_env:
                raw_env_repo = None
            elif exported_gh_repo is not None:
                raw_env_repo = exported_gh_repo
            elif not gh_repo_unset:
                raw_env_repo = os.environ.get("GH_REPO")
            else:
                raw_env_repo = None
            if raw_env_repo and raw_env_repo.strip():
                target_slug = _normalize_github_repo_slug(raw_env_repo) or raw_env_repo.strip()

        if target_slug is None and not parsed.allow_unknown_target:
            target_slug = _get_origin(cur_dir)
        if target_slug is None and not parsed.allow_unknown_target:
            continue

        source_slug = configured_source if configured_source is not None else _get_origin(source_base_dir)

        if source_slug is not None and target_slug is not None and target_slug.lower() == source_slug.lower():
            continue

        source_vis = _get_vis(source_slug)
        if source_vis == "PUBLIC":
            continue
        target_vis = _get_vis(target_slug)
        if target_vis == "PRIVATE":
            continue

        source_label = source_slug or cfg.repo_name or source_base_dir.name
        target_label = target_slug or "graphql (unspecified repo)"

        if parsed.uses_fill:
            return (
                f"[CrossRepoLeakGuard] Blocked cross-repo `{parsed.command_label}` targeting "
                f"`{target_label}` ({target_vis}) from `{source_label}` ({source_vis}): "
                "`--fill` / `-f` auto-populates title/body from commit messages which may leak private identifiers; "
                "failing closed. Pass sanitized `--title` and `--body` (or readable `--body-file`) explicitly, "
                f"or obtain explicit human sign-off. {_EDIT_HISTORY_CAVEAT}"
            )

        if parsed.has_cmd_subst:
            return (
                f"[CrossRepoLeakGuard] Blocked cross-repo `{parsed.command_label}` targeting "
                f"`{target_label}` ({target_vis}) from `{source_label}` ({source_vis}): "
                "cannot statically inspect shell command substitution (`$(...)` or backticks) in title/body/fields; "
                "failing closed. Write sanitized text with abstract placeholders (e.g., `DEC-*`, `CAP-*`) to a "
                "readable file or pass literal `--body` directly, or obtain explicit human sign-off. "
                f"{_EDIT_HISTORY_CAVEAT}"
            )

        texts_to_scan: List[str] = list(parsed.inline_texts)

        for raw_bf in parsed.body_files:
            bf_clean = raw_bf.strip()
            if not bf_clean or bf_clean == "-":
                return (
                    f"[CrossRepoLeakGuard] Blocked cross-repo `{parsed.command_label}` targeting "
                    f"`{target_label}` ({target_vis}) from `{source_label}` ({source_vis}): "
                    f"cannot inspect body file `{raw_bf}` (stdin/empty path); failing closed. "
                    "Write sanitized text with abstract placeholders (e.g., `DEC-*`, `CAP-*`) to a readable "
                    "file or pass `--body` directly, or obtain explicit human sign-off. "
                    f"{_EDIT_HISTORY_CAVEAT}"
                )
            bf_path = _resolve_cmd_dir(cur_dir, bf_clean)
            if not bf_path.is_file():
                return (
                    f"[CrossRepoLeakGuard] Blocked cross-repo `{parsed.command_label}` targeting "
                    f"`{target_label}` ({target_vis}) from `{source_label}` ({source_vis}): "
                    f"cannot inspect body file `{raw_bf}` (file not found or unreadable); failing closed. "
                    "Write sanitized text with abstract placeholders (e.g., `DEC-*`, `CAP-*`) to a readable "
                    "file or pass `--body` directly, or obtain explicit human sign-off. "
                    f"{_EDIT_HISTORY_CAVEAT}"
                )
            try:
                texts_to_scan.append(bf_path.read_text(encoding="utf-8", errors="replace"))
            except OSError as exc:
                return (
                    f"[CrossRepoLeakGuard] Blocked cross-repo `{parsed.command_label}` targeting "
                    f"`{target_label}` ({target_vis}) from `{source_label}` ({source_vis}): "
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
            base_dir=source_base_dir,
        )
        if findings:
            shown = ", ".join(findings[:8])
            if len(findings) > 8:
                shown += f", ... (+{len(findings) - 8} more)"
            return (
                f"[CrossRepoLeakGuard] Blocked cross-repo `{parsed.command_label}` targeting "
                f"`{target_label}` ({target_vis}) from `{source_label}` ({source_vis}): "
                f"detected potential private identifier(s): {shown}. "
                "Generalize to abstract placeholders (e.g., `DEC-*`, `CAP-*`, `CONTRACT-*`, `HAZ-*`) "
                "or obtain explicit human sign-off before posting. "
                f"{_EDIT_HISTORY_CAVEAT}"
            )

    return None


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
        val_inline = _extract_flag_inline_value(tok, tuple(_QUEUE_TOP_VALUE_FLAGS))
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
    exe = _exe_stem(tokens[0])
    rem_after_entry: Optional[Sequence[str]] = None

    if exe == "rule0-queue":
        rem_after_entry = tokens[1:]
    elif exe == "rule0":
        if len(tokens) >= 2 and tokens[1] == "queue":
            rem_after_entry = tokens[2:]
    elif exe.startswith("python"):
        idx = 1
        while idx < len(tokens) and tokens[idx].startswith("-") and tokens[idx] != "-m":
            idx += 1
        if idx + 1 < len(tokens) and tokens[idx] == "-m":
            mod = tokens[idx + 1]
            rem = tokens[idx + 2 :]
            if mod == "rule0.queue":
                rem_after_entry = rem
            elif mod == "rule0.cli" and rem and rem[0] == "queue":
                rem_after_entry = rem[1:]
        elif idx < len(tokens) and _exe_stem(tokens[idx]) == "queue" and tokens[idx].replace("\\", "/").endswith("rule0/queue.py"):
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
        val_files = _extract_flag_inline_value(tok, ("--files",))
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
        val_body = _extract_flag_inline_value(tok, ("--body", "-b"))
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
    configured_source = _normalize_github_repo_slug(cfg.github_repo) if cfg.github_repo else None
    local_origin = _resolve_origin_github_repo(source_base)
    local_slug = configured_source or local_origin

    found: List[str] = []
    cur_dir = base_dir
    for _seg_env, tokens, tok_substs in _split_shell_commands_with_env(cmd_line):
        if not tokens:
            continue
        next_dir = _advance_shell_cwd(tokens, cur_dir)
        if next_dir is not None:
            cur_dir = next_dir
            continue

        q_parsed = _parse_queue_create_targets(tokens, cur_dir)
        if q_parsed is not None:
            q_items, q_repo_dir = q_parsed
            target_base = _resolve_cmd_dir(cur_dir, q_repo_dir) if q_repo_dir else cur_dir
            for item in q_items:
                rel = _resolve_target_against_source_root(item, target_base, source_base)
                if rel and rel not in found:
                    found.append(rel)
            continue

        if _exe_stem(tokens[0]) == "gh":
            gh_parsed = _parse_gh_write_cmd(tokens, tok_substs, cur_dir=cur_dir)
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
                    bf_path = _resolve_cmd_dir(cur_dir, bf_clean)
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

