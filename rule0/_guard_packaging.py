"""Pure-stdlib opt-in private packaging namespace & anti-PyPI publish guards (`DEC-024`, `#356`).

Enforces two optional fail-closed repository invariants configured in `.agents/rule0.json`:
  - `rule0.private_package_prefix`: requires root `pyproject.toml` `[project].name` to start
    with the configured private namespace prefix (PEP 503 normalized, with a non-empty suffix)
    to eliminate public registry name-squatting and dependency-confusion collisions
    (`[PrivateNamespaceGuard]`).
  - `rule0.forbid_public_pypi_publish`: fails closed if any `.github/workflows/*.y*ml` or
    `.github/actions/**/*.y*ml` file invokes public PyPI upload commands or actions
    (`twine ... upload`, `uv ... publish`, `maturin ... publish`, `poetry ... publish`,
    `flit ... publish`, `hatch ... publish`, `pdm ... publish`, `pypa/gh-action-pypi-publish`,
    `upload.pypi.org`, `test.pypi.org`) unless annotated with a real trailing `# rule0-ok: <reason>`
    comment outside string quotes (`[PrivateRepoNoPyPI]`).
"""

from __future__ import annotations

from pathlib import Path
import re
import tomllib
from typing import List, Tuple

from rule0._guard_ast import RULE0_OK_RE

_PEP503_SEP_RE = re.compile(r"[-_.]+")

_FORBIDDEN_PYPI_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("twine upload", re.compile(r"\btwine\b[^\n;&|]*\bupload\b", re.IGNORECASE)),
    ("pypa/gh-action-pypi-publish", re.compile(r"pypa/gh-action-pypi-publish\b", re.IGNORECASE)),
    ("upload.pypi.org", re.compile(r"\bupload\.pypi\.org\b", re.IGNORECASE)),
    ("test.pypi.org", re.compile(r"\btest\.pypi\.org\b", re.IGNORECASE)),
    ("uv publish", re.compile(r"\buv\b[^\n;&|]*\bpublish\b", re.IGNORECASE)),
    ("maturin publish", re.compile(r"\bmaturin\b[^\n;&|]*\bpublish\b", re.IGNORECASE)),
    ("poetry publish", re.compile(r"\bpoetry\b[^\n;&|]*\bpublish\b", re.IGNORECASE)),
    ("flit publish", re.compile(r"\bflit\b[^\n;&|]*\bpublish\b", re.IGNORECASE)),
    ("hatch publish", re.compile(r"\bhatch\b[^\n;&|]*\bpublish\b", re.IGNORECASE)),
    ("pdm publish", re.compile(r"\bpdm\b[^\n;&|]*\bpublish\b", re.IGNORECASE)),
)


def _normalize_pep503(name: str) -> str:
    return _PEP503_SEP_RE.sub("-", name.strip().lower())


def _split_shell_yaml_comment(line: str) -> Tuple[str, str]:
    """Split a YAML/shell line into (code_part, trailing_comment) respecting single/double quotes."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx], line[idx:]
    return line, ""


def audit_private_package_namespace(repo_root: Path, required_prefix: str) -> List[str]:
    """Fail closed if root `pyproject.toml` `[project].name` omits `required_prefix` or suffix."""
    prefix = str(required_prefix or "").strip()
    if not prefix:
        return []
    root = Path(repo_root).resolve()
    pyproject_path = root / "pyproject.toml"
    if not pyproject_path.is_file():
        return [
            f"[PrivateNamespaceGuard] Missing pyproject.toml while rule0.private_package_prefix={prefix!r} is configured"
        ]
    try:
        resolved = pyproject_path.resolve()
        resolved.relative_to(root)
    except ValueError:
        return [f"[PrivateNamespaceGuard] pyproject.toml symlink escapes repository root: {pyproject_path}"]

    try:
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        return [f"[PrivateNamespaceGuard] Failed parsing pyproject.toml: {exc}"]

    project = data.get("project")
    if not isinstance(project, dict):
        return [
            f"[PrivateNamespaceGuard] pyproject.toml is missing [project] table required by private_package_prefix={prefix!r}"
        ]
    raw_name = project.get("name")
    if not isinstance(raw_name, str) or not raw_name.strip():
        return [
            f"[PrivateNamespaceGuard] pyproject.toml [project].name must be a non-empty string starting with {prefix!r}"
        ]
    pkg_name = raw_name.strip()
    norm_pkg = _normalize_pep503(pkg_name)
    norm_prefix = _normalize_pep503(prefix)
    if not norm_pkg.startswith(norm_prefix) or len(norm_pkg) <= len(norm_prefix):
        return [
            f"[PrivateNamespaceGuard] pyproject.toml [project].name={pkg_name!r} must start with configured "
            f"private_package_prefix={prefix!r} followed by a non-empty package suffix to prevent public registry collisions"
        ]
    return []


def _iter_github_yaml_files(root: Path) -> List[Path]:
    candidates: List[Path] = []
    wf_dir = root / ".github" / "workflows"
    if wf_dir.is_dir():
        candidates.extend(
            p for p in wf_dir.iterdir() if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}
        )
    actions_dir = root / ".github" / "actions"
    if actions_dir.is_dir():
        candidates.extend(
            p for p in actions_dir.rglob("*") if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}
        )
    return sorted(set(candidates))


def audit_forbid_public_pypi_publish(repo_root: Path) -> List[str]:
    """Fail closed if `.github/workflows/*.y*ml` or `.github/actions/**/*.y*ml` references public PyPI publishing."""
    root = Path(repo_root).resolve()
    yaml_files = _iter_github_yaml_files(root)
    if not yaml_files:
        return []
    violations: List[str] = []
    for wf_path in yaml_files:
        try:
            wf_path.resolve().relative_to(root)
        except ValueError:
            violations.append(f"[PrivateRepoNoPyPI] Workflow/action symlink escapes repository root: {wf_path.name}")
            continue
        rel = wf_path.relative_to(root).as_posix()
        try:
            lines = wf_path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError) as exc:
            violations.append(f"[PrivateRepoNoPyPI] Failed reading workflow/action {rel}: {exc}")
            continue
        for lineno, line in enumerate(lines, start=1):
            code_part, comment_part = _split_shell_yaml_comment(line)
            if not code_part.strip():
                continue
            if comment_part and RULE0_OK_RE.search(comment_part):
                continue
            for label, pat in _FORBIDDEN_PYPI_PATTERNS:
                if pat.search(code_part):
                    violations.append(
                        f"[PrivateRepoNoPyPI] {rel}:{lineno} contains forbidden public PyPI publishing "
                        f"reference ({label!r}) while rule0.forbid_public_pypi_publish=true"
                    )
                    break
    return violations
