"""Pure-stdlib opt-in private packaging namespace & anti-PyPI publish guards (`DEC-024`, `#356`).

Enforces two optional fail-closed repository invariants configured in `.agents/rule0.json`:
  - `rule0.private_package_prefix`: requires root `pyproject.toml` `[project].name` to start
    with the configured private namespace prefix (e.g. `"acme-"`) to eliminate public registry
    name-squatting and dependency-confusion collisions (`[PrivateNamespaceGuard]`).
  - `rule0.forbid_public_pypi_publish`: fails closed if any `.github/workflows/*.y*ml` file
    invokes public PyPI upload commands or actions (`twine upload`, `uv publish`,
    `pypa/gh-action-pypi-publish`, `upload.pypi.org`, `test.pypi.org`) unless annotated with
    `# rule0-ok: <reason>` (`[PrivateRepoNoPyPI]`).
"""

from __future__ import annotations

from pathlib import Path
import re
import tomllib
from typing import List, Tuple

from rule0._guard_ast import RULE0_OK_RE

_FORBIDDEN_PYPI_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("twine upload", re.compile(r"\btwine\s+upload\b", re.IGNORECASE)),
    ("pypa/gh-action-pypi-publish", re.compile(r"pypa/gh-action-pypi-publish\b", re.IGNORECASE)),
    ("upload.pypi.org", re.compile(r"\bupload\.pypi\.org\b", re.IGNORECASE)),
    ("test.pypi.org", re.compile(r"\btest\.pypi\.org\b", re.IGNORECASE)),
    ("uv publish", re.compile(r"\buv\s+publish\b", re.IGNORECASE)),
)


def audit_private_package_namespace(repo_root: Path, required_prefix: str) -> List[str]:
    """Fail closed if root `pyproject.toml` `[project].name` omits `required_prefix`."""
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
    if not pkg_name.startswith(prefix):
        return [
            f"[PrivateNamespaceGuard] pyproject.toml [project].name={pkg_name!r} must start with configured "
            f"private_package_prefix={prefix!r} to prevent public registry collisions"
        ]
    return []


def audit_forbid_public_pypi_publish(repo_root: Path) -> List[str]:
    """Fail closed if `.github/workflows/*.y*ml` references public PyPI publishing steps."""
    root = Path(repo_root).resolve()
    wf_dir = root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return []
    workflow_files = sorted(
        p for p in wf_dir.iterdir() if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}
    )
    violations: List[str] = []
    for wf_path in workflow_files:
        try:
            wf_path.resolve().relative_to(root)
        except ValueError:
            violations.append(f"[PrivateRepoNoPyPI] Workflow symlink escapes repository root: {wf_path.name}")
            continue
        rel = wf_path.relative_to(root).as_posix()
        try:
            lines = wf_path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError) as exc:
            violations.append(f"[PrivateRepoNoPyPI] Failed reading workflow {rel}: {exc}")
            continue
        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if RULE0_OK_RE.search(line):
                continue
            code_part = line.split("#", 1)[0]
            for label, pat in _FORBIDDEN_PYPI_PATTERNS:
                if pat.search(code_part):
                    violations.append(
                        f"[PrivateRepoNoPyPI] {rel}:{lineno} contains forbidden public PyPI publishing "
                        f"reference ({label!r}) while rule0.forbid_public_pypi_publish=true"
                    )
                    break
    return violations
