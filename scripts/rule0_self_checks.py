"""Repository-local Rule 0 self-checks plugin for `rule0` itself.

Loaded automatically by `rule0/guard.py` via `.agents/rule0.json`:
  `"extra_checks_module": "scripts/rule0_self_checks.py"`

Enforces non-negotiable release & documentation parity invariants:
  1. Canonical version in `adapters/antigravity/plugin.json` is valid `X.Y.Z` semver.
  2. `rule0/__init__.py` (`__version__`) and `pyproject.toml` (`[project].version`) match `plugin.json`.
  3. `CHANGELOG.md` contains a `## <version>` heading with a `### Upgrade Notes` subsection.
  4. Every `vX.Y.Z` pin in `PINNED_DOC_RELPATHS` matches `plugin.json` (and count > 0).
  5. Repo-wide scan catches stale `vX.Y.Z` pins in newly added files unless skipped
     (historical files/prefixes) or marked inline with `rule0-version-exempt`.
  6. Git `vX.Y.Z` tags on `HEAD` match `plugin.json`, and `plugin.json` is never lower than
     the highest reachable `vX.Y.Z` tag.
  7. Every public `rule0/*.py` module, `examples/*/` profile directory, and
     `examples/trackers/*.py` template is documented in `README.md` (and
     `HARNESS_INTEGRATION.md` for tracker templates).
  8. `spec/schemas/rule0_config.schema.json` matches every public dataclass field in
     `rule0/_config_models.py`, and `.agents/rule0.json` + all `examples/*/rule0.json` conform to it.
  9. `.github/workflows/rule0-ci.yml` and `enforcement/github-actions/rule0-ci.yml` match
     from `name:` onward, and no workflow or root `action.yml`/`action.yaml` `run:` block
     interpolates `${{ inputs.* }}`, `${{ github.* }}`, or `${{ secrets.* }}`.
  10. `docs/agents/DOMAIN_PROBES.md` exists and is non-empty.
  11. Every public `rule0/*.py` module defining top-level `def main(` has a corresponding
      `rule0.<mod>:main` console script in `pyproject.toml` `[project.scripts]`.
  12. Every public `rule0/*.py` CLI module that imports `rule0.*` at module scope includes
      the `if __package__ in (None, ""):` `sys.path` bootstrap so direct script execution works.
"""

from __future__ import annotations

import ast
from contextlib import redirect_stderr
import importlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tomllib
from typing import Any, Dict, List, Optional, Tuple

_SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
_TAG_SEMVER_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
_SEMVER_PIN_RE = re.compile(r"\bv(\d+\.\d+\.\d+)\b")
_PYPI_EQ_PIN_RE = re.compile(r"\brule0==(\d+\.\d+\.\d+)\b")
_MD_INLINE_LINK_RE = re.compile(r"!?\[([^\]]*)\]\(([^)]+)\)")
_MD_REF_LINK_RE = re.compile(r"^\s*\[([^\]]+)\]:\s*(\S+)")
_MD_FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_GITHUB_REPO_URL_RE = re.compile(
    r"^https://github\.com/rwalsh849/rule0/(blob|tree)/([^/#?]+)/([^#?]+?)/?(?:[?#].*)?$"
)

CANONICAL_VERSION_RELPATH = "adapters/antigravity/plugin.json"
INIT_RELPATH = "rule0/__init__.py"
PYPROJECT_RELPATH = "pyproject.toml"
CHANGELOG_RELPATH = "CHANGELOG.md"
PINNED_DOC_RELPATHS: Tuple[str, ...] = (
    "README.md",
    "HARNESS_INTEGRATION.md",
    "enforcement/github-actions/rule0-ci.yml",
    "skills/adopt-rule0/SKILL.md",
)
VERSION_EXEMPT_MARKER = "rule0-version-exempt"
_SKIP_SCAN_DIRS = frozenset(
    {
        ".git",
        "__pycache__",
        ".pytest_cache",
        ".venv",
        "venv",
        "node_modules",
        "dist",
        "build",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".eggs",
    }
)
_VERSION_SCAN_SUFFIXES = frozenset(
    {".md", ".yml", ".yaml", ".json", ".toml", ".py", ".sh", ".txt", ".cfg", ".ini", ".rst"}
)
_REPO_WIDE_SKIP_RELPATHS = frozenset(
    {CHANGELOG_RELPATH, "spec/SPEC_INDEX.md", "spec/spec_graph.json", *PINNED_DOC_RELPATHS}
)
_REPO_WIDE_SKIP_PREFIXES: Tuple[str, ...] = ("tests/", "spec/decisions/")
CONFIG_SCHEMA_RELPATH = "spec/schemas/rule0_config.schema.json"
_CONFIG_MODELS_RELPATH = "rule0/_config_models.py"
HOSTED_CI_WORKFLOW_RELPATH = ".github/workflows/rule0-ci.yml"
TEMPLATE_CI_WORKFLOW_RELPATH = "enforcement/github-actions/rule0-ci.yml"
DOMAIN_PROBES_RELPATH = "docs/agents/DOMAIN_PROBES.md"
_SECTION_DATACLASSES: Tuple[Tuple[str, str], ...] = (
    ("rule0", "Rule0Config"),
    ("queue", "QueueConfig"),
    ("train", "TrainConfig"),
    ("worktree", "WorktreeConfig"),
    ("ledger", "LedgerConfig"),
    ("spec", "SpecConfig"),
    ("test_audit", "TestAuditConfig"),
    ("scorecard", "ScorecardConfig"),
)
_UNSAFE_RUN_EXPR_RE = re.compile(
    r"\$\{\{(?:(?!\}\}).)*\b(?:inputs|github|secrets)\s*(?:\.|\[)"
)


def _parse_canonical_version(root: Path, violations: List[str]) -> Optional[Tuple[str, Tuple[int, int, int]]]:
    manifest_path = root / CANONICAL_VERSION_RELPATH
    if not manifest_path.is_file():
        violations.append(f"[SelfCheckVersion] Missing canonical version file: {CANONICAL_VERSION_RELPATH}")
        return None
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        violations.append(f"[SelfCheckVersion] Failed parsing {CANONICAL_VERSION_RELPATH}: {exc}")
        return None
    if not isinstance(data, dict):
        violations.append(f"[SelfCheckVersion] {CANONICAL_VERSION_RELPATH} must contain a JSON object")
        return None
    raw_ver = data.get("version")
    if not isinstance(raw_ver, str):
        violations.append(f"[SelfCheckVersion] {CANONICAL_VERSION_RELPATH} is missing string field 'version'")
        return None
    clean_ver = raw_ver.strip()
    m = _SEMVER_RE.match(clean_ver)
    if not m:
        violations.append(
            f"[SelfCheckVersion] {CANONICAL_VERSION_RELPATH} 'version' must match X.Y.Z, got {raw_ver!r}"
        )
        return None
    return clean_ver, (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _check_package_init_version(root: Path, expected_ver: str, violations: List[str]) -> None:
    init_path = root / INIT_RELPATH
    if not init_path.is_file():
        violations.append(f"[SelfCheckVersion] Missing {INIT_RELPATH}")
        return
    try:
        tree = ast.parse(init_path.read_text(encoding="utf-8"), filename=INIT_RELPATH)
    except (OSError, UnicodeDecodeError, SyntaxError) as exc:
        violations.append(f"[SelfCheckVersion] Failed parsing {INIT_RELPATH}: {exc}")
        return
    found_ver: Optional[str] = None
    for node in tree.body:
        if (
            isinstance(node, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == "__version__" for t in node.targets)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            found_ver = node.value.value.strip()
            break
    if not found_ver:
        violations.append(f"[SelfCheckVersion] {INIT_RELPATH} is missing string literal assignment '__version__'")
        return
    if found_ver != expected_ver:
        violations.append(
            f"[SelfCheckVersion] {INIT_RELPATH} __version__ ({found_ver!r}) does not match "
            f"{CANONICAL_VERSION_RELPATH} ({expected_ver!r})"
        )


def _check_pyproject_version(root: Path, expected_ver: str, violations: List[str]) -> None:
    pyproject_path = root / PYPROJECT_RELPATH
    if not pyproject_path.is_file():
        violations.append(f"[SelfCheckVersion] Missing {PYPROJECT_RELPATH}")
        return
    try:
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        violations.append(f"[SelfCheckVersion] Failed parsing {PYPROJECT_RELPATH}: {exc}")
        return
    project = data.get("project")
    raw_ver = project.get("version") if isinstance(project, dict) else None
    if not isinstance(raw_ver, str) or not raw_ver.strip():
        violations.append(f"[SelfCheckVersion] {PYPROJECT_RELPATH} is missing string field [project].version")
        return
    clean_ver = raw_ver.strip()
    if clean_ver != expected_ver:
        violations.append(
            f"[SelfCheckVersion] {PYPROJECT_RELPATH} [project].version ({clean_ver!r}) does not match "
            f"{CANONICAL_VERSION_RELPATH} ({expected_ver!r})"
        )


_PYPI_DIRECT_URL_DEP_RE = re.compile(r"@\s*(?:https?://|git\+|file://)", re.IGNORECASE)


def _check_pyproject_pypi_metadata(root: Path, violations: List[str]) -> None:
    """Fail closed if pyproject.toml declares PEP 508 direct-URL deps rejected by PyPI."""
    pyproject_path = root / PYPROJECT_RELPATH
    if not pyproject_path.is_file():
        return
    try:
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return
    project = data.get("project")
    if not isinstance(project, dict):
        return
    deps = project.get("dependencies")
    if isinstance(deps, list):
        for dep in deps:
            if _PYPI_DIRECT_URL_DEP_RE.search(str(dep)):
                violations.append(
                    f"[SelfCheckPyPI] {PYPROJECT_RELPATH} [project].dependencies contains "
                    f"PyPI-disallowed direct URL dependency: {dep!r}"
                )
    opt_deps = project.get("optional-dependencies")
    if isinstance(opt_deps, dict):
        for group, items in sorted(opt_deps.items()):
            if not isinstance(items, list):
                continue
            for dep in items:
                if _PYPI_DIRECT_URL_DEP_RE.search(str(dep)):
                    violations.append(
                        f"[SelfCheckPyPI] {PYPROJECT_RELPATH} [project.optional-dependencies].{group} "
                        f"contains PyPI-disallowed direct URL dependency: {dep!r}"
                    )


def _check_changelog_upgrade_notes(root: Path, expected_ver: str, violations: List[str]) -> None:
    changelog_path = root / CHANGELOG_RELPATH
    if not changelog_path.is_file():
        violations.append(f"[SelfCheckChangelog] Missing {CHANGELOG_RELPATH}")
        return
    try:
        text = changelog_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        violations.append(f"[SelfCheckChangelog] Failed reading {CHANGELOG_RELPATH}: {exc}")
        return

    heading_re = re.compile(rf"^##\s+{re.escape(expected_ver)}(?:\s|$)")
    lines = text.splitlines()
    start_idx: Optional[int] = None
    for idx, line in enumerate(lines):
        if heading_re.match(line.strip()):
            start_idx = idx
            break
    if start_idx is None:
        violations.append(
            f"[SelfCheckChangelog] {CHANGELOG_RELPATH} is missing a '## {expected_ver}' entry matching "
            f"{CANONICAL_VERSION_RELPATH}"
        )
        return

    section_lines: List[str] = []
    for line in lines[start_idx + 1 :]:
        if line.strip().startswith("## "):
            break
        section_lines.append(line.strip())

    has_upgrade_notes = any(
        re.match(r"^###\s+Upgrade\s+Notes\b", ln, re.IGNORECASE) for ln in section_lines
    )
    if not has_upgrade_notes:
        violations.append(
            f"[SelfCheckChangelog] {CHANGELOG_RELPATH} section '## {expected_ver}' is missing a "
            "'### Upgrade Notes' subsection documenting impact on existing consumers"
        )


_COMPANION_PIN_RE = re.compile(
    r"(?:rule0-(?:poweruser|sdid)(?:\.git)?@|(?i:poweruser_ref|sdid_ref)[^\n]*?)v\d+\.\d+\.\d+"
)


def _strip_companion_version_pins(line: str) -> str:
    return _COMPANION_PIN_RE.sub("", line)


def _check_doc_version_pins(
    root: Path,
    expected_tag: str,
    violations: List[str],
) -> None:
    expected_ver = expected_tag[1:] if expected_tag.startswith("v") else expected_tag
    for rel in PINNED_DOC_RELPATHS:
        doc_path = root / rel
        if not doc_path.is_file():
            violations.append(f"[SelfCheckVersionPin] Missing doc file: {rel}")
            continue
        try:
            text = doc_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            violations.append(f"[SelfCheckVersionPin] Failed reading {rel}: {exc}")
            continue
        cleaned_text = "\n".join(_strip_companion_version_pins(ln) for ln in text.splitlines())
        found = _SEMVER_PIN_RE.findall(cleaned_text)
        found_eq = _PYPI_EQ_PIN_RE.findall(cleaned_text)
        if not found and not found_eq:
            violations.append(
                f"[SelfCheckVersionPin] {rel} contains 0 vX.Y.Z release pins (expected {expected_tag})"
            )
            continue
        mismatched = sorted(
            {f"v{ver}" for ver in found if f"v{ver}" != expected_tag}
            | {f"rule0=={ver}" for ver in found_eq if ver != expected_ver}
        )
        if mismatched:
            violations.append(
                f"[SelfCheckVersionPin] {rel} has stale/mismatched pin(s) {mismatched}; "
                f"expected {expected_tag} / rule0=={expected_ver} to match {CANONICAL_VERSION_RELPATH}"
            )


def _check_readme_pypi_links(
    root: Path,
    expected_tag: str,
    violations: List[str],
) -> None:
    readme_path = root / "README.md"
    if not readme_path.is_file():
        return
    try:
        lines = readme_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        violations.append(f"[SelfCheckReadmeLinks] Failed reading README.md: {exc}")
        return

    fence_marker: Optional[str] = None
    for lineno, raw_line in enumerate(lines, start=1):
        fence_match = _MD_FENCE_RE.match(raw_line)
        if fence_match:
            tok = fence_match.group(1)
            if fence_marker is None:
                fence_marker = tok
            elif tok[0] == fence_marker[0] and len(tok) >= len(fence_marker):
                fence_marker = None
            continue
        if fence_marker is not None:
            continue

        scrubbed = re.sub(r"`[^`]+`", "CODE", raw_line)
        targets: List[str] = []
        for match in _MD_INLINE_LINK_RE.finditer(scrubbed):
            raw_target = match.group(2).strip()
            if raw_target.startswith("<") and ">" in raw_target:
                raw_target = raw_target[1 : raw_target.index(">")].strip()
            else:
                raw_target = raw_target.split()[0] if raw_target else ""
            targets.append(raw_target)
        ref_match = _MD_REF_LINK_RE.match(scrubbed)
        if ref_match:
            targets.append(ref_match.group(2).strip().strip("<>"))

        for target in targets:
            if target.startswith("#") and len(target) > 1:
                continue
            if not target.startswith("https://"):
                violations.append(
                    f"[SelfCheckReadmeLinks] README.md:L{lineno} uses relative or non-HTTPS link {target!r} "
                    f"(breaks on PyPI; use #anchor or tag-pinned https://github.com/rwalsh849/rule0/blob/{expected_tag}/...)"
                )
                continue
            gh_match = _GITHUB_REPO_URL_RE.match(target)
            if not gh_match:
                continue
            kind, ref, relpath = gh_match.group(1), gh_match.group(2), gh_match.group(3)
            if ref != expected_tag:
                violations.append(
                    f"[SelfCheckReadmeLinks] README.md:L{lineno} GitHub {kind} link ref {ref!r} must match "
                    f"canonical release tag {expected_tag!r} ({target})"
                )
            parts = [p for p in relpath.split("/") if p]
            if not parts or ".." in parts:
                violations.append(
                    f"[SelfCheckReadmeLinks] README.md:L{lineno} GitHub {kind} link has invalid path {relpath!r}"
                )
                continue
            resolved = root.joinpath(*parts)
            if kind == "blob" and not resolved.is_file():
                violations.append(
                    f"[SelfCheckReadmeLinks] README.md:L{lineno} GitHub blob link targets missing file {relpath!r}"
                )
            elif kind == "tree" and not resolved.is_dir():
                violations.append(
                    f"[SelfCheckReadmeLinks] README.md:L{lineno} GitHub tree link targets missing directory {relpath!r}"
                )


def _check_repo_wide_version_pins(
    root: Path,
    expected_tag: str,
    violations: List[str],
) -> None:
    expected_ver = expected_tag[1:] if expected_tag.startswith("v") else expected_tag
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_SCAN_DIRS)
        for fname in sorted(filenames):
            full_path = Path(dirpath) / fname
            rel = full_path.relative_to(root).as_posix()
            if rel in _REPO_WIDE_SKIP_RELPATHS:
                continue
            if any(rel.startswith(prefix) for prefix in _REPO_WIDE_SKIP_PREFIXES):
                continue
            if full_path.suffix.lower() not in _VERSION_SCAN_SUFFIXES:
                continue
            try:
                text = full_path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                violations.append(f"[SelfCheckVersionPin] Failed reading {rel}: {exc}")
                continue
            hits: List[str] = []
            for lineno, line in enumerate(text.splitlines(), start=1):
                if VERSION_EXEMPT_MARKER in line:
                    continue
                cleaned_line = _strip_companion_version_pins(line)
                for ver in _SEMVER_PIN_RE.findall(cleaned_line):
                    if f"v{ver}" != expected_tag:
                        hits.append(f"L{lineno}:v{ver}")
                for ver in _PYPI_EQ_PIN_RE.findall(cleaned_line):
                    if ver != expected_ver:
                        hits.append(f"L{lineno}:rule0=={ver}")
            if hits:
                violations.append(
                    f"[SelfCheckVersionPin] {rel} has stale/mismatched pin(s) {hits}; "
                    f"expected {expected_tag} / rule0=={expected_ver} to match {CANONICAL_VERSION_RELPATH} "
                    f"(or mark intentional historical lines with '{VERSION_EXEMPT_MARKER}')"
                )


def _run_git_tags(root: Path, args: List[str]) -> Tuple[Optional[List[str]], Optional[str]]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "tag", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15.0,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, str(exc)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        return None, f"git tag {' '.join(args)} failed (exit {proc.returncode}): {detail}"
    tags = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    return tags, None


def _read_head_canonical_tag(root: Path, violations: List[str]) -> Optional[str]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "show", f"HEAD:{CANONICAL_VERSION_RELPATH}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15.0,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        violations.append(f"[SelfCheckReleaseTag] Failed reading HEAD:{CANONICAL_VERSION_RELPATH}: {exc}")
        return None
    if proc.returncode != 0:
        return None
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        violations.append(f"[SelfCheckReleaseTag] Failed parsing HEAD:{CANONICAL_VERSION_RELPATH}: {exc}")
        return None
    raw_ver = data.get("version") if isinstance(data, dict) else None
    if isinstance(raw_ver, str) and _SEMVER_RE.match(raw_ver.strip()):
        return f"v{raw_ver.strip()}"
    return None


def _check_git_release_tags(
    root: Path,
    expected_tag: str,
    ver_tuple: Tuple[int, int, int],
    violations: List[str],
) -> None:
    if not (root / ".git").exists():
        return

    head_tags, head_err = _run_git_tags(root, ["--points-at", "HEAD", "--list", "v*"])
    if head_err is not None:
        violations.append(f"[SelfCheckReleaseTag] {head_err}")
    elif head_tags:
        head_committed_tag: Optional[str] = None
        queried_head = False
        for tag in head_tags:
            tag_m = _TAG_SEMVER_RE.match(tag)
            if not tag_m or tag == expected_tag:
                continue
            tag_tuple = (int(tag_m.group(1)), int(tag_m.group(2)), int(tag_m.group(3)))
            if not queried_head:
                head_committed_tag = _read_head_canonical_tag(root, violations)
                queried_head = True
            if head_committed_tag == tag and ver_tuple > tag_tuple:
                # Working tree / pre-commit index is staging a forward SemVer bump on top of a valid tagged HEAD.
                continue
            violations.append(
                f"[SelfCheckReleaseTag] HEAD tag {tag} does not match "
                f"{CANONICAL_VERSION_RELPATH} version ({expected_tag})"
            )

    merged_tags, merged_err = _run_git_tags(root, ["--merged", "HEAD", "--list", "v*"])
    if merged_err is not None:
        violations.append(f"[SelfCheckReleaseTag] {merged_err}")
    elif merged_tags:
        semver_tags: List[Tuple[Tuple[int, int, int], str]] = []
        for tag in merged_tags:
            m = _TAG_SEMVER_RE.match(tag)
            if m:
                semver_tags.append(((int(m.group(1)), int(m.group(2)), int(m.group(3))), tag))
        if semver_tags:
            highest_tuple, highest_tag = max(semver_tags, key=lambda item: item[0])
            if ver_tuple < highest_tuple:
                violations.append(
                    f"[SelfCheckReleaseTag] {CANONICAL_VERSION_RELPATH} ({expected_tag}) is older than "
                    f"reachable release tag {highest_tag}"
                )


def _check_layout_parity(root: Path, violations: List[str]) -> None:
    readme_path = root / "README.md"
    harness_path = root / "HARNESS_INTEGRATION.md"
    if not readme_path.is_file() or not harness_path.is_file():
        return
    try:
        readme_text = readme_path.read_text(encoding="utf-8")
        harness_text = harness_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        violations.append(f"[SelfCheckLayoutDrift] Failed reading layout docs: {exc}")
        return

    rule0_dir = root / "rule0"
    if rule0_dir.is_dir():
        for py_file in sorted(rule0_dir.glob("*.py")):
            if py_file.name == "__init__.py" or py_file.name.startswith("_"):
                continue
            if py_file.name not in readme_text:
                violations.append(
                    f"[SelfCheckLayoutDrift] Public module `rule0/{py_file.name}` is missing from README.md"
                )

    examples_dir = root / "examples"
    if examples_dir.is_dir():
        for entry in sorted(examples_dir.iterdir()):
            if not entry.is_dir() or entry.name.startswith(".") or entry.name == "__pycache__":
                continue
            needle = f"examples/{entry.name}/"
            if needle not in readme_text:
                violations.append(
                    f"[SelfCheckLayoutDrift] Example directory `{needle}` is missing from README.md"
                )

    trackers_dir = examples_dir / "trackers"
    if trackers_dir.is_dir():
        for tmpl in sorted(trackers_dir.glob("*.py")):
            if tmpl.name == "__init__.py" or tmpl.name.startswith("_"):
                continue
            rel = f"examples/trackers/{tmpl.name}"
            if rel not in readme_text:
                violations.append(
                    f"[SelfCheckLayoutDrift] Tracker template `{rel}` is missing from README.md"
                )
            if rel not in harness_text:
                violations.append(
                    f"[SelfCheckLayoutDrift] Tracker template `{rel}` is missing from HARNESS_INTEGRATION.md"
                )


def _matches_json_type(val: Any, expected: str) -> bool:
    if expected == "null":
        return val is None
    if expected == "boolean":
        return isinstance(val, bool)
    if expected == "integer":
        return isinstance(val, int) and not isinstance(val, bool)
    if expected == "number":
        return (isinstance(val, (int, float)) and not isinstance(val, bool))
    if expected == "string":
        return isinstance(val, str)
    if expected == "array":
        return isinstance(val, list)
    if expected == "object":
        return isinstance(val, dict)
    return False


def _validate_against_schema(
    value: Any,
    schema: Dict[str, Any],
    path_label: str,
    file_rel: str,
    violations: List[str],
) -> None:
    expected_type = schema.get("type")
    if expected_type is not None:
        allowed_types = expected_type if isinstance(expected_type, list) else [expected_type]
        if not any(_matches_json_type(value, t) for t in allowed_types):
            violations.append(
                f"[SelfCheckConfigSchema] {file_rel} field '{path_label}' expected type {allowed_types}, "
                f"got {type(value).__name__}"
            )
            return

    enum_vals = schema.get("enum")
    if isinstance(enum_vals, list) and value not in enum_vals:
        violations.append(
            f"[SelfCheckConfigSchema] {file_rel} field '{path_label}' value {value!r} not in enum {enum_vals}"
        )

    minimum = schema.get("minimum")
    if isinstance(minimum, (int, float)) and isinstance(value, (int, float)) and not isinstance(value, bool):
        if value < minimum:
            violations.append(
                f"[SelfCheckConfigSchema] {file_rel} field '{path_label}' value {value!r} < minimum {minimum}"
            )

    excl_min = schema.get("exclusiveMinimum")
    if isinstance(excl_min, (int, float)) and isinstance(value, (int, float)) and not isinstance(value, bool):
        if value <= excl_min:
            violations.append(
                f"[SelfCheckConfigSchema] {file_rel} field '{path_label}' value {value!r} <= exclusiveMinimum {excl_min}"
            )

    if isinstance(value, dict):
        props = schema.get("properties")
        props_dict = props if isinstance(props, dict) else {}
        required = schema.get("required")
        if isinstance(required, list):
            for req_key in required:
                if req_key not in value:
                    violations.append(
                        f"[SelfCheckConfigSchema] {file_rel} '{path_label}' missing required key '{req_key}'"
                    )
        if schema.get("additionalProperties") is False:
            unknown = sorted(set(value.keys()) - set(props_dict.keys()))
            if unknown:
                violations.append(
                    f"[SelfCheckConfigSchema] {file_rel} '{path_label}' has unknown key(s) {unknown}"
                )
        for k, v in value.items():
            sub_schema = props_dict.get(k)
            if isinstance(sub_schema, dict):
                child_label = f"{path_label}.{k}" if path_label else k
                _validate_against_schema(v, sub_schema, child_label, file_rel, violations)

    elif isinstance(value, list):
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(value):
                _validate_against_schema(item, item_schema, f"{path_label}[{idx}]", file_rel, violations)


def _is_dataclass_decorator(dec: ast.expr) -> bool:
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Name):
        return target.id == "dataclass"
    if isinstance(target, ast.Attribute):
        return target.attr == "dataclass"
    return False


def _is_non_dataclass_field_annotation(ann: ast.expr) -> bool:
    """Return True for `ClassVar`/`InitVar`/`KW_ONLY` annotations excluded from `dataclasses.fields()`."""
    node: ast.expr = ann
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        try:
            node = ast.parse(node.value.strip(), mode="eval").body
        except SyntaxError:
            return False
    if isinstance(node, ast.Subscript):
        node = node.value
    if isinstance(node, ast.Name):
        return node.id in {"ClassVar", "InitVar", "KW_ONLY"}
    if isinstance(node, ast.Attribute):
        return node.attr in {"ClassVar", "InitVar", "KW_ONLY"}
    return False


def _extract_annotation_class_name(ann: ast.expr) -> Optional[str]:
    """Extract a referenced local class name from `T`, `Optional[T]`, `Union[T, None]`, `Annotated[T, ...]`, or `T | None`."""
    node: ast.expr = ann
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        try:
            node = ast.parse(node.value.strip(), mode="eval").body
        except SyntaxError:
            return None
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Subscript):
        base = node.value
        base_name = base.id if isinstance(base, ast.Name) else (base.attr if isinstance(base, ast.Attribute) else None)
        if base_name == "Optional":
            return _extract_annotation_class_name(node.slice)
        if base_name == "Annotated":
            first_arg = node.slice.elts[0] if isinstance(node.slice, ast.Tuple) and node.slice.elts else node.slice
            return _extract_annotation_class_name(first_arg)
        if base_name == "Union":
            elts = node.slice.elts if isinstance(node.slice, ast.Tuple) else [node.slice]
            non_none = [
                elt for elt in elts if not (isinstance(elt, ast.Constant) and elt.value is None)
            ]
            if len(non_none) == 1:
                return _extract_annotation_class_name(non_none[0])
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        left_is_none = isinstance(node.left, ast.Constant) and node.left.value is None
        right_is_none = isinstance(node.right, ast.Constant) and node.right.value is None
        if left_is_none and not right_is_none:
            return _extract_annotation_class_name(node.right)
        if right_is_none and not left_is_none:
            return _extract_annotation_class_name(node.left)
    return None


def _load_local_config_model_classes(
    root: Path,
    violations: List[str],
) -> Optional[Tuple[Dict[str, ast.ClassDef], set[str]]]:
    """Parse `<repo_root>/rule0/_config_models.py` locally via AST (independent of installed site-packages)."""
    models_path = root / _CONFIG_MODELS_RELPATH
    if not models_path.is_file():
        violations.append(f"[SelfCheckConfigSchema] Missing {_CONFIG_MODELS_RELPATH}")
        return None
    try:
        tree = ast.parse(models_path.read_text(encoding="utf-8"), filename=_CONFIG_MODELS_RELPATH)
    except (OSError, UnicodeDecodeError, SyntaxError) as exc:
        violations.append(f"[SelfCheckConfigSchema] Failed parsing {_CONFIG_MODELS_RELPATH}: {exc}")
        return None

    classes_by_name: Dict[str, ast.ClassDef] = {}
    duplicate_classes: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            if node.name in classes_by_name:
                duplicate_classes.add(node.name)
            classes_by_name[node.name] = node
    return classes_by_name, duplicate_classes


def _extract_dataclass_fields_ast(
    cls_name: str,
    classes_by_name: Dict[str, ast.ClassDef],
    duplicate_classes: set[str],
    violations: List[str],
    *,
    visiting: Optional[set[str]] = None,
    require_dataclass: bool = True,
) -> Optional[Tuple[set[str], Dict[str, Optional[str]]]]:
    """Extract dataclass field names and annotated class names from a parsed `_config_models.py` AST."""
    if cls_name in duplicate_classes:
        violations.append(
            f"[SelfCheckConfigSchema] Duplicate class definition '{cls_name}' in {_CONFIG_MODELS_RELPATH}"
        )
        return None
    cls_node = classes_by_name.get(cls_name)
    if cls_node is None:
        violations.append(
            f"[SelfCheckConfigSchema] Missing dataclass '{cls_name}' in {_CONFIG_MODELS_RELPATH}"
        )
        return None
    is_dc = any(_is_dataclass_decorator(dec) for dec in cls_node.decorator_list)
    if require_dataclass and not is_dc:
        violations.append(
            f"[SelfCheckConfigSchema] Class '{cls_name}' in {_CONFIG_MODELS_RELPATH} is not decorated with @dataclass"
        )
        return None

    active = visiting if visiting is not None else set()
    if cls_name in active:
        violations.append(
            f"[SelfCheckConfigSchema] Cyclic inheritance involving '{cls_name}' in {_CONFIG_MODELS_RELPATH}"
        )
        return None
    active.add(cls_name)
    try:
        fields_set: set[str] = set()
        field_types: Dict[str, Optional[str]] = {}
        # Traverse bases right-to-left so earlier bases win in field_types (matching Python MRO).
        for base in reversed(cls_node.bases):
            if isinstance(base, ast.Name) and base.id == "object":
                continue
            if isinstance(base, ast.Name) and base.id in classes_by_name:
                base_res = _extract_dataclass_fields_ast(
                    base.id,
                    classes_by_name,
                    duplicate_classes,
                    violations,
                    visiting=active,
                    require_dataclass=False,
                )
                if base_res is None:
                    return None
                base_fields, base_types = base_res
                fields_set.update(base_fields)
                field_types.update(base_types)
                continue
            violations.append(
                f"[SelfCheckConfigSchema] Class '{cls_name}' in {_CONFIG_MODELS_RELPATH} inherits from "
                f"external base '{ast.unparse(base)}'; cannot verify schema parity via local AST"
            )
            return None

        if is_dc:
            for stmt in cls_node.body:
                if not isinstance(stmt, ast.AnnAssign) or not isinstance(stmt.target, ast.Name):
                    continue
                if _is_non_dataclass_field_annotation(stmt.annotation):
                    continue
                fname = stmt.target.id
                fields_set.add(fname)
                field_types[fname] = _extract_annotation_class_name(stmt.annotation)
        return fields_set, field_types
    finally:
        active.discard(cls_name)


def _check_config_schema_parity(root: Path, violations: List[str]) -> None:
    schema_path = root / CONFIG_SCHEMA_RELPATH
    if not schema_path.is_file():
        violations.append(f"[SelfCheckConfigSchema] Missing {CONFIG_SCHEMA_RELPATH}")
        return
    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        violations.append(f"[SelfCheckConfigSchema] Failed parsing {CONFIG_SCHEMA_RELPATH}: {exc}")
        return
    if not isinstance(schema, dict) or not isinstance(schema.get("properties"), dict):
        violations.append(f"[SelfCheckConfigSchema] {CONFIG_SCHEMA_RELPATH} must define object 'properties'")
        return

    loaded_models = _load_local_config_model_classes(root, violations)
    if loaded_models is None:
        return
    classes_by_name, duplicate_classes = loaded_models

    top_props = schema["properties"]
    proj_res = _extract_dataclass_fields_ast("ProjectConfig", classes_by_name, duplicate_classes, violations)
    proj_field_types: Dict[str, Optional[str]] = {}
    expected_top: set[str] = set()
    if proj_res is not None:
        proj_fields, proj_field_types = proj_res
        expected_top = {name for name in proj_fields if name != "config_path"}
        actual_top = set(top_props.keys())
        if expected_top != actual_top:
            missing = sorted(expected_top - actual_top)
            extra = sorted(actual_top - expected_top)
            violations.append(
                f"[SelfCheckConfigSchema] {CONFIG_SCHEMA_RELPATH} top-level properties mismatch "
                f"{_CONFIG_MODELS_RELPATH}::ProjectConfig (missing={missing}, extra={extra})"
            )

    sections_to_check: List[Tuple[str, str]] = list(_SECTION_DATACLASSES)
    seen_sections = {sec for sec, _ in sections_to_check}
    for field_name, ann_cls_name in sorted(proj_field_types.items()):
        if field_name == "config_path" or field_name in seen_sections or not ann_cls_name:
            continue
        if ann_cls_name in classes_by_name:
            sections_to_check.append((field_name, ann_cls_name))
            seen_sections.add(field_name)

    if proj_res is not None:
        for sec_name, sec_schema in sorted(top_props.items()):
            if (
                sec_name in expected_top
                and sec_name not in seen_sections
                and isinstance(sec_schema, dict)
                and isinstance(sec_schema.get("properties"), dict)
            ):
                violations.append(
                    f"[SelfCheckConfigSchema] {CONFIG_SCHEMA_RELPATH} section '{sec_name}' defines object "
                    f"'properties' but ProjectConfig.{sec_name} does not resolve to a local dataclass in "
                    f"{_CONFIG_MODELS_RELPATH}"
                )

    for section_name, section_cls_name in sections_to_check:
        sec_schema = top_props.get(section_name)
        if not isinstance(sec_schema, dict) or not isinstance(sec_schema.get("properties"), dict):
            violations.append(
                f"[SelfCheckConfigSchema] {CONFIG_SCHEMA_RELPATH} missing object properties for '{section_name}'"
            )
            continue
        sec_res = _extract_dataclass_fields_ast(
            section_cls_name, classes_by_name, duplicate_classes, violations
        )
        if sec_res is None:
            continue
        sec_fields, _ = sec_res
        expected_keys = {name for name in sec_fields if name != "extra"}
        actual_keys = set(sec_schema["properties"].keys())
        if expected_keys != actual_keys:
            missing = sorted(expected_keys - actual_keys)
            extra = sorted(actual_keys - expected_keys)
            violations.append(
                f"[SelfCheckConfigSchema] {CONFIG_SCHEMA_RELPATH} section '{section_name}' properties mismatch "
                f"{section_cls_name} (missing={missing}, extra={extra})"
            )

    config_files: List[Path] = []
    repo_cfg = root / ".agents" / "rule0.json"
    if repo_cfg.is_file():
        config_files.append(repo_cfg)
    examples_dir = root / "examples"
    if examples_dir.is_dir():
        config_files.extend(sorted(examples_dir.glob("*/rule0.json")))

    for cfg_path in config_files:
        rel = cfg_path.relative_to(root).as_posix()
        try:
            instance = json.loads(cfg_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            violations.append(f"[SelfCheckConfigSchema] Failed parsing {rel}: {exc}")
            continue
        _validate_against_schema(instance, schema, "$", rel, violations)


def _extract_workflow_body(text: str) -> Optional[str]:
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        if line.startswith("name:"):
            return "\n".join(lines[idx:]).rstrip() + "\n"
    return None


def _check_run_block_input_interpolation(root: Path, violations: List[str]) -> None:
    wf_paths: List[Path] = []
    for root_action_name in ("action.yml", "action.yaml"):
        action_path = root / root_action_name
        if action_path.is_file():
            wf_paths.append(action_path)
    for rel_dir in (".github/workflows", "enforcement/github-actions"):
        wf_dir = root / rel_dir
        if wf_dir.is_dir():
            wf_paths.extend(sorted(wf_dir.glob("*.yml")))
            wf_paths.extend(sorted(wf_dir.glob("*.yaml")))

    for wf_path in wf_paths:
        rel = wf_path.relative_to(root).as_posix()
        try:
            text = wf_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            violations.append(f"[SelfCheckCIWorkflow] Failed reading {rel}: {exc}")
            continue

        in_run_block = False
        run_indent = 0
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.lstrip(" ")
            indent = len(line) - len(stripped)
            if in_run_block:
                if stripped and not stripped.startswith("#") and indent <= run_indent:
                    in_run_block = False
                elif _UNSAFE_RUN_EXPR_RE.search(line):
                    violations.append(
                        f"[SelfCheckCIWorkflow] {rel}:{lineno} interpolates '${{{{ inputs.*/github.*/secrets.* }}}}' directly "
                        "inside a 'run:' block (pass via step 'env:' instead)"
                    )
                    continue
            run_match = re.match(r"^(-\s+)?run:\s*(.*)$", stripped)
            if run_match:
                key_indent = indent + len(run_match.group(1) or "")
                rhs = run_match.group(2).strip()
                in_run_block = True
                run_indent = key_indent
                if not re.match(r"^[|>][+-]?\d*(?:\s+#.*)?$", rhs) and _UNSAFE_RUN_EXPR_RE.search(rhs):
                    violations.append(
                        f"[SelfCheckCIWorkflow] {rel}:{lineno} interpolates '${{{{ inputs.*/github.*/secrets.* }}}}' directly "
                        "inside a 'run:' command (pass via step 'env:' instead)"
                    )


def _check_ci_workflow_hygiene_and_parity(root: Path, violations: List[str]) -> None:
    hosted_path = root / HOSTED_CI_WORKFLOW_RELPATH
    tmpl_path = root / TEMPLATE_CI_WORKFLOW_RELPATH
    if not hosted_path.is_file():
        violations.append(f"[SelfCheckCIWorkflow] Missing {HOSTED_CI_WORKFLOW_RELPATH}")
    if not tmpl_path.is_file():
        violations.append(f"[SelfCheckCIWorkflow] Missing {TEMPLATE_CI_WORKFLOW_RELPATH}")
    if hosted_path.is_file() and tmpl_path.is_file():
        try:
            hosted_text = hosted_path.read_text(encoding="utf-8")
            tmpl_text = tmpl_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            violations.append(f"[SelfCheckCIWorkflow] Failed reading CI workflow files: {exc}")
        else:
            hosted_body = _extract_workflow_body(hosted_text)
            tmpl_body = _extract_workflow_body(tmpl_text)
            if hosted_body is None:
                violations.append(f"[SelfCheckCIWorkflow] {HOSTED_CI_WORKFLOW_RELPATH} is missing top-level 'name:'")
            elif tmpl_body is None:
                violations.append(f"[SelfCheckCIWorkflow] {TEMPLATE_CI_WORKFLOW_RELPATH} is missing top-level 'name:'")
            elif hosted_body != tmpl_body:
                violations.append(
                    f"[SelfCheckCIWorkflow] {HOSTED_CI_WORKFLOW_RELPATH} and {TEMPLATE_CI_WORKFLOW_RELPATH} "
                    "have drifted (bodies from 'name:' onward must match identically)"
                )
    _check_run_block_input_interpolation(root, violations)


def _check_domain_probes_present(root: Path, violations: List[str]) -> None:
    probes_path = root / DOMAIN_PROBES_RELPATH
    if not probes_path.is_file():
        violations.append(f"[SelfCheckDomainProbes] Missing {DOMAIN_PROBES_RELPATH}")
        return
    try:
        content = probes_path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError) as exc:
        violations.append(f"[SelfCheckDomainProbes] Failed reading {DOMAIN_PROBES_RELPATH}: {exc}")
        return
    if not content:
        violations.append(f"[SelfCheckDomainProbes] {DOMAIN_PROBES_RELPATH} must not be empty")


_ParsedRule0Mod = Tuple[Path, Optional[str], Optional[ast.Module], Optional[Exception]]


def _load_rule0_py_modules(root: Path) -> List[_ParsedRule0Mod]:
    rule0_dir = root / "rule0"
    if not rule0_dir.is_dir():
        return []
    loaded: List[_ParsedRule0Mod] = []
    for py_file in sorted(rule0_dir.glob("*.py")):
        try:
            source = py_file.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=py_file.name)
            loaded.append((py_file, source, tree, None))
        except (OSError, UnicodeDecodeError, SyntaxError) as exc:
            loaded.append((py_file, None, None, exc))
    return loaded


def _check_pyproject_cli_scripts(
    root: Path,
    violations: List[str],
    parsed_mods: Optional[List[_ParsedRule0Mod]] = None,
) -> None:
    pyproject_path = root / PYPROJECT_RELPATH
    rule0_dir = root / "rule0"
    if not pyproject_path.is_file() or not rule0_dir.is_dir():
        return
    try:
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        violations.append(f"[SelfCheckCLIScripts] Failed parsing {PYPROJECT_RELPATH}: {exc}")
        return
    project = data.get("project")
    scripts = project.get("scripts") if isinstance(project, dict) else None
    declared_targets = (
        {str(v).strip() for v in scripts.values() if isinstance(v, str)}
        if isinstance(scripts, dict)
        else set()
    )
    mods = parsed_mods if parsed_mods is not None else _load_rule0_py_modules(root)
    for py_file, _source, tree, err in mods:
        if py_file.name == "__init__.py" or py_file.name.startswith("_"):
            continue
        if err is not None or tree is None:
            violations.append(f"[SelfCheckCLIScripts] Failed parsing rule0/{py_file.name}: {err}")
            continue
        has_main = any(isinstance(node, ast.FunctionDef) and node.name == "main" for node in tree.body)
        if not has_main:
            continue
        expected_target = f"rule0.{py_file.stem}:main"
        if expected_target not in declared_targets:
            violations.append(
                f"[SelfCheckCLIScripts] CLI module `rule0/{py_file.name}` defines `main()` but "
                f"'{expected_target}' is missing from {PYPROJECT_RELPATH} [project.scripts]"
            )


def _check_cli_script_sys_path_bootstrap(
    root: Path,
    violations: List[str],
    parsed_mods: Optional[List[_ParsedRule0Mod]] = None,
) -> None:
    rule0_dir = root / "rule0"
    if not rule0_dir.is_dir():
        return
    mods = parsed_mods if parsed_mods is not None else _load_rule0_py_modules(root)
    for py_file, source, tree, err in mods:
        if py_file.name == "__init__.py" or py_file.name.startswith("_"):
            continue
        if err is not None or tree is None or source is None:
            violations.append(f"[SelfCheckCLIBootstrap] Failed parsing rule0/{py_file.name}: {err}")
            continue
        has_main = any(isinstance(node, ast.FunctionDef) and node.name == "main" for node in tree.body)
        if not has_main:
            continue
        if (
            "if __package__ in (None," not in source
            or "_THIS_DIR" not in source
            or "sys.path[:]" not in source
        ):
            violations.append(
                f"[SelfCheckCLIBootstrap] CLI module `rule0/{py_file.name}` defines `main()` "
                "without `if __package__ in (None, \"\"):` sys.path bootstrap stripping `_THIS_DIR` "
                "(prevents `rule0/` modules like `queue.py` from shadowing stdlib)"
            )


DEFAULT_BRANCH_FALLBACK_MARKER = "rule0-default-branch-fallback"


def _check_cli_uses_argparse(
    root: Path,
    violations: List[str],
    parsed_mods: Optional[List[_ParsedRule0Mod]] = None,
) -> None:
    rule0_dir = root / "rule0"
    if not rule0_dir.is_dir():
        return
    mods = parsed_mods if parsed_mods is not None else _load_rule0_py_modules(root)
    for py_file, _source, tree, err in mods:
        if py_file.name == "__init__.py" or py_file.name.startswith("_"):
            continue
        if err is not None or tree is None:
            violations.append(f"[SelfCheckCLIHelp] Failed parsing rule0/{py_file.name}: {err}")
            continue
        has_main = any(isinstance(node, ast.FunctionDef) and node.name == "main" for node in tree.body)
        if not has_main:
            continue
        imports_argparse = any(
            (isinstance(node, ast.Import) and any(a.name == "argparse" for a in node.names))
            or (isinstance(node, ast.ImportFrom) and node.module == "argparse")
            for node in ast.walk(tree)
        )
        builds_parser = any(
            isinstance(node, ast.Call)
            and (
                (isinstance(node.func, ast.Name) and node.func.id == "ArgumentParser")
                or (isinstance(node.func, ast.Attribute) and node.func.attr == "ArgumentParser")
            )
            for node in ast.walk(tree)
        )
        has_build_parser = any(
            isinstance(node, ast.FunctionDef) and node.name == "build_parser" for node in tree.body
        )
        if not (imports_argparse and builds_parser and has_build_parser):
            violations.append(
                f"[SelfCheckCLIHelp] CLI module `rule0/{py_file.name}` defines `main()` without "
                "top-level `build_parser()` using argparse ArgumentParser (--help & parser-seam testing required)"
            )


def _check_mocked_cli_seam_tests(
    root: Path,
    violations: List[str],
    parsed_mods: Optional[List[_ParsedRule0Mod]] = None,
) -> None:
    rule0_dir = root / "rule0"
    tests_dir = root / "tests"
    if not rule0_dir.is_dir() or not tests_dir.is_dir():
        return
    mods = parsed_mods if parsed_mods is not None else _load_rule0_py_modules(root)
    cli_filenames: set[str] = set()
    for py_file, _source, tree, err in mods:
        if py_file.name == "__init__.py" or py_file.name.startswith("_") or err is not None or tree is None:
            continue
        if any(isinstance(node, ast.FunctionDef) and node.name == "main" for node in tree.body):
            cli_filenames.add(py_file.name)
    if not cli_filenames:
        return

    mock_markers = ("runner=", "CommandRunner", "fake_runner")
    for test_file in sorted(tests_dir.glob("test_*.py")):
        rel = test_file.relative_to(root).as_posix()
        try:
            source = test_file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        has_mock_runner = any(m in source for m in mock_markers) or bool(
            re.search(r"patch\([^)]*subprocess", source)
        )
        if not has_mock_runner:
            continue
        try:
            tree = ast.parse(source, filename=rel)
        except SyntaxError:
            continue
        refs_cli_script = any(
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and node.value in cli_filenames
            for node in ast.walk(tree)
        )
        if refs_cli_script and "build_parser" not in source and "subprocess.run" not in source:
            violations.append(
                f"[SelfCheckCLISeamTest] {rel} mocks a runner invoking a first-party CLI script "
                "without validating generated argv against `build_parser()` (or running a real subprocess)"
            )


def _collect_docstring_node_ids(tree: ast.AST) -> set:
    ids: set = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            body = getattr(node, "body", None)
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                ids.add(id(body[0].value))
    return ids


def _check_no_hardcoded_origin_main(
    root: Path,
    violations: List[str],
    parsed_mods: Optional[List[_ParsedRule0Mod]] = None,
) -> None:
    rule0_dir = root / "rule0"
    if not rule0_dir.is_dir():
        return
    mods = parsed_mods if parsed_mods is not None else _load_rule0_py_modules(root)
    for py_file, source, tree, err in mods:
        if err is not None or tree is None or source is None:
            violations.append(f"[SelfCheckDefaultBranch] Failed parsing rule0/{py_file.name}: {err}")
            continue
        if "origin/main" not in source:
            continue
        lines = source.splitlines()
        docstring_ids = _collect_docstring_node_ids(tree)
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Constant) and isinstance(node.value, str)):
                continue
            if id(node) in docstring_ids:
                continue
            if "origin/main" not in node.value:
                continue
            lineno = getattr(node, "lineno", 1)
            end_lineno = getattr(node, "end_lineno", lineno)
            win_start = max(0, lineno - 16)
            win_end = min(len(lines), end_lineno + 15)
            window_text = "\n".join(lines[win_start:win_end])
            line_text = lines[lineno - 1] if 0 <= lineno - 1 < len(lines) else ""
            if "origin/master" in window_text or DEFAULT_BRANCH_FALLBACK_MARKER in line_text:
                continue
            violations.append(
                f"[SelfCheckDefaultBranch] rule0/{py_file.name}:L{lineno} hardcodes 'origin/main' "
                "without a default-branch fallback chain (origin/HEAD -> origin/main -> origin/master)"
            )


CONSUMER_SCRIPT_CONFIG_FIELDS: frozenset[Tuple[str, str]] = frozenset(
    {
        ("LedgerConfig", "mlflow_uri_env_var"),
        ("LedgerConfig", "provenance_watch_paths"),
        ("LedgerConfig", "env_world_watch_paths"),
    }
)
WORKTREE_LOCAL_GITDIR_MARKER = "rule0-worktree-local-gitdir"
_GIT_DIR_FLAG_RE = re.compile(r"(?:^|\s)--git-dir(?:\s|=|$)")
_CONFIG_SECTION_CLASSES: Tuple[str, ...] = (
    "Rule0Config",
    "QueueConfig",
    "TrainConfig",
    "WorktreeConfig",
    "TestAuditConfig",
)


_CONFIG_MODEL_FILENAMES: frozenset[str] = frozenset({"config.py", "_config_models.py"})
_CANONICAL_GIT_DIFF_EXEMPT_MARKER = "rule0-canonical-diff-ok"
_WORKFLOW_STANDALONE_PYTHON_RE = re.compile(r"python-version:\s*\$\{\{\s*inputs\.python_version\s*\}\}")
_WORKFLOW_UNSAFE_DIR_FALLBACK_RE = re.compile(r"\$\{(?:RULE0_DIR|POWERUSER_DIR|SDID_DIR)-[^:}]+\}")


def _check_config_fields_consumed(
    root: Path,
    violations: List[str],
    parsed_mods: Optional[List[_ParsedRule0Mod]] = None,
) -> None:
    rule0_dir = root / "rule0"
    cfg_path = rule0_dir / "config.py"
    if not cfg_path.is_file():
        return
    mods = parsed_mods if parsed_mods is not None else _load_rule0_py_modules(root)
    cfg_trees: List[Tuple[str, ast.Module]] = []
    for py_file, _source, tree, err in mods:
        if py_file.name in _CONFIG_MODEL_FILENAMES:
            if err is not None or tree is None:
                violations.append(f"[SelfCheckUnusedConfigField] Failed parsing rule0/{py_file.name}: {err}")
                return
            cfg_trees.append((py_file.name, tree))
    if not cfg_trees:
        return
    referenced_attrs: set[str] = set()
    parsed_other = False
    for py_file, _source, other_tree, err in mods:
        if py_file.name in _CONFIG_MODEL_FILENAMES:
            continue
        if err is not None or other_tree is None:
            violations.append(f"[SelfCheckUnusedConfigField] Failed parsing rule0/{py_file.name}: {err}")
            continue
        parsed_other = True
        for sub in ast.walk(other_tree):
            if isinstance(sub, ast.Attribute):
                referenced_attrs.add(sub.attr)
    if not parsed_other:
        return

    discovered_fields = 0
    for _mod_name, cfg_tree in cfg_trees:
        for node in cfg_tree.body:
            if not isinstance(node, ast.ClassDef) or node.name not in _CONFIG_SECTION_CLASSES:
                continue
            for stmt in node.body:
                if not isinstance(stmt, ast.AnnAssign) or not isinstance(stmt.target, ast.Name):
                    continue
                fname = stmt.target.id
                if fname.startswith("_") or fname == "extra" or (node.name, fname) in CONSUMER_SCRIPT_CONFIG_FIELDS:
                    continue
                discovered_fields += 1
                if fname not in referenced_attrs:
                    violations.append(
                        f"[SelfCheckUnusedConfigField] {node.name}.{fname} is never accessed as an AST attribute in "
                        "rule0/*.py outside config models (wire it, remove it, or document it in CONSUMER_SCRIPT_CONFIG_FIELDS)"
                    )
    if discovered_fields == 0:
        violations.append(
            "[SelfCheckUnusedConfigField] Discovered 0 config fields across "
            f"{sorted(_CONFIG_MODEL_FILENAMES)} — update _CONFIG_MODEL_FILENAMES to match config dataclass definitions"
        )


def _check_canonical_git_diff(
    root: Path,
    violations: List[str],
    parsed_mods: Optional[List[_ParsedRule0Mod]] = None,
) -> None:
    """Enforce that every `git diff` invocation in `rule0/` routes through `build_canonical_git_diff_cmd`."""
    rule0_dir = root / "rule0"
    if not rule0_dir.is_dir():
        return
    mods = parsed_mods if parsed_mods is not None else _load_rule0_py_modules(root)
    for py_file, source, tree, err in mods:
        if py_file.name == "config.py":
            continue
        if err is not None or tree is None or source is None:
            continue
        if '"diff"' not in source and "'diff'" not in source:
            continue
        lines = source.splitlines()
        for node in ast.walk(tree):
            if not isinstance(node, (ast.List, ast.Tuple)):
                continue
            const_strs = [
                elt.value
                for elt in node.elts
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
            ]
            if not const_strs or const_strs[0] != "git" or "diff" not in const_strs:
                continue
            if (
                "core.quotepath=false" in const_strs
                and "diff.noprefix=false" in const_strs
                and "diff.mnemonicPrefix=false" in const_strs
                and "--no-ext-diff" in const_strs
            ):
                continue
            lineno = getattr(node, "lineno", 1)
            end_lineno = getattr(node, "end_lineno", lineno)
            span_lines = lines[max(0, lineno - 1) : min(len(lines), end_lineno)]
            if any(_CANONICAL_GIT_DIFF_EXEMPT_MARKER in ln for ln in span_lines):
                continue
            violations.append(
                f"[SelfCheckCanonicalGitDiff] rule0/{py_file.name}:L{lineno} builds raw `git diff` argv without "
                "canonical prefix/ext-diff pinning (use `build_canonical_git_diff_cmd` from `rule0.config`)"
            )


def _check_workflow_standalone_safety(root: Path, violations: List[str]) -> None:
    """Ensure reusable workflow templates under enforcement/github-actions/ remain safe in standalone trigger mode."""
    wf_dir = root / "enforcement" / "github-actions"
    if not wf_dir.is_dir():
        return
    for wf_path in sorted(wf_dir.glob("*.yml")):
        rel = wf_path.relative_to(root).as_posix()
        try:
            lines = wf_path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError) as exc:
            violations.append(f"[SelfCheckWorkflowStandalone] Failed reading {rel}: {exc}")
            continue
        for lineno, line in enumerate(lines, start=1):
            if _WORKFLOW_STANDALONE_PYTHON_RE.search(line):
                violations.append(
                    f"[SelfCheckWorkflowStandalone] {rel}:L{lineno} uses bare `${{{{ inputs.python_version }}}}` "
                    "without fallback (use `${{ inputs.python_version || '3.12' }}` for standalone triggers)"
                )
            m_dir = _WORKFLOW_UNSAFE_DIR_FALLBACK_RE.search(line)
            if m_dir:
                violations.append(
                    f"[SelfCheckWorkflowStandalone] {rel}:L{lineno} uses `{m_dir.group(0)}` which evaluates to "
                    "empty string on standalone triggers (use `*_DIR_IS_SET: ${{ inputs.*_path != null }}` instead)"
                )


def _check_no_unannotated_git_dir(
    root: Path,
    violations: List[str],
    parsed_mods: Optional[List[_ParsedRule0Mod]] = None,
) -> None:
    rule0_dir = root / "rule0"
    if not rule0_dir.is_dir():
        return
    mods = parsed_mods if parsed_mods is not None else _load_rule0_py_modules(root)
    for py_file, source, tree, err in mods:
        if py_file.name == "_guard_hooks.py":
            continue
        if err is not None or tree is None or source is None:
            violations.append(f"[SelfCheckGitCommonDir] Failed parsing rule0/{py_file.name}: {err}")
            continue
        if "--git-dir" not in source:
            continue
        lines = source.splitlines()
        docstring_ids = _collect_docstring_node_ids(tree)
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Constant) and isinstance(node.value, str)):
                continue
            if id(node) in docstring_ids:
                continue
            if not _GIT_DIR_FLAG_RE.search(node.value):
                continue
            lineno = getattr(node, "lineno", 1)
            end_lineno = getattr(node, "end_lineno", lineno)
            span_lines = lines[max(0, lineno - 1) : min(len(lines), end_lineno)]
            if any(WORKTREE_LOCAL_GITDIR_MARKER in ln for ln in span_lines):
                continue
            violations.append(
                f"[SelfCheckGitCommonDir] rule0/{py_file.name}:L{lineno} uses '--git-dir' instead of "
                f"'--git-common-dir' (use '--git-common-dir' for shared repo state across worktrees, or "
                f"annotate intentional worktree-local state with '# {WORKTREE_LOCAL_GITDIR_MARKER}')"
            )


def _check_spec_graph_schemas(root: Path, violations: List[str]) -> None:
    pairs = (
        ("spec/spec_graph.json", "spec/schemas/spec_graph.schema.json"),
        ("spec/architecture/system_graph.json", "spec/schemas/system_graph.schema.json"),
    )
    for instance_rel, schema_rel in pairs:
        inst_path = root / instance_rel
        schema_path = root / schema_rel
        if not inst_path.is_file() or not schema_path.is_file():
            continue
        try:
            instance = json.loads(inst_path.read_text(encoding="utf-8"))
            schema = json.loads(schema_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            violations.append(f"[SelfCheckSpecSchema] Failed parsing {instance_rel} or {schema_rel}: {exc}")
            continue
        if isinstance(schema, dict):
            _validate_against_schema(instance, schema, "$", instance_rel, violations)


def _extract_ast_constant_mapping(py_path: Path, var_name: str) -> Any:
    """Safely extract a module-level literal assignment (`ast.literal_eval`) without importing."""
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
    for node in tree.body:
        target_names: List[str] = []
        val_node: Optional[ast.AST] = None
        if isinstance(node, ast.Assign):
            target_names = [t.id for t in node.targets if isinstance(t, ast.Name)]
            val_node = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            target_names = [node.target.id]
            val_node = node.value
        if var_name in target_names and val_node is not None:
            return ast.literal_eval(val_node)
    return None


def _check_starter_core_guards_parity(root: Path, violations: List[str]) -> None:
    """Ensure `_CORE_DEFAULT_ON_GUARDS` are never disabled by `rule0 init` or `examples/*/rule0.json`."""
    adv_path = root / "rule0" / "_guard_advise.py"
    cli_path = root / "rule0" / "cli.py"
    if not adv_path.is_file() or not cli_path.is_file():
        return
    core_guards_val = _extract_ast_constant_mapping(adv_path, "_CORE_DEFAULT_ON_GUARDS")
    core_guards = set(core_guards_val or ())
    if not core_guards:
        violations.append("[SelfCheckStarterGuardParity] Could not extract `_CORE_DEFAULT_ON_GUARDS` from rule0/_guard_advise.py")
        return

    cli_tree = ast.parse(cli_path.read_text(encoding="utf-8"), filename="rule0/cli.py")
    for fn in cli_tree.body:
        if isinstance(fn, ast.FunctionDef) and fn.name == "_build_starter_config_dict":
            for node in ast.walk(fn):
                if isinstance(node, ast.Dict):
                    for k, v in zip(node.keys, node.values, strict=True):
                        if (
                            isinstance(k, ast.Constant)
                            and k.value in core_guards
                            and isinstance(v, ast.Constant)
                            and v.value is False
                        ):
                            violations.append(
                                f"[SelfCheckStarterGuardParity] `rule0/cli.py:_build_starter_config_dict` disables core guard `{k.value}`"
                            )

    for ex_cfg in sorted((root / "examples").glob("*/rule0.json")):
        try:
            doc = json.loads(ex_cfg.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            violations.append(f"[SelfCheckStarterGuardParity] Failed parsing {ex_cfg.relative_to(root).as_posix()}: {exc}")
            continue
        r0_sec = doc.get("rule0") or {}
        if isinstance(r0_sec, dict):
            for guard_key in sorted(core_guards):
                if r0_sec.get(guard_key) is False:
                    violations.append(
                        f"[SelfCheckStarterGuardParity] {ex_cfg.relative_to(root).as_posix()} disables core guard `{guard_key}`"
                    )


def _check_advise_level_assets_parity(root: Path, violations: List[str]) -> None:
    """Ensure any skill/standard referenced at Level <= L in `_guard_advise.py` exists in `LEVEL_ASSETS[L]`."""
    cli_path = root / "rule0" / "cli.py"
    adv_path = root / "rule0" / "_guard_advise.py"
    if not cli_path.is_file() or not adv_path.is_file():
        return
    level_assets = _extract_ast_constant_mapping(cli_path, "LEVEL_ASSETS")
    if not isinstance(level_assets, dict):
        violations.append("[SelfCheckLevelAssets] Could not extract `LEVEL_ASSETS` from rule0/cli.py")
        return
    try:
        tree = ast.parse(adv_path.read_text(encoding="utf-8"), filename=str(adv_path))
    except (OSError, UnicodeDecodeError, SyntaxError):
        return
    skill_ref_re = re.compile(r"skills/([a-z0-9-]+)/SKILL\.md")
    for node in ast.walk(tree):
        if not isinstance(node, ast.Dict):
            continue
        kv: Dict[str, Any] = {}
        for k, v in zip(node.keys, node.values, strict=True):
            if isinstance(k, ast.Constant) and isinstance(k.value, str) and isinstance(v, ast.Constant):
                kv[k.value] = v.value
        lvl = kv.get("level")
        if isinstance(lvl, int) and lvl in level_assets:
            allowed_skills = set((level_assets[lvl] or {}).get("skills", ()))
            for field_name in ("reason", "suggestion"):
                txt = kv.get(field_name)
                if isinstance(txt, str):
                    for m in skill_ref_re.finditer(txt):
                        sk = m.group(1)
                        if sk not in allowed_skills:
                            violations.append(
                                f"[SelfCheckLevelAssets] `_guard_advise.py` references `skills/{sk}/SKILL.md` "
                                f"at level {lvl}, but `LEVEL_ASSETS[{lvl}]['skills']` omits {sk!r}"
                            )


def _check_no_stale_extracted_cli_refs(root: Path, violations: List[str]) -> None:
    """Catch stale extracted CLI invocations and broken relative Markdown links in shipped docs."""
    sdid_re = re.compile(r"`rule0\s+(spec|ledger|split-audit)\b[^`]*`")
    poweruser_re = re.compile(
        r"`(?:(?:python3?\s+\S*rule0/(?:cli\.py|queue\.py|train\.py|worktree\.py|bootstrap\.py)\s*)|rule0\s+)"
        r"(queue|train|worktree|bootstrap|quota-audit)\b[^`]*`"
    )
    rel_link_re = re.compile(r"\[[^\]]+\]\((?!https?://|mailto:|#|sidecar://)([^)]+)\)")
    for subdir in ("skills", "standards", "adapters"):
        base = root / subdir
        if not base.is_dir():
            continue
        for md in sorted(base.rglob("*.md")):
            try:
                lines = md.read_text(encoding="utf-8").splitlines()
            except (OSError, UnicodeDecodeError):
                continue
            rel = md.relative_to(root).as_posix()
            in_fence = False
            for lineno, line in enumerate(lines, start=1):
                stripped = line.strip()
                if stripped.startswith(("```", "~~~")):
                    in_fence = not in_fence
                low = line.lower()
                if "sdid" not in low and "moved" not in low and "replaced" not in low:
                    m_sdid = sdid_re.search(line)
                    if m_sdid:
                        violations.append(
                            f"[SelfCheckStaleCli] {rel}:L{lineno} references removed `{m_sdid.group(0)}` (use `sdid {m_sdid.group(1)}`)"
                        )
                if "poweruser" not in low and "moved" not in low and "replaced" not in low and "legacy" not in low:
                    m_pu = poweruser_re.search(line)
                    if m_pu:
                        violations.append(
                            f"[SelfCheckStaleCli] {rel}:L{lineno} references removed `{m_pu.group(0)}` (use `poweruser {m_pu.group(1)}`)"
                        )
                if not in_fence:
                    for lm in rel_link_re.finditer(line):
                        target = lm.group(1).split("#", 1)[0].strip()
                        if not target or target.startswith(("<", "$")):
                            continue
                        resolved = (md.parent / target).resolve()
                        if not resolved.exists():
                            violations.append(
                                f"[SelfCheckBrokenLink] {rel}:L{lineno} broken relative link `{target}`"
                            )


_COMPANION_POWERUSER_PARSERS: Dict[str, str] = {
    "worktree": "poweruser.worktree",
    "quota-audit": "poweruser.quota_audit",
    "bootstrap": "poweruser.bootstrap",
    "queue": "poweruser.queue",
    "train": "poweruser.train",
}
_INLINE_POWERUSER_CMD_RE = re.compile(r"`(poweruser\s+[a-z0-9_-]+(?:\s+[^`]+)?)`")
_FENCED_POWERUSER_CMD_RE = re.compile(r"^\s*(poweruser\s+[a-z0-9_-]+(?:\s+.+)?)$")
_SLASH_SUBCMD_RE = re.compile(r"^[a-z0-9_-]+(?:/[a-z0-9_-]+)+$")


def _extract_subparser_choices(parser: Any) -> Optional[set[str]]:
    for action in getattr(parser, "_actions", ()):
        choices = getattr(action, "choices", None)
        if (
            isinstance(choices, dict)
            and choices
            and all(callable(getattr(val, "parse_args", None)) for val in choices.values())
        ):
            return set(choices.keys())
    return None


def _check_companion_cli_invocations(root: Path, violations: List[str]) -> None:
    """Validate concrete `poweruser <subcommand> ...` invocations in shipped skills/standards/adapters (`#341`)."""
    parser_cache: Dict[str, Any] = {}

    def _get_parser(subcmd: str) -> Any:
        if subcmd in parser_cache:
            return parser_cache[subcmd]
        mod_path = _COMPANION_POWERUSER_PARSERS.get(subcmd)
        if not mod_path:
            parser_cache[subcmd] = None
            return None
        try:
            mod = importlib.import_module(mod_path)
            builder = getattr(mod, "build_parser", None)
            parser = builder() if callable(builder) else None
        except (ImportError, AttributeError):
            parser = None
        parser_cache[subcmd] = parser
        return parser

    def _validate_cmd(rel: str, lineno: int, raw_cmd: str) -> None:
        # Skip prose templates containing placeholders, optional brackets, or slash-delimited lists.
        if any(tok in raw_cmd for tok in ("<", ">", "[", "]", "...", "$", "|", "&&", "||", ";")):
            return
        try:
            tokens = shlex.split(raw_cmd)
        except ValueError:
            return
        if len(tokens) < 2 or tokens[0] != "poweruser":
            return
        subcmd = tokens[1]
        args = tokens[2:]
        if "/" in subcmd or any(a == "/" for a in args):
            return
        # Static fail-closed contract (active even when companion `rule0-poweruser` is not installed).
        if subcmd == "worktree" and ("--repo-root" in args or "audit" in args):
            violations.append(
                f"[SelfCheckCompanionCli] {rel}:L{lineno} invalid `poweruser worktree` invocation `{raw_cmd}` "
                "(use `poweruser worktree --primary-repo .`; dry-run audit is the default without `audit`)"
            )
            return
        parser = _get_parser(subcmd)
        if parser is None:
            return
        subparser_choices = _extract_subparser_choices(parser)
        if args and subparser_choices and _SLASH_SUBCMD_RE.fullmatch(args[0]):
            parts = args[0].split("/")
            invalid_parts = [p for p in parts if p not in subparser_choices]
            if invalid_parts:
                violations.append(
                    f"[SelfCheckCompanionCli] {rel}:L{lineno} `{raw_cmd}` references unknown "
                    f"`poweruser {subcmd}` subcommand(s) {invalid_parts}"
                )
                return
            if len(args) == 1:
                return
            arg_variants = [[part, *args[1:]] for part in parts]
        else:
            arg_variants = [args]
        for variant in arg_variants:
            err_buf = io.StringIO()
            try:
                with redirect_stderr(err_buf):
                    parser.parse_args(variant)
            except SystemExit as exc:
                if exc.code not in (0, None):
                    detail = (err_buf.getvalue().strip().splitlines() or [f"exit {exc.code}"])[-1]
                    violations.append(
                        f"[SelfCheckCompanionCli] {rel}:L{lineno} `{raw_cmd}` failed `poweruser {subcmd}` parser: {detail}"
                    )
                    return

    for subdir in ("skills", "standards", "adapters"):
        base = root / subdir
        if not base.is_dir():
            continue
        for md in sorted(base.rglob("*.md")):
            try:
                lines = md.read_text(encoding="utf-8").splitlines()
            except (OSError, UnicodeDecodeError):
                continue
            rel = md.relative_to(root).as_posix()
            in_shell_fence = False
            in_any_fence = False
            for lineno, line in enumerate(lines, start=1):
                stripped = line.strip()
                if stripped.startswith(("```", "~~~")):
                    if not in_any_fence:
                        in_any_fence = True
                        lang = stripped.lstrip("`~").strip().lower()
                        in_shell_fence = lang in ("bash", "sh", "shell", "zsh")
                    else:
                        in_any_fence = False
                        in_shell_fence = False
                    continue
                if in_shell_fence:
                    m_f = _FENCED_POWERUSER_CMD_RE.match(line)
                    if m_f:
                        _validate_cmd(rel, lineno, m_f.group(1).strip())
                else:
                    for m_i in _INLINE_POWERUSER_CMD_RE.finditer(line):
                        _validate_cmd(rel, lineno, m_i.group(1).strip())


def _check_readme_upgrade_anchor(root: Path, version_str: str, violations: List[str]) -> None:
    """Verify README.md's dotless `#upgrading-to-vXYZ` anchor matches the canonical version."""
    readme_path = root / "README.md"
    if not readme_path.is_file():
        return
    try:
        text = readme_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return
    if "## Upgrading to" not in text and "#upgrading-to-v" not in text:
        return
    digits = version_str.replace(".", "")
    expected_anchor = f"#upgrading-to-v{digits}"
    expected_heading = f"## Upgrading to `v{version_str}`"
    if expected_anchor not in text:
        violations.append(f"[SelfCheckReadmeAnchor] README.md is missing upgrade anchor `{expected_anchor}`")
    if expected_heading not in text:
        violations.append(f"[SelfCheckReadmeAnchor] README.md is missing heading `{expected_heading}`")


def audit_repo(repo_root: Path, config: Any) -> List[str]:
    """Run all `rule0` self-enforcement invariants."""
    _ = config
    root = Path(repo_root).resolve()
    violations: List[str] = []

    parsed = _parse_canonical_version(root, violations)
    if parsed is not None:
        version_str, ver_tuple = parsed
        expected_tag = f"v{version_str}"
        _check_package_init_version(root, version_str, violations)
        _check_pyproject_version(root, version_str, violations)
        _check_pyproject_pypi_metadata(root, violations)
        _check_changelog_upgrade_notes(root, version_str, violations)
        _check_doc_version_pins(root, expected_tag, violations)
        _check_readme_pypi_links(root, expected_tag, violations)
        _check_readme_upgrade_anchor(root, version_str, violations)
        _check_repo_wide_version_pins(root, expected_tag, violations)
        _check_git_release_tags(root, expected_tag, ver_tuple, violations)

    parsed_mods = _load_rule0_py_modules(root)
    _check_layout_parity(root, violations)
    _check_config_schema_parity(root, violations)
    _check_spec_graph_schemas(root, violations)
    _check_ci_workflow_hygiene_and_parity(root, violations)
    _check_domain_probes_present(root, violations)
    _check_pyproject_cli_scripts(root, violations, parsed_mods)
    _check_cli_script_sys_path_bootstrap(root, violations, parsed_mods)
    _check_cli_uses_argparse(root, violations, parsed_mods)
    _check_mocked_cli_seam_tests(root, violations, parsed_mods)
    _check_config_fields_consumed(root, violations, parsed_mods)
    _check_canonical_git_diff(root, violations, parsed_mods)
    _check_workflow_standalone_safety(root, violations)
    _check_no_hardcoded_origin_main(root, violations, parsed_mods)
    _check_no_unannotated_git_dir(root, violations, parsed_mods)
    _check_starter_core_guards_parity(root, violations)
    _check_advise_level_assets_parity(root, violations)
    _check_no_stale_extracted_cli_refs(root, violations)
    _check_companion_cli_invocations(root, violations)
    return violations
