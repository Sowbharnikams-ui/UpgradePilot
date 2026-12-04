"""
Repository inspection tool — Phase 4: real read-only inspection.

Inspects a local repository directory and returns structured information
about its project type, dependency manifests, declared dependencies, and
top-level layout.

HARD CONSTRAINTS — this tool MUST remain read-only at all times:
  - Never writes, deletes, or modifies any file.
  - Never installs packages or runs repository code.
  - Never executes shell commands from the repository.
  - Never creates commits, branches, or pull requests.
  - Never modifies dependency declarations.

Supported manifest formats:
  Python  : requirements.txt, pyproject.toml, Pipfile
  Node.js : package.json, package-lock.json
  Java    : pom.xml, build.gradle, build.gradle.kts
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from strands import tool

# ── Constants ─────────────────────────────────────────────────────────────────

# Directories that are never interesting for dependency analysis.
_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        ".env",
        "ENV",
        ".tox",
        ".nox",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        "bower_components",
        ".next",
        ".nuxt",
        "build",
        "dist",
        "out",
        "target",          # Maven/Gradle
        ".gradle",
        ".m2",
        ".idea",
        ".vscode",
        ".DS_Store",
        "coverage",
        "htmlcov",
        ".eggs",
        "*.egg-info",      # matched by name prefix check below
    }
)

# Manifest filenames that signal a project type.
_PYTHON_MANIFESTS: tuple[str, ...] = (
    "requirements.txt",
    "requirements-dev.txt",
    "requirements-test.txt",
    "pyproject.toml",
    "Pipfile",
    "setup.py",
    "setup.cfg",
)
_NODE_MANIFESTS: tuple[str, ...] = (
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
)
_JAVA_MANIFESTS: tuple[str, ...] = (
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
)

# Safety limits to prevent runaway traversal on huge repos.
_MAX_DEPTH: int = 4          # directory recursion depth
_MAX_ENTRIES: int = 200      # total filesystem entries catalogued
_MAX_FILE_READ_BYTES: int = 256 * 1024   # 256 KB per manifest file


# ── Helper: ignore check ──────────────────────────────────────────────────────

def _is_ignored(name: str) -> bool:
    """Return True if a directory/file name should be skipped."""
    if name in _IGNORED_DIRS:
        return True
    if name.endswith(".egg-info"):
        return True
    return False


# ── Manifest parsers ──────────────────────────────────────────────────────────

def _read_safe(path: Path) -> str | None:
    """Read a text file up to _MAX_FILE_READ_BYTES. Returns None on error."""
    try:
        with path.open("rb") as fh:
            raw = fh.read(_MAX_FILE_READ_BYTES)
        return raw.decode("utf-8", errors="replace")
    except Exception:
        return None


def _parse_requirements_txt(path: Path) -> list[str]:
    """Extract package specs from a requirements.txt-style file."""
    content = _read_safe(path)
    if not content:
        return []
    deps: list[str] = []
    for line in content.splitlines():
        line = line.strip()
        # Skip blank lines, comments, and options (-r, --index-url, etc.)
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        # Strip inline comments
        line = line.split("#")[0].strip()
        if line:
            deps.append(line)
    return deps


def _parse_pyproject_toml(path: Path) -> list[str]:
    """Extract dependencies from pyproject.toml (PEP 517/518/621)."""
    content = _read_safe(path)
    if not content:
        return []
    deps: list[str] = []
    in_deps = False
    for line in content.splitlines():
        stripped = line.strip()
        # [project] dependencies
        if re.match(r"^\[project\]", stripped):
            in_deps = False
        if re.match(r"^dependencies\s*=\s*\[", stripped):
            in_deps = True
            # Handle single-line: dependencies = ["a", "b"]
            inline = re.findall(r'"([^"]+)"', stripped)
            deps.extend(inline)
            if "]" in stripped:
                in_deps = False
            continue
        if in_deps:
            if "]" in stripped:
                in_deps = False
                continue
            m = re.search(r'"([^"]+)"', stripped)
            if m:
                deps.append(m.group(1))
        # [tool.poetry.dependencies]
        if re.match(r"^\[tool\.poetry\.dependencies\]", stripped):
            in_deps = True
            continue
        if in_deps and stripped.startswith("[") and "tool.poetry.dependencies" not in stripped:
            in_deps = False
    # Deduplicate while preserving order
    seen: set[str] = set()
    result: list[str] = []
    for d in deps:
        if d not in seen:
            seen.add(d)
            result.append(d)
    return result


def _parse_pipfile(path: Path) -> list[str]:
    """Extract package names from a Pipfile [packages] section."""
    content = _read_safe(path)
    if not content:
        return []
    deps: list[str] = []
    in_packages = False
    for line in content.splitlines():
        stripped = line.strip()
        if re.match(r"^\[packages\]", stripped):
            in_packages = True
            continue
        if stripped.startswith("[") and stripped != "[packages]":
            in_packages = False
        if in_packages and "=" in stripped and not stripped.startswith("#"):
            name = stripped.split("=")[0].strip().strip('"')
            if name:
                deps.append(name)
    return deps


def _parse_package_json(path: Path) -> list[str]:
    """Extract dependency names from package.json."""
    content = _read_safe(path)
    if not content:
        return []
    deps: list[str] = []
    try:
        import json
        data = json.loads(content)
        for section in ("dependencies", "devDependencies", "peerDependencies"):
            for name in data.get(section, {}).keys():
                if name not in deps:
                    deps.append(f"{name} ({section})")
    except Exception:
        # Fallback: regex extraction
        for m in re.finditer(r'"([@\w/.-]+)"\s*:\s*"([^"]+)"', content):
            deps.append(f"{m.group(1)}@{m.group(2)}")
    return deps


def _parse_pom_xml(path: Path) -> list[str]:
    """Extract artifactId entries from a Maven pom.xml."""
    content = _read_safe(path)
    if not content:
        return []
    deps: list[str] = []
    # Find <dependency> blocks and extract groupId + artifactId
    for block in re.findall(r"<dependency>(.*?)</dependency>", content, re.DOTALL):
        group = re.search(r"<groupId>(.*?)</groupId>", block)
        artifact = re.search(r"<artifactId>(.*?)</artifactId>", block)
        if artifact:
            name = artifact.group(1).strip()
            if group:
                name = f"{group.group(1).strip()}:{name}"
            if name not in deps:
                deps.append(name)
    return deps


def _parse_gradle(path: Path) -> list[str]:
    """Extract dependency declarations from build.gradle or build.gradle.kts."""
    content = _read_safe(path)
    if not content:
        return []
    deps: list[str] = []
    # Match: implementation 'group:artifact:version' or ("group:artifact:version")
    for m in re.finditer(
        r"""(?:implementation|api|compileOnly|runtimeOnly|testImplementation|classpath)\s*[("']([^"')]+)[)"']""",
        content,
    ):
        dep = m.group(1).strip()
        if dep and dep not in deps:
            deps.append(dep)
    return deps


# ── Dependency extraction dispatcher ─────────────────────────────────────────

def _extract_dependencies(manifest_path: Path) -> list[str]:
    """Dispatch to the correct parser based on filename."""
    name = manifest_path.name.lower()
    if name in ("requirements.txt", "requirements-dev.txt", "requirements-test.txt"):
        return _parse_requirements_txt(manifest_path)
    if name == "pyproject.toml":
        return _parse_pyproject_toml(manifest_path)
    if name == "pipfile":
        return _parse_pipfile(manifest_path)
    if name == "package.json":
        return _parse_package_json(manifest_path)
    if name == "pom.xml":
        return _parse_pom_xml(manifest_path)
    if name in ("build.gradle", "build.gradle.kts"):
        return _parse_gradle(manifest_path)
    return []


# ── Directory walker ──────────────────────────────────────────────────────────

def _walk_directory(
    root: Path,
    current: Path,
    depth: int,
    entries: list[str],
    manifests: dict[str, list[str]],
    entry_count: list[int],  # mutable counter
) -> None:
    """
    Recursively walk the directory tree, collecting entries and manifests.
    Mutates `entries` and `manifests` in place.
    Stops when depth or entry limits are reached.
    """
    if depth > _MAX_DEPTH or entry_count[0] >= _MAX_ENTRIES:
        return

    try:
        children = sorted(current.iterdir(), key=lambda p: (p.is_file(), p.name.lower()))
    except PermissionError:
        return

    for child in children:
        if entry_count[0] >= _MAX_ENTRIES:
            entries.append("... (entry limit reached)")
            break

        if _is_ignored(child.name):
            continue

        rel = str(child.relative_to(root))
        entry_count[0] += 1

        if child.is_symlink():
            # Record but don't follow symlinks
            entries.append(f"{rel} -> (symlink)")
            continue

        if child.is_dir():
            entries.append(f"{rel}/")
            _walk_directory(root, child, depth + 1, entries, manifests, entry_count)
        elif child.is_file():
            entries.append(rel)
            # Check if this is a manifest we care about
            fname = child.name
            if fname in _PYTHON_MANIFESTS or fname in _NODE_MANIFESTS or fname in _JAVA_MANIFESTS:
                deps = _extract_dependencies(child)
                manifests[rel] = deps


# ── Project type detector ─────────────────────────────────────────────────────

def _detect_project_types(manifests: dict[str, list[str]]) -> list[str]:
    """Infer project types from the manifest files found."""
    types: list[str] = []
    manifest_names = {Path(k).name for k in manifests}

    python_hits = manifest_names & set(_PYTHON_MANIFESTS)
    node_hits = manifest_names & set(_NODE_MANIFESTS)
    java_hits = manifest_names & set(_JAVA_MANIFESTS)

    if python_hits:
        types.append("python")
    if node_hits:
        types.append("nodejs")
    if java_hits:
        types.append("java")
    if not types:
        types.append("unknown")
    return types


# ── Basic project metadata ────────────────────────────────────────────────────

def _extract_metadata(root: Path, manifests: dict[str, list[str]]) -> dict[str, Any]:
    """
    Extract basic project metadata from standard manifest fields.
    Read-only. Returns only what can be safely parsed from text.
    """
    meta: dict[str, Any] = {}

    # Python: pyproject.toml [project] name/version
    pyproject_path = root / "pyproject.toml"
    if pyproject_path.is_file():
        content = _read_safe(pyproject_path) or ""
        name_m = re.search(r'^name\s*=\s*"([^"]+)"', content, re.MULTILINE)
        ver_m = re.search(r'^version\s*=\s*"([^"]+)"', content, re.MULTILINE)
        if name_m:
            meta["project_name"] = name_m.group(1)
        if ver_m:
            meta["project_version"] = ver_m.group(1)

    # Node.js: package.json name/version
    pkg_path = root / "package.json"
    if pkg_path.is_file() and "project_name" not in meta:
        content = _read_safe(pkg_path) or ""
        try:
            import json
            data = json.loads(content)
            if "name" in data:
                meta["project_name"] = data["name"]
            if "version" in data:
                meta["project_version"] = data["version"]
        except Exception:
            pass

    # Java: pom.xml artifactId/version
    pom_path = root / "pom.xml"
    if pom_path.is_file() and "project_name" not in meta:
        content = _read_safe(pom_path) or ""
        art_m = re.search(r"<artifactId>(.*?)</artifactId>", content)
        ver_m = re.search(r"<version>(.*?)</version>", content)
        if art_m:
            meta["project_name"] = art_m.group(1).strip()
        if ver_m:
            meta["project_version"] = ver_m.group(1).strip()

    return meta


# ── Main tool ─────────────────────────────────────────────────────────────────

@tool
def inspect_repository(repository_path: str) -> dict:
    """
    Inspect a local software repository and return structured information.

    Performs read-only analysis of a repository directory:
    - Validates the path exists and is accessible.
    - Detects project types (Python, Node.js, Java).
    - Finds and parses dependency manifest files.
    - Catalogues the top-level directory structure.
    - Extracts basic project metadata.

    Ignored directories: .git, .venv, node_modules, __pycache__, build,
    dist, target, .gradle, .idea, and other generated/cache directories.

    Safety limits: max depth 4, max 200 filesystem entries catalogued,
    max 256 KB read per manifest file.

    This tool is strictly read-only. It never writes, deletes, installs,
    executes, commits, or modifies anything.

    Args:
        repository_path: Absolute or relative path to the local repository
            directory to inspect.

    Returns:
        A structured dict with keys:
          status       : "success" | "error"
          content      : list of {"text": str} — human-readable summary
          repository   : dict with full inspection results, or None on error
    """
    # ── Input validation ──────────────────────────────────────────────────────
    if not repository_path or not repository_path.strip():
        return {
            "status": "error",
            "content": [{"text": "repository_path must not be empty."}],
            "repository": None,
        }

    path = Path(repository_path.strip())

    if not path.exists():
        return {
            "status": "error",
            "content": [{"text": f"Path does not exist: {repository_path}"}],
            "repository": {
                "path": str(path),
                "files_modified": False,
                "commits_created": False,
                "prs_created": False,
                "error": "path_not_found",
            },
        }

    if not path.is_dir():
        return {
            "status": "error",
            "content": [{"text": f"Path is not a directory: {repository_path}"}],
            "repository": {
                "path": str(path),
                "files_modified": False,
                "commits_created": False,
                "prs_created": False,
                "error": "not_a_directory",
            },
        }

    # Check we can actually read the directory
    try:
        list(path.iterdir())
    except PermissionError:
        return {
            "status": "error",
            "content": [{"text": f"Permission denied reading directory: {repository_path}"}],
            "repository": {
                "path": str(path),
                "files_modified": False,
                "commits_created": False,
                "prs_created": False,
                "error": "permission_denied",
            },
        }

    # ── Walk the tree ─────────────────────────────────────────────────────────
    entries: list[str] = []
    manifests: dict[str, list[str]] = {}   # relative_path -> [dependency_strings]
    entry_count = [0]

    _walk_directory(path, path, 0, entries, manifests, entry_count)

    # ── Derive higher-level results ───────────────────────────────────────────
    project_types = _detect_project_types(manifests)
    metadata = _extract_metadata(path, manifests)

    # Build a manifest summary: {relative_path: [dep, ...]}
    manifest_summary = {k: v for k, v in manifests.items()}

    total_deps = sum(len(v) for v in manifests.values())

    # ── Human-readable summary for the content field ──────────────────────────
    summary_lines = [
        f"Repository: {path}",
        f"Project type(s): {', '.join(project_types)}",
        f"Manifest files found: {len(manifests)}",
        f"Total dependency declarations: {total_deps}",
        f"Filesystem entries catalogued: {entry_count[0]}",
    ]
    if metadata.get("project_name"):
        summary_lines.append(f"Project name: {metadata['project_name']}")
    if metadata.get("project_version"):
        summary_lines.append(f"Project version: {metadata['project_version']}")
    if manifests:
        summary_lines.append("Manifests and dependency counts:")
        for mpath, deps in manifest_summary.items():
            summary_lines.append(f"  {mpath}: {len(deps)} declaration(s)")

    return {
        "status": "success",
        "content": [{"text": "\n".join(summary_lines)}],
        "repository": {
            # Safety flags — always False: this tool is read-only
            "files_modified": False,
            "commits_created": False,
            "prs_created": False,
            # Core results
            "path": str(path),
            "project_types": project_types,
            "manifests": manifest_summary,
            "directory_structure": entries,
            "metadata": metadata,
            "stats": {
                "manifest_count": len(manifests),
                "total_dependency_declarations": total_deps,
                "entries_catalogued": entry_count[0],
            },
        },
    }
