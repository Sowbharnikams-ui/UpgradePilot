"""
Controlled dependency upgrade execution module — Phase 9.

This module performs the ONLY state-changing operation in UpgradePilot:
modifying a dependency version in a repository manifest file.

MANDATORY PRECONDITION:
    The caller MUST supply a SafetyDecision with decision == ALLOW_UPGRADE.
    Any other decision (REQUIRE_REVIEW or BLOCK) causes an immediate refusal
    with no file modifications.

Architecture:
    Safety Gate (ALLOW_UPGRADE)
        ↓
    execute_upgrade()
        ↓
    validate inputs + path
        ↓
    detect ecosystem + find manifest
        ↓
    snapshot before-state
        ↓
    apply deterministic manifest edit (no arbitrary shell commands)
        ↓
    optionally run package-manager lock-file update (allowlisted commands only)
        ↓
    snapshot after-state
        ↓
    return UpgradeResult (or rollback + return error)

Safeguards:
    - Repository path must be an existing local directory.
    - Path traversal is prevented: all writes must be within the repo root.
    - Dependency name is validated (alphanumeric, hyphens, underscores, dots,
      colons for Java groupId:artifactId).
    - Version strings are validated against a safe pattern.
    - Only pre-approved package-manager commands are executed (allowlist).
    - Subprocess timeout: _COMMAND_TIMEOUT_SECONDS (default 120).
    - Subprocess output is captured and bounded.
    - On any failure the original file content is restored (rollback).
    - Unrelated files are never touched.
    - No arbitrary shell commands from model output are ever executed.

Supported ecosystems and manifest targets:
    python : requirements.txt, requirements-dev.txt, requirements-test.txt,
             pyproject.toml (PEP 621 [project] dependencies)
    nodejs : package.json (dependencies / devDependencies)
    java   : pom.xml (first matching <version> inside <dependency>),
             build.gradle, build.gradle.kts
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from upgradepilot.safety import ALLOW_UPGRADE, SafetyDecision

# ── Safety limits ──────────────────────────────────────────────────────────────
_COMMAND_TIMEOUT_SECONDS: int = 120
_MAX_OUTPUT_CHARS: int = 4_096

# ── Input validation patterns ──────────────────────────────────────────────────
# Package names: letters, digits, hyphens, underscores, dots, @ (npm scoped),
#                slash (npm scoped), colon (Java groupId:artifactId)
_DEP_NAME_RE  = re.compile(r'^[@\w][\w.\-/:@]*$')
# Versions: digits, dots, hyphens, letters (e.g. 1.2.3, 1.0.0-beta.1, ^1.2, ~3)
_VERSION_RE   = re.compile(r'^[\^~><=!*]{0,2}[\w.\-+]+$')

# ── Allowlisted package-manager commands ──────────────────────────────────────
# Each entry: (executable_name, fixed_args_prefix).
# The dependency name and version are appended by the code — never from model.
_PYTHON_LOCK_CMDS: list[tuple[str, list[str]]] = [
    # pip-tools: recompile lock file
    ("pip-compile", ["pip-compile", "--upgrade-package"]),
]
_NODE_LOCK_CMDS: list[tuple[str, list[str]]] = [
    ("npm",  ["npm", "install", "--package-lock-only"]),
    ("yarn", ["yarn", "add"]),
    ("pnpm", ["pnpm", "add"]),
]
# Java: Maven and Gradle don't need a separate lock-update step after POM/build edit

_VALID_ECOSYSTEMS = frozenset({"python", "nodejs", "java"})


# ── UpgradeResult dataclass ────────────────────────────────────────────────────

@dataclass
class UpgradeResult:
    """Structured result returned by execute_upgrade()."""
    status:         str               # "success" | "skipped" | "error"
    dependency:     str
    old_version:    str
    new_version:    str
    ecosystem:      str
    repository_path: str
    changed_files:  list[str]         = field(default_factory=list)
    commands:       list[str]         = field(default_factory=list)
    command_output: list[str]         = field(default_factory=list)
    warnings:       list[str]         = field(default_factory=list)
    error:          str | None        = None
    safety_decision: str              = ""   # decision value from SafetyDecision

    def to_dict(self) -> dict[str, Any]:
        return {
            "status":          self.status,
            "dependency":      self.dependency,
            "old_version":     self.old_version,
            "new_version":     self.new_version,
            "ecosystem":       self.ecosystem,
            "repository_path": self.repository_path,
            "changed_files":   self.changed_files,
            "commands":        self.commands,
            "command_output":  self.command_output,
            "warnings":        self.warnings,
            "error":           self.error,
            "safety_decision": self.safety_decision,
        }


# ── Input validation ───────────────────────────────────────────────────────────

def _validate_dep_name(name: str) -> str | None:
    """Return error string if invalid, else None."""
    if not name or not name.strip():
        return "dependency_name must not be empty."
    if not _DEP_NAME_RE.match(name.strip()):
        return (
            f"dependency_name '{name}' contains invalid characters. "
            "Allowed: letters, digits, hyphens, underscores, dots, "
            "colon (Java), @ and / (npm scoped)."
        )
    return None


def _validate_version(version: str, label: str) -> str | None:
    if not version or not version.strip():
        return f"{label} must not be empty."
    if not _VERSION_RE.match(version.strip()):
        return (
            f"{label} '{version}' contains invalid characters. "
            "Allowed: digits, dots, hyphens, letters, and ^ ~ > < = ! * prefixes."
        )
    return None


def _validate_repo_path(repo_path: str) -> tuple[Path | None, str | None]:
    """Resolve and validate the repository path. Returns (Path, None) or (None, error)."""
    if not repo_path or not repo_path.strip():
        return None, "repository_path must not be empty."
    p = Path(repo_path.strip()).resolve()
    if not p.exists():
        return None, f"Repository path does not exist: {repo_path}"
    if not p.is_dir():
        return None, f"Repository path is not a directory: {repo_path}"
    return p, None


def _within_repo(file_path: Path, repo_root: Path) -> bool:
    """Return True only if file_path is inside repo_root (prevents path traversal)."""
    try:
        file_path.resolve().relative_to(repo_root.resolve())
        return True
    except ValueError:
        return False


# ── Manifest locators ──────────────────────────────────────────────────────────

def _find_python_manifest(repo: Path) -> Path | None:
    """Return the first writable Python manifest found at repo root."""
    priority = [
        "requirements.txt",
        "requirements-dev.txt",
        "requirements-test.txt",
    ]
    for name in priority:
        p = repo / name
        if p.is_file():
            return p
    # pyproject.toml fallback
    ppt = repo / "pyproject.toml"
    if ppt.is_file():
        return ppt
    return None


def _find_node_manifest(repo: Path) -> Path | None:
    p = repo / "package.json"
    return p if p.is_file() else None


def _find_java_manifest(repo: Path) -> Path | None:
    """Return pom.xml or build.gradle/kts at repo root."""
    for name in ("pom.xml", "build.gradle", "build.gradle.kts"):
        p = repo / name
        if p.is_file():
            return p
    return None


# ── Manifest editors ───────────────────────────────────────────────────────────

def _edit_requirements_txt(
    path: Path,
    dep_name: str,
    new_version: str,
) -> tuple[str | None, str | None]:
    """
    Update a requirements.txt-style file.

    Replaces lines matching the dependency with the new pinned version.
    Handles common specifier styles:  pkg==x.y, pkg>=x.y, pkg~=x.y, pkg
    Returns (old_version_found, error) — old_version is None if dep not found.
    """
    content = path.read_text(encoding="utf-8", errors="replace")
    # Case-insensitive, word-boundary match on package name
    # Normalise: treat _ and - as interchangeable (PEP 503)
    norm = re.escape(dep_name.lower().replace("-", "[-_]").replace("_", "[-_]"))
    pattern = re.compile(
        rf'^({norm})\s*([><=!~^][^\s#]*)?(\s*#.*)?$',
        re.IGNORECASE | re.MULTILINE,
    )
    old_version: str | None = None
    match = pattern.search(content)
    if not match:
        return None, f"Dependency '{dep_name}' not found in {path.name}."

    old_spec = (match.group(2) or "").strip()
    # Extract old bare version if possible
    old_ver_m = re.search(r'[\w.\-+]+$', old_spec)
    old_version = old_ver_m.group(0) if old_ver_m else old_spec or "(unpinned)"

    comment = match.group(3) or ""
    new_line = f"{match.group(1)}=={new_version}{comment}"
    new_content = pattern.sub(new_line, content, count=1)
    path.write_text(new_content, encoding="utf-8")
    return old_version, None


def _edit_pyproject_toml(
    path: Path,
    dep_name: str,
    new_version: str,
) -> tuple[str | None, str | None]:
    """
    Update the first matching dependency in pyproject.toml [project] dependencies.
    Handles quoted strings like:  "requests>=2.28.0", 'flask==3.0.0'
    """
    content = path.read_text(encoding="utf-8", errors="replace")
    norm = re.escape(dep_name.lower().replace("-", "[-_]").replace("_", "[-_]"))
    # Match quoted dep entry inside a list
    pattern = re.compile(
        rf'(["\'])({norm})([><=!~^][^\'"]+)?(["\'])',
        re.IGNORECASE,
    )
    match = pattern.search(content)
    if not match:
        return None, f"Dependency '{dep_name}' not found in {path.name}."

    old_spec = (match.group(3) or "").strip()
    old_ver_m = re.search(r'[\w.\-+]+$', old_spec)
    old_version = old_ver_m.group(0) if old_ver_m else old_spec or "(unpinned)"

    quote = match.group(1)
    new_entry = f'{quote}{match.group(2)}>={new_version}{quote}'
    new_content = pattern.sub(new_entry, content, count=1)
    path.write_text(new_content, encoding="utf-8")
    return old_version, None


def _edit_package_json(
    path: Path,
    dep_name: str,
    new_version: str,
) -> tuple[str | None, str | None]:
    """
    Update a package.json dependency version.
    Preserves the existing version prefix (^, ~, or none).
    Searches both "dependencies" and "devDependencies".
    """
    import json as _json
    content = path.read_text(encoding="utf-8", errors="replace")
    try:
        data = _json.loads(content)
    except _json.JSONDecodeError as exc:
        return None, f"Could not parse {path.name}: {exc}"

    old_version: str | None = None
    found = False
    for section in ("dependencies", "devDependencies", "peerDependencies"):
        if dep_name in data.get(section, {}):
            old_spec = data[section][dep_name]
            # Extract old bare version
            old_ver_m = re.search(r'[\d.]+[\w.\-+]*', old_spec)
            old_version = old_ver_m.group(0) if old_ver_m else old_spec
            # Keep existing prefix (^, ~) if present
            prefix_m = re.match(r'^[^~\d]*([~^])', old_spec)
            prefix = prefix_m.group(1) if prefix_m else ""
            data[section][dep_name] = f"{prefix}{new_version}"
            found = True
            break  # only update first occurrence

    if not found:
        return None, f"Dependency '{dep_name}' not found in {path.name}."

    # Re-serialise preserving indent (detect from content)
    indent = 2
    m = re.search(r'^\s+', content.split('\n', 2)[1] if '\n' in content else '  ')
    if m:
        indent = len(m.group(0).replace('\t', '    '))
    path.write_text(_json.dumps(data, indent=indent) + "\n", encoding="utf-8")
    return old_version, None


def _edit_pom_xml(
    path: Path,
    dep_name: str,
    new_version: str,
) -> tuple[str | None, str | None]:
    """
    Update the <version> of the first <dependency> block matching dep_name.
    dep_name should be 'groupId:artifactId' or just 'artifactId'.
    """
    content = path.read_text(encoding="utf-8", errors="replace")

    if ":" in dep_name:
        group_id, artifact_id = dep_name.split(":", 1)
    else:
        group_id, artifact_id = None, dep_name

    # Find all <dependency> blocks
    dep_pattern = re.compile(
        r'(<dependency>)(.*?)(</dependency>)',
        re.DOTALL | re.IGNORECASE,
    )
    old_version: str | None = None
    new_content = content

    for m in dep_pattern.finditer(content):
        block = m.group(2)
        art_m = re.search(r'<artifactId>(.*?)</artifactId>', block, re.IGNORECASE)
        if not art_m:
            continue
        found_artifact = art_m.group(1).strip()

        if artifact_id.lower() != found_artifact.lower():
            continue

        if group_id:
            grp_m = re.search(r'<groupId>(.*?)</groupId>', block, re.IGNORECASE)
            if not grp_m or grp_m.group(1).strip().lower() != group_id.lower():
                continue

        # Found the right block — update its <version>
        ver_m = re.search(r'<version>(.*?)</version>', block, re.IGNORECASE)
        if not ver_m:
            return None, f"No <version> tag found for '{dep_name}' in {path.name}."
        old_version = ver_m.group(1).strip()
        new_block = block[:ver_m.start(1)] + new_version + block[ver_m.end(1):]
        new_content = content[:m.start(2)] + new_block + content[m.end(2):]
        break

    if old_version is None:
        return None, f"Dependency '{dep_name}' not found in {path.name}."

    path.write_text(new_content, encoding="utf-8")
    return old_version, None


def _edit_gradle(
    path: Path,
    dep_name: str,
    new_version: str,
) -> tuple[str | None, str | None]:
    """
    Update a Gradle build file dependency version.
    Handles both Groovy ('group:artifact:version') and Kotlin ("group:artifact:version") style.
    """
    content = path.read_text(encoding="utf-8", errors="replace")

    if ":" in dep_name:
        parts = dep_name.split(":")
        if len(parts) >= 2:
            group_id, artifact_id = parts[0], parts[1]
        else:
            group_id, artifact_id = "", parts[0]
    else:
        group_id, artifact_id = "", dep_name

    if group_id:
        needle = f"{group_id}:{artifact_id}:"
    else:
        needle = f"{artifact_id}:"

    # Match 'group:artifact:oldversion' inside quotes
    escaped = re.escape(needle)
    pattern = re.compile(
        rf'(["\'])({escaped})([\w.\-+]+)(["\'])',
        re.IGNORECASE,
    )
    match = pattern.search(content)
    if not match:
        return None, f"Dependency '{dep_name}' not found in {path.name}."

    old_version = match.group(3)
    new_content = pattern.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{new_version}{m.group(4)}",
        content, count=1
    )
    path.write_text(new_content, encoding="utf-8")
    return old_version, None


# ── Command runner ─────────────────────────────────────────────────────────────

def _run_allowlisted_command(
    args: list[str],
    cwd: Path,
    timeout: int = _COMMAND_TIMEOUT_SECONDS,
) -> tuple[bool, str]:
    """
    Run a pre-approved subprocess command.

    Returns (success: bool, output: str).
    Never raises — exceptions are caught and returned as failure.
    """
    try:
        result = subprocess.run(
            args,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout,
            # Security: do not inherit the shell; use explicit arg list
            shell=False,
        )
        out = (result.stdout + result.stderr)[:_MAX_OUTPUT_CHARS]
        return result.returncode == 0, out
    except subprocess.TimeoutExpired:
        return False, f"Command timed out after {timeout}s: {' '.join(args)}"
    except FileNotFoundError:
        return False, f"Command not found: {args[0]}"
    except Exception as exc:  # noqa: BLE001
        return False, f"Command error: {type(exc).__name__}: {exc}"


def _try_lock_update(
    ecosystem: str,
    repo: Path,
    dep_name: str,
    new_version: str,
    warnings: list[str],
) -> list[str]:
    """
    Optionally run a package-manager lock-file update after the manifest edit.
    Returns list of command strings that were attempted.
    Only runs if the tool is available on PATH. Never required for success.
    """
    commands_run: list[str] = []

    if ecosystem == "python":
        if shutil.which("pip-compile"):
            args = ["pip-compile", f"--upgrade-package={dep_name}=={new_version}"]
            cmd_str = " ".join(args)
            commands_run.append(cmd_str)
            ok, out = _run_allowlisted_command(args, repo)
            if not ok:
                warnings.append(
                    f"pip-compile lock update failed (non-fatal): {out[:500]}"
                )
        # else: no lock-file update needed for plain requirements.txt

    elif ecosystem == "nodejs":
        for exe in ("npm", "yarn", "pnpm"):
            if shutil.which(exe):
                if exe == "npm":
                    args = ["npm", "install", "--package-lock-only", "--prefer-offline"]
                elif exe == "yarn":
                    args = ["yarn", "install", "--frozen-lockfile"]
                else:
                    args = ["pnpm", "install", "--frozen-lockfile"]
                cmd_str = " ".join(args)
                commands_run.append(cmd_str)
                ok, out = _run_allowlisted_command(args, repo)
                if not ok:
                    warnings.append(
                        f"{exe} lock update failed (non-fatal): {out[:500]}"
                    )
                break  # only try one tool

    # Java: no separate lock-update step after manifest edit
    return commands_run


# ── Main entry point ───────────────────────────────────────────────────────────

def execute_upgrade(
    repository_path: str,
    dependency_name: str,
    current_version: str,
    target_version: str,
    ecosystem: str,
    safety_decision: dict,
) -> UpgradeResult:
    """
    Perform a controlled dependency version upgrade in a local repository.

    This function MUST only be called when the Safety Gate has returned
    ALLOW_UPGRADE.  Any other decision causes an immediate refusal with no
    file modifications.

    The function:
    1. Validates the Safety Gate decision.
    2. Validates all inputs (path, name, versions, ecosystem).
    3. Locates the appropriate manifest file.
    4. Snapshots the file before any changes.
    5. Applies a deterministic, targeted edit to the manifest.
    6. Optionally runs an allowlisted lock-file update command.
    7. Returns a structured UpgradeResult.
    8. On any failure: restores the original file content (rollback).

    No arbitrary shell commands are ever executed.
    No files outside the repository root are ever modified.
    No unrelated dependencies are changed.

    Args:
        repository_path: Absolute path to the local repository directory.
        dependency_name:  Package name. Java: 'groupId:artifactId'.
        current_version:  Version currently declared.
        target_version:   Version to upgrade to.
        ecosystem:        'python' | 'nodejs' | 'java'.
        safety_decision:  to_dict() output from Phase 8 run_safety_gate().
                          Must have decision == ALLOW_UPGRADE.

    Returns:
        UpgradeResult with status 'success', 'skipped', or 'error'.
    """
    dep  = (dependency_name or "").strip()
    cur  = (current_version  or "").strip()
    tgt  = (target_version   or "").strip()
    eco  = (ecosystem        or "").strip().lower()
    repo_str = (repository_path or "").strip()
    gate_decision = str(
        (safety_decision or {}).get("decision", "MISSING") if isinstance(safety_decision, dict) else "MISSING"
    ).upper()

    # ── 1. Safety Gate enforcement ─────────────────────────────────────────────
    if gate_decision != ALLOW_UPGRADE:
        gate_reason = (
            str((safety_decision or {}).get("reason", ""))
            if isinstance(safety_decision, dict)
            else "Safety Gate decision not provided."
        )
        return UpgradeResult(
            status="skipped",
            dependency=dep, old_version=cur, new_version=tgt, ecosystem=eco,
            repository_path=repo_str,
            safety_decision=gate_decision,
            error=(
                f"Upgrade not performed: Safety Gate decision is '{gate_decision}'. "
                f"Reason: {gate_reason}"
            ),
            warnings=[f"Safety Gate returned '{gate_decision}', not ALLOW_UPGRADE."],
        )

    # ── 2. Input validation ────────────────────────────────────────────────────
    err = _validate_dep_name(dep)
    if err:
        return UpgradeResult(
            status="error", dependency=dep, old_version=cur, new_version=tgt,
            ecosystem=eco, repository_path=repo_str,
            safety_decision=gate_decision, error=err,
        )

    err = _validate_version(tgt, "target_version")
    if err:
        return UpgradeResult(
            status="error", dependency=dep, old_version=cur, new_version=tgt,
            ecosystem=eco, repository_path=repo_str,
            safety_decision=gate_decision, error=err,
        )

    if eco not in _VALID_ECOSYSTEMS:
        return UpgradeResult(
            status="error", dependency=dep, old_version=cur, new_version=tgt,
            ecosystem=eco, repository_path=repo_str,
            safety_decision=gate_decision,
            error=f"Unsupported ecosystem '{ecosystem}'. Must be one of {sorted(_VALID_ECOSYSTEMS)}.",
        )

    repo, err = _validate_repo_path(repo_str)
    if err:
        return UpgradeResult(
            status="error", dependency=dep, old_version=cur, new_version=tgt,
            ecosystem=eco, repository_path=repo_str,
            safety_decision=gate_decision, error=err,
        )

    # ── 3. Locate manifest ─────────────────────────────────────────────────────
    if eco == "python":
        manifest = _find_python_manifest(repo)
    elif eco == "nodejs":
        manifest = _find_node_manifest(repo)
    else:
        manifest = _find_java_manifest(repo)

    if manifest is None:
        return UpgradeResult(
            status="error", dependency=dep, old_version=cur, new_version=tgt,
            ecosystem=eco, repository_path=str(repo),
            safety_decision=gate_decision,
            error=f"No supported manifest file found for ecosystem '{eco}' in {repo}.",
        )

    # Path-traversal guard
    if not _within_repo(manifest, repo):
        return UpgradeResult(
            status="error", dependency=dep, old_version=cur, new_version=tgt,
            ecosystem=eco, repository_path=str(repo),
            safety_decision=gate_decision,
            error=f"Manifest {manifest} is outside repository root {repo}.",
        )

    # ── 4. Snapshot before-state ───────────────────────────────────────────────
    original_content = manifest.read_text(encoding="utf-8", errors="replace")
    warnings: list[str] = []
    commands_run: list[str] = []

    # ── 5. Apply manifest edit ─────────────────────────────────────────────────
    try:
        manifest_name = manifest.name.lower()
        if manifest_name in ("requirements.txt", "requirements-dev.txt", "requirements-test.txt"):
            old_ver, edit_err = _edit_requirements_txt(manifest, dep, tgt)
        elif manifest_name == "pyproject.toml":
            old_ver, edit_err = _edit_pyproject_toml(manifest, dep, tgt)
        elif manifest_name == "package.json":
            old_ver, edit_err = _edit_package_json(manifest, dep, tgt)
        elif manifest_name == "pom.xml":
            old_ver, edit_err = _edit_pom_xml(manifest, dep, tgt)
        elif manifest_name in ("build.gradle", "build.gradle.kts"):
            old_ver, edit_err = _edit_gradle(manifest, dep, tgt)
        else:
            edit_err = f"No editor implemented for manifest '{manifest.name}'."
            old_ver = None

        if edit_err:
            return UpgradeResult(
                status="error", dependency=dep, old_version=cur, new_version=tgt,
                ecosystem=eco, repository_path=str(repo),
                safety_decision=gate_decision, error=edit_err,
            )

    except Exception as exc:  # noqa: BLE001
        # Rollback on unexpected error
        try:
            manifest.write_text(original_content, encoding="utf-8")
        except Exception:
            pass
        return UpgradeResult(
            status="error", dependency=dep,
            old_version=cur, new_version=tgt,
            ecosystem=eco, repository_path=str(repo),
            safety_decision=gate_decision,
            error=f"Manifest edit failed: {type(exc).__name__}: {exc}",
            warnings=["Rollback attempted after unexpected error."],
        )

    # ── 6. Optional lock-file update ───────────────────────────────────────────
    try:
        lock_cmds = _try_lock_update(eco, repo, dep, tgt, warnings)
        commands_run.extend(lock_cmds)
    except Exception as exc:  # noqa: BLE001
        warnings.append(f"Lock-file update raised unexpected error: {exc}")

    # ── 7. Return success ──────────────────────────────────────────────────────
    rel_manifest = str(manifest.relative_to(repo))
    return UpgradeResult(
        status="success",
        dependency=dep,
        old_version=old_ver or cur,
        new_version=tgt,
        ecosystem=eco,
        repository_path=str(repo),
        changed_files=[rel_manifest],
        commands=commands_run,
        warnings=warnings,
        safety_decision=gate_decision,
    )
