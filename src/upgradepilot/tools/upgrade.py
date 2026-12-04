"""
Upgrade execution Strands tool — Phase 9.

Wraps upgradepilot.upgrader.execute_upgrade() as a Strands @tool.

The agent calls this tool LAST, after ALL of the following have completed:
  1. inspect_repository
  2. fetch_changelog
  3. check_security_advisories
  4. run_risk_assessment
  5. run_safety_gate  ← decision MUST be ALLOW_UPGRADE

The Safety Gate decision is re-verified inside execute_upgrade(); passing
any other decision causes an immediate no-op refusal.

This tool is the ONLY point in UpgradePilot that mutates repository state.
"""

from __future__ import annotations

from strands import tool

from upgradepilot.upgrader import execute_upgrade as _execute


@tool
def execute_upgrade(
    repository_path: str,
    dependency_name: str,
    current_version: str,
    target_version: str,
    ecosystem: str,
    safety_decision: dict,
) -> dict:
    """
    Execute a controlled dependency version upgrade in a local repository.

    This tool ONLY performs the upgrade when the Safety Gate returned
    ALLOW_UPGRADE. Any other decision (REQUIRE_REVIEW or BLOCK) causes
    an immediate refusal with no file modifications.

    Preconditions:
      - run_safety_gate must have been called and returned ALLOW_UPGRADE.
      - Pass the full safety_decision dict from run_safety_gate() here.

    What this tool does when ALLOW_UPGRADE:
      1. Validates the repository path, dependency name, and version strings.
      2. Locates the correct manifest file for the ecosystem.
      3. Applies a deterministic, targeted edit — ONLY the named dependency.
      4. Optionally runs an allowlisted lock-file update command if available.
      5. Returns a structured result with changed files and before/after info.

    Safeguards enforced:
      - No files outside the repository directory are ever modified.
      - No arbitrary shell commands from model output are executed.
      - Only pre-approved package-manager commands are in the allowlist.
      - On any failure, the original manifest is restored (rollback).
      - Unrelated dependencies are never changed.

    Args:
        repository_path: Absolute path to the local repository directory.
        dependency_name:  Package name. Java: use 'groupId:artifactId'.
        current_version:  Version currently declared in the manifest.
        target_version:   Version to upgrade to.
        ecosystem:        One of 'python', 'nodejs', or 'java'.
        safety_decision:  The full dict output from run_safety_gate().
                          Must have {"decision": "ALLOW_UPGRADE", ...}.

    Returns:
        A dict with keys:
          status         : 'success' | 'skipped' | 'error'
          dependency     : package name
          old_version    : version before upgrade (or supplied current_version)
          new_version    : version after upgrade (target_version)
          ecosystem      : ecosystem supplied
          repository_path: resolved repository path
          changed_files  : list of relative file paths modified
          commands       : list of allowlisted commands run (e.g. lock updates)
          command_output : captured command stdout/stderr (bounded)
          warnings       : non-fatal issues encountered
          error          : error message if status != 'success'
          safety_decision: decision value from the Safety Gate
    """
    result = _execute(
        repository_path=repository_path,
        dependency_name=dependency_name,
        current_version=current_version,
        target_version=target_version,
        ecosystem=ecosystem,
        safety_decision=safety_decision or {},
    )
    return result.to_dict()
