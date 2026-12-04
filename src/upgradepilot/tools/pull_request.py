"""
GitHub pull-request Strands tool — Phase 11.

Wraps github_pr.create_pull_request() as a Strands @tool.

The agent calls this tool LAST, after ALL of the following have succeeded:
  1. inspect_repository
  2. fetch_changelog
  3. check_security_advisories
  4. run_risk_assessment
  5. run_safety_gate        — decision MUST be ALLOW_UPGRADE
  6. execute_upgrade        — status MUST be 'success'
  7. run_post_upgrade_validation — status MUST be 'PASSED'

Default behaviour: CREATE PR, DO NOT MERGE.
Auto-merge is not implemented in Phase 11.
"""

from __future__ import annotations

from strands import tool

from upgradepilot.config import load_config
from upgradepilot.github_pr import create_pull_request


@tool
def create_github_pr(
    repository_path: str,
    github_repo: str,
    dependency_name: str,
    old_version: str,
    new_version: str,
    ecosystem: str,
    safety_decision: dict,
    upgrade_result: dict,
    validation_result: dict,
    changelog_evidence: dict,
    security_evidence: dict,
    base_branch: str = "main",
) -> dict:
    """
    Create a GitHub pull request for an approved, validated dependency upgrade.

    This tool ONLY creates a PR when all three preconditions are met:
      - Safety Gate decision == ALLOW_UPGRADE
      - Upgrade execution status == 'success'
      - Validation status == 'PASSED'

    For BLOCK, REQUIRE_REVIEW, failed upgrades, or failed validation:
    → returns status='skipped' with no PR created.

    Default behaviour: CREATE PR, DO NOT MERGE.
    Human review and explicit merge action are always required.

    Authentication: GitHub token is read from config (env: GITHUB_TOKEN).
    The token is never logged or included in the output.

    Idempotent: if a PR for the same branch already exists, returns its URL
    without creating a duplicate.

    Args:
        repository_path:    Local path to the repository.
        github_repo:        GitHub repo in 'owner/repo' format.
        dependency_name:    Package name that was upgraded.
        old_version:        Version before upgrade.
        new_version:        Version after upgrade.
        ecosystem:          'python' | 'nodejs' | 'java'.
        safety_decision:    Full dict from run_safety_gate().
        upgrade_result:     Full dict from execute_upgrade().
        validation_result:  Full dict from run_post_upgrade_validation().
        changelog_evidence: Full dict from fetch_changelog().
        security_evidence:  Full dict from check_security_advisories().
        base_branch:        Target branch for the PR (default: 'main').

    Returns:
        A dict with keys:
          status      : created | skipped | already_exists | auth_error | error
          pr_url      : GitHub PR URL (if created or already_exists)
          pr_number   : PR number (if created or already_exists)
          branch_name : Branch used for the PR
          repository  : GitHub repository
          reason      : Human-readable explanation
          warnings    : Non-fatal issues encountered
    """
    config = load_config()

    result = create_pull_request(
        repository_path=repository_path,
        github_repo=github_repo,
        github_token=config.github_token,
        dependency_name=dependency_name,
        old_version=old_version,
        new_version=new_version,
        ecosystem=ecosystem,
        safety_decision=safety_decision or {},
        upgrade_result=upgrade_result or {},
        validation_result=validation_result or {},
        changelog_evidence=changelog_evidence or {},
        security_evidence=security_evidence or {},
        base_branch=base_branch,
    )

    return result.to_dict()
