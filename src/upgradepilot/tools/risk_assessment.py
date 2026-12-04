"""
Risk assessment Strands tool — Phase 7.

Wraps upgradepilot.risk.assess_upgrade_risk() as a Strands @tool so the
UpgradePilot agent can invoke it autonomously when the user asks for a
project-specific risk assessment.

The agent supplies evidence it has already collected via the other three
tools (inspect_repository, fetch_changelog, check_security_advisories) as
JSON-serialisable dicts.  Those dicts are passed straight through to the
risk module; no re-fetching happens here.

CONSTRAINTS (same as risk.py):
  - Never modifies repository files.
  - Never creates commits, branches, or pull requests.
  - Never approves or auto-applies any upgrade.
  - Nova's output is advisory; Phase 8 deterministic gate acts on it.
"""

from __future__ import annotations

from typing import Any

from strands import tool

from upgradepilot.config import load_config
from upgradepilot.risk import assess_upgrade_risk


@tool
def run_risk_assessment(
    dependency_name: str,
    ecosystem: str,
    current_version: str,
    target_version: str,
    repo_evidence: dict,
    changelog_evidence: dict,
    security_evidence: dict,
) -> dict:
    """
    Perform a project-specific risk assessment for a dependency upgrade using
    Amazon Nova 2 Lite via Amazon Bedrock.

    Call this tool AFTER collecting evidence with inspect_repository,
    fetch_changelog, and check_security_advisories. Pass their outputs
    directly as the evidence arguments. The model will reason over the
    evidence and return a structured assessment.

    This tool is read-only. It never modifies files, installs packages,
    creates commits, or approves upgrades. The returned assessment is
    advisory only; a deterministic safety gate (Phase 8) makes the final
    action decision.

    Args:
        dependency_name:    Package name. Java: use groupId:artifactId.
        ecosystem:          One of 'python', 'nodejs', or 'java'.
        current_version:    Version currently in use.
        target_version:     Candidate upgrade version.
        repo_evidence:      Output dict from inspect_repository(), or {}.
        changelog_evidence: Output dict from fetch_changelog(), or {}.
        security_evidence:  Output dict from check_security_advisories(), or {}.

    Returns:
        A dict representation of RiskAssessment with keys:
          risk_level             : LOW | MEDIUM | HIGH | CRITICAL | UNKNOWN
          confidence             : float 0.0–1.0
          recommendation         : UPGRADE | REVIEW | BLOCK | INSUFFICIENT_EVIDENCE
          security_impact        : concise string
          breaking_changes       : list[str]
          affected_project_areas : list[str]
          affected_apis          : list[str]
          evidence               : list[str] — traceable facts used
          reasoning_summary      : str (max ~2000 chars)
          uncertainties          : list[str]
          model_id               : Bedrock model ID used
          parse_warnings         : list of non-fatal validation issues
    """
    config = load_config()

    assessment = assess_upgrade_risk(
        dependency_name=dependency_name,
        ecosystem=ecosystem,
        current_version=current_version,
        target_version=target_version,
        repo_evidence=repo_evidence or {},
        changelog_evidence=changelog_evidence or {},
        security_evidence=security_evidence or {},
        model_id=config.bedrock_model_id,
        region_name=config.aws_region,
    )

    return assessment.to_dict()
