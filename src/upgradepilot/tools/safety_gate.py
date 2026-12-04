"""
Safety gate Strands tool — Phase 8.

Wraps upgradepilot.safety.evaluate() as a Strands @tool so the
UpgradePilot agent can invoke it as the final step before any upgrade action.

The agent should call this tool AFTER:
  1. inspect_repository
  2. fetch_changelog
  3. check_security_advisories
  4. run_risk_assessment

and pass the outputs of all four tools as arguments.

The gate's decision is FINAL and deterministic.  The agent must present it
to the user and may NEVER override or bypass it.
"""

from __future__ import annotations

from strands import tool

from upgradepilot.safety import SafetyPolicy, evaluate


@tool
def run_safety_gate(
    risk_assessment: dict,
    security_evidence: dict,
    repo_evidence: dict,
    changelog_evidence: dict,
) -> dict:
    """
    Apply the deterministic Safety Gate to a Phase 7 risk assessment.

    This is the final, authoritative decision step before any upgrade action.
    The gate applies a configurable, code-enforced policy that can BLOCK an
    upgrade even when Nova 2 Lite recommends it.

    Call this tool LAST, after inspect_repository, fetch_changelog,
    check_security_advisories, and run_risk_assessment have all been called.
    Pass their outputs directly as arguments.

    Key safety rules enforced deterministically (cannot be overridden by model):
      - Target version still vulnerable → BLOCK
      - Upgrade introduces new CVEs → BLOCK
      - CRITICAL risk level → BLOCK
      - Model output had parse errors → BLOCK
      - UNKNOWN risk, HIGH risk, MEDIUM risk → REQUIRE_REVIEW
      - Breaking changes present → REQUIRE_REVIEW
      - Confidence below threshold → REQUIRE_REVIEW
      - All evidence missing → REQUIRE_REVIEW
      - Model recommended REVIEW/BLOCK → REQUIRE_REVIEW

    This tool is read-only. It never modifies files, installs packages,
    creates commits, or applies upgrades.

    Args:
        risk_assessment:    Output dict from run_risk_assessment().
        security_evidence:  Output dict from check_security_advisories().
        repo_evidence:      Output dict from inspect_repository().
        changelog_evidence: Output dict from fetch_changelog().

    Returns:
        A dict representation of SafetyDecision with keys:
          decision         : ALLOW_UPGRADE | REQUIRE_REVIEW | BLOCK
          reason           : Primary human-readable reason
          risk_level       : Risk level from assessment
          confidence       : Confidence score from assessment
          policy_checks    : Ordered list of every check performed (audit log)
          requires_human   : True for REQUIRE_REVIEW and BLOCK
          auto_merge_allowed: True only for ALLOW_UPGRADE with policy enabled
          dependency       : Package name
          ecosystem        : Package ecosystem
          current_version  : Version currently in use
          target_version   : Version being evaluated
    """
    policy = SafetyPolicy()

    decision = evaluate(
        risk_assessment=risk_assessment or {},
        security_evidence=security_evidence or {},
        repo_evidence=repo_evidence or {},
        changelog_evidence=changelog_evidence or {},
        policy=policy,
    )

    return decision.to_dict()
