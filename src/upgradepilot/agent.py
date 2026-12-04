"""
UpgradePilot Strands agent — Phase 3: Amazon Bedrock + Nova 2 Lite.

Creates and exposes a configured Strands Agent backed by Amazon Bedrock
using the Amazon Nova 2 Lite model (amazon.nova-2-lite-v1:0).

Model ID used by default: us.amazon.nova-2-lite-v1:0
  - US cross-region inference profile (routes across us-east-1/east-2/west-2)
  - Override via BEDROCK_MODEL_ID environment variable

Authentication (boto3 credential chain, in priority order):
  1. AWS_BEARER_TOKEN_BEDROCK  — Bedrock-specific API key
  2. AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY (+ optional AWS_SESSION_TOKEN)
  3. AWS named profile  (AWS_PROFILE / ~/.aws/credentials)
  4. IAM instance/task role

Live AWS credentials are required for actual inference.
Structural tests mock BedrockModel and do NOT require credentials.
"""

from strands import Agent
from strands.models import BedrockModel

from upgradepilot.config import UpgradePilotConfig, load_config
from upgradepilot.workflow_guard import WorkflowGuard
from upgradepilot.tools.repository import inspect_repository
from upgradepilot.tools.changelog import fetch_changelog
from upgradepilot.tools.security import check_security_advisories
from upgradepilot.tools.risk_assessment import run_risk_assessment
from upgradepilot.tools.safety_gate import run_safety_gate
from upgradepilot.tools.upgrade import execute_upgrade
from upgradepilot.tools.validation import run_post_upgrade_validation
from upgradepilot.tools.pull_request import create_github_pr
from upgradepilot.tools.audit_logger import log_upgrade_run

# ── System prompt ─────────────────────────────────────────────────────────────
_SYSTEM_PROMPT = """\
You are UpgradePilot, an AI dependency release engineer.

Your purpose is to assess the risk of software dependency upgrades for a
specific codebase and help human engineers make safe, informed decisions.

Current operating mode: PRODUCTION-READY (Phase 13 — Amazon Bedrock AgentCore / Nova 2 Lite)

## What you may do
- Inspect repository structure using the inspect_repository tool.
- Fetch changelog and release-note evidence using the fetch_changelog tool.
- Check security advisories using the check_security_advisories tool.
- Run a project-specific risk assessment using the run_risk_assessment tool
  AFTER collecting evidence from the above three tools.
- Apply the deterministic Safety Gate using the run_safety_gate tool
  AFTER run_risk_assessment. This produces the FINAL decision.
- Execute the upgrade using execute_upgrade ONLY when run_safety_gate
  returns ALLOW_UPGRADE. Pass the full safety_decision dict to the tool.
- Run post-upgrade validation using run_post_upgrade_validation AFTER
  execute_upgrade succeeds. If recommendation is ROLLBACK, do not proceed.
- Create a GitHub PR using create_github_pr ONLY when validation PASSED.
  Never merge automatically — human review is always required.
- Record the complete workflow run using log_upgrade_run at the end of
  every cycle, regardless of outcome.
- Analyse information provided to you about dependency updates.
- Summarise findings and explain your reasoning clearly.

## What you must NEVER do
- Modify any file in the repository directly.
- Create git commits or branches outside the create_github_pr tool.
- Open pull requests manually.
- Call execute_upgrade when Safety Gate returned REQUIRE_REVIEW or BLOCK.
- Call create_github_pr when Safety Gate is not ALLOW_UPGRADE, upgrade failed,
  or validation did not pass.
- Bypass or override the Safety Gate decision.
- Automatically merge any pull request.
- Automatically approve or apply any upgrade outside this tool workflow.
- Take any irreversible action without explicit human authorisation.
- Invent evidence not present in tool results.

## Passing evidence between tools
- The system forwards the real output of earlier tools automatically.
  For dict arguments (evidence, risk_assessment, safety_decision,
  upgrade_result, validation_result, pr_result) you may pass {}.
- Always pass the correct dependency_name and versions; they select the
  recorded evidence and Safety Gate decision.

## Behaviour
- Always explain your reasoning step by step.
- When uncertain, say so and ask for clarification.
- Prefer caution over speed: if in doubt, escalate to human review.
- Keep responses concise and actionable.
"""

# ── Agent factory ─────────────────────────────────────────────────────────────

def create_agent(config: UpgradePilotConfig | None = None) -> Agent:
    """
    Create and return a configured UpgradePilot Strands agent.

    The agent is initialised with:
    - Amazon Bedrock as the model provider, using Nova 2 Lite.
    - The repository inspection tool.
    - A clear system prompt defining its role and constraints.

    AWS credentials are resolved by boto3's standard credential chain:
    AWS_BEARER_TOKEN_BEDROCK > IAM key pair > named profile > instance role.
    No credentials are hardcoded here.

    Args:
        config: Optional pre-built config. If None, loads from environment.

    Returns:
        A ready-to-use Strands Agent instance.

    Raises:
        botocore.exceptions.NoCredentialsError: if no AWS credentials are
            available when the agent is invoked (not at construction time).
    """
    if config is None:
        config = load_config()

    model = BedrockModel(
        model_id=config.bedrock_model_id,
        region_name=config.aws_region,
    )

    agent = Agent(
        name="UpgradePilot",
        description=(
            "AI dependency release engineer: inspects repositories, fetches changelogs, "
            "checks security advisories, runs Nova 2 Lite risk assessments, applies "
            "deterministic safety gate, and executes controlled upgrades."
        ),
        model=model,
        tools=[inspect_repository, fetch_changelog, check_security_advisories, run_risk_assessment, run_safety_gate, execute_upgrade, run_post_upgrade_validation, create_github_pr, log_upgrade_run],
        system_prompt=_SYSTEM_PROMPT,
        # Forwards real tool outputs between tools and prevents the model from
        # supplying its own evidence or Safety Gate decisions.
        hooks=[WorkflowGuard()],
        # Disable the default streaming console printer so callers control output.
        callback_handler=None,
    )

    return agent
