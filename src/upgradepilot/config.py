"""
UpgradePilot configuration loader.

Reads settings from environment variables (populated via .env).
Phase 3: connects the Strands agent to Amazon Bedrock with Nova 2 Lite.
Real Bedrock credentials are only required for live inference runs.

Model IDs for Amazon Nova 2 Lite (confirmed Dec 2025):
  In-region   : amazon.nova-2-lite-v1:0
  US cross-region : us.amazon.nova-2-lite-v1:0   ← default (recommended)
  Global      : global.amazon.nova-2-lite-v1:0

Authentication options (in priority order, handled by boto3/botocore):
  1. AWS_BEARER_TOKEN_BEDROCK — Bedrock-specific long-term API key
  2. AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY (+ optional AWS_SESSION_TOKEN)
  3. AWS named profile (AWS_PROFILE env var or ~/.aws/credentials)
  4. IAM instance/task role (when running on AWS infrastructure)
"""

import os
from dataclasses import dataclass, field


@dataclass
class UpgradePilotConfig:
    """All runtime configuration for UpgradePilot."""

    # ── Amazon Bedrock ────────────────────────────────────────────────────────
    aws_region: str = field(default_factory=lambda: os.getenv("AWS_REGION", "us-east-1"))

    # Default: US cross-region inference profile for Nova 2 Lite.
    # This routes across us-east-1/us-east-2/us-west-2 for best availability.
    # Override with BEDROCK_MODEL_ID env var if you need in-region or global.
    bedrock_model_id: str = field(
        default_factory=lambda: os.getenv(
            "BEDROCK_MODEL_ID", "us.amazon.nova-2-lite-v1:0"
        )
    )

    # ── GitHub ────────────────────────────────────────────────────────────────
    github_token: str = field(default_factory=lambda: os.getenv("GITHUB_TOKEN", ""))
    github_org: str = field(default_factory=lambda: os.getenv("GITHUB_ORG", ""))

    # ── Agent behaviour ───────────────────────────────────────────────────────
    allow_auto_merge: bool = field(
        default_factory=lambda: os.getenv("ALLOW_AUTO_MERGE", "false").lower() == "true"
    )
    log_level: str = field(default_factory=lambda: os.getenv("LOG_LEVEL", "INFO"))

    # ── Storage ───────────────────────────────────────────────────────────────
    audit_db_path: str = field(
        default_factory=lambda: os.getenv("AUDIT_DB_PATH", "data/audit.db")
    )


def load_config() -> UpgradePilotConfig:
    """
    Load configuration from environment variables.

    Tries to load a .env file from the project root if present,
    but never raises if it is missing (e.g. in CI environments).
    """
    try:
        from dotenv import load_dotenv
        from pathlib import Path

        env_path = Path(__file__).resolve().parent.parent.parent / ".env"
        if env_path.exists():
            load_dotenv(dotenv_path=env_path)
    except ImportError:
        pass  # python-dotenv not available — env vars must be set externally

    return UpgradePilotConfig()
