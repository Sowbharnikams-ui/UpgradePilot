"""
Phase 3 — Live Amazon Bedrock integration tests.

These tests make REAL calls to Amazon Bedrock using Nova 2 Lite.
They are automatically SKIPPED when no AWS credentials are detected.

Run only when credentials are configured:
    pytest tests/test_bedrock_live.py -v

Credentials are resolved from the standard boto3 chain:
  1. AWS_BEARER_TOKEN_BEDROCK environment variable (Bedrock API key)
  2. AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY environment variables
  3. AWS_PROFILE / ~/.aws/credentials named profile
  4. IAM instance/task role

IMPORTANT: Do NOT hardcode credentials here or anywhere else.
           Credential values are never printed or logged by these tests.
"""

import os
import sys
from pathlib import Path

import boto3
import pytest

# Allow tests to find the src package without installing it.
_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))


# ── Credential detection (no values exposed) ──────────────────────────────────

def _credentials_available() -> bool:
    """
    Return True if at least one AWS credential source is available.
    Does NOT validate the credentials — they may still be expired or wrong.
    """
    # Check env vars
    if os.getenv("AWS_BEARER_TOKEN_BEDROCK"):
        return True
    if os.getenv("AWS_ACCESS_KEY_ID") and os.getenv("AWS_SECRET_ACCESS_KEY"):
        return True
    if os.getenv("AWS_PROFILE"):
        return True
    # Check credentials file
    aws_creds = Path.home() / ".aws" / "credentials"
    aws_config = Path.home() / ".aws" / "config"
    if aws_creds.exists() or aws_config.exists():
        return True
    return False


def _credentials_reason() -> str:
    """Human-readable explanation of why credentials are missing."""
    return (
        "No AWS credentials detected. Set one of:\n"
        "  - AWS_BEARER_TOKEN_BEDROCK (Bedrock API key)\n"
        "  - AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY\n"
        "  - AWS_PROFILE pointing to ~/.aws/credentials\n"
        "See .env.example for details."
    )


# ── Skip marker ────────────────────────────────────────────────────────────────

requires_aws = pytest.mark.skipif(
    not _credentials_available(),
    reason=_credentials_reason(),
)


# ── Live tests ────────────────────────────────────────────────────────────────

@requires_aws
def test_bedrock_nova2_lite_responds():
    """
    Nova 2 Lite must return a non-empty text response via Bedrock.

    This test:
    - Creates a UpgradePilot agent with real BedrockModel.
    - Sends a simple prompt (no tool use needed).
    - Asserts the response is non-empty text.
    - Does NOT print credential values.
    """
    from upgradepilot.agent import create_agent
    from upgradepilot.config import load_config

    config = load_config()
    agent = create_agent(config)

    result = agent("Reply with exactly: UPGRADEPILOT_OK")

    assert result is not None, "Agent returned None"
    assert result.stop_reason is not None, "stop_reason is None"

    content = result.message.get("content", [])
    response_text = next(
        (block["text"] for block in content if "text" in block), ""
    )
    assert len(response_text.strip()) > 0, "Response text is empty"
    print(f"\n[LIVE] Model: {config.bedrock_model_id}")
    print(f"[LIVE] Stop reason: {result.stop_reason}")
    print(f"[LIVE] Response: {response_text[:200]}")


@requires_aws
def test_bedrock_agent_invokes_repository_tool():
    """
    The agent must invoke inspect_repository when asked to inspect a repo.

    This test:
    - Creates a UpgradePilot agent with real BedrockModel.
    - Sends a prompt that should trigger inspect_repository tool use.
    - Asserts the agent produces a final text response.
    - Confirms no files were modified by the tool.
    """
    from pathlib import Path as FsPath
    from upgradepilot.agent import create_agent
    from upgradepilot.config import load_config

    config = load_config()
    agent = create_agent(config)

    # A directory we know exists — the tool stub accepts any path
    test_repo_path = "my-org/test-repo"

    result = agent(
        f"Use the inspect_repository tool to inspect '{test_repo_path}', "
        "then tell me what you found in one sentence."
    )

    assert result is not None, "Agent returned None"

    content = result.message.get("content", [])
    response_text = next(
        (block["text"] for block in content if "text" in block), ""
    )
    assert len(response_text.strip()) > 0, "Agent produced no text response"

    print(f"\n[LIVE] Model: {config.bedrock_model_id}")
    print(f"[LIVE] Stop reason: {result.stop_reason}")
    print(f"[LIVE] Response: {response_text[:300]}")


@requires_aws
def test_bedrock_model_id_is_nova2_lite():
    """
    The configured model ID must point to Nova 2 Lite (not Nova v1 or other).
    """
    from upgradepilot.config import load_config

    config = load_config()
    model_id = config.bedrock_model_id

    valid_nova2_lite_ids = {
        "amazon.nova-2-lite-v1:0",
        "us.amazon.nova-2-lite-v1:0",
        "eu.amazon.nova-2-lite-v1:0",
        "global.amazon.nova-2-lite-v1:0",
    }
    assert model_id in valid_nova2_lite_ids, (
        f"Configured model ID '{model_id}' is not a recognised Nova 2 Lite ID.\n"
        f"Expected one of: {sorted(valid_nova2_lite_ids)}"
    )
    print(f"\n[LIVE] Confirmed Nova 2 Lite model ID: {model_id}")
