"""
UpgradePilot — AI Dependency Release Engineer
Entry point for the application.

Phase 3: connects the Strands agent to Amazon Bedrock using
Amazon Nova 2 Lite (us.amazon.nova-2-lite-v1:0).

Running this file requires live AWS credentials. See .env.example
for configuration options. Structural tests in tests/test_agent.py
do NOT require credentials.
"""

import sys
from pathlib import Path

# Allow running main.py from the project root without installing the package.
sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))


def _check_credentials() -> dict:
    """
    Detect which AWS credential sources are configured.
    Returns a dict of {source_name: bool} without exposing values.
    """
    import os
    aws_dir = Path.home() / ".aws"
    return {
        "AWS_BEARER_TOKEN_BEDROCK env var": bool(os.getenv("AWS_BEARER_TOKEN_BEDROCK")),
        "AWS_ACCESS_KEY_ID env var":        bool(os.getenv("AWS_ACCESS_KEY_ID")),
        "AWS_PROFILE env var":              bool(os.getenv("AWS_PROFILE")),
        "~/.aws/credentials file":          (aws_dir / "credentials").exists(),
        "~/.aws/config file":               (aws_dir / "config").exists(),
    }


def main() -> None:
    print("UpgradePilot — AI Dependency Release Engineer")
    print("Phase 3: Amazon Bedrock + Nova 2 Lite\n")

    from upgradepilot.agent import create_agent
    from upgradepilot.config import load_config

    # ── Load and display config ───────────────────────────────────────────────
    print("Loading configuration...")
    config = load_config()
    print(f"  AWS region     : {config.aws_region}")
    print(f"  Bedrock model  : {config.bedrock_model_id}")
    print(f"  Auto-merge     : {config.allow_auto_merge}")
    print()

    # ── Show credential source availability (no values) ───────────────────────
    creds = _check_credentials()
    print("AWS credential sources detected:")
    any_cred = False
    for source, available in creds.items():
        status = "YES" if available else "no"
        print(f"  {source:<40}: {status}")
        if available:
            any_cred = True
    print()

    if not any_cred:
        print(
            "No AWS credentials found. Live Bedrock inference will fail.\n"
            "To run the live test, configure credentials in .env (see .env.example).\n"
            "Structural tests (pytest tests/test_agent.py) do not require credentials.\n"
        )

    # ── Initialise agent ──────────────────────────────────────────────────────
    print("Initialising UpgradePilot agent...")
    agent = create_agent(config)
    print("  Agent ready.")
    print(f"  Model         : {config.bedrock_model_id}")
    print(f"  Registered tools: {agent.tool_names}")
    print()

    # ── Send test request ─────────────────────────────────────────────────────
    prompt = (
        "Please use the inspect_repository tool to inspect the repository "
        "'my-org/my-repo', then provide a brief summary of what you found "
        "and whether it looks safe to proceed with a dependency upgrade."
    )
    print(f"Sending request to agent:\n  \"{prompt}\"\n")
    print("-" * 60)

    try:
        result = agent(prompt)
        print("-" * 60)
        print("\nAgent response (Nova 2 Lite via Amazon Bedrock):")
        print()
        content = result.message.get("content", [])
        response_text = next(
            (block["text"] for block in content if "text" in block),
            "(no text in response)"
        )
        print(response_text)
        print(f"\nStop reason : {result.stop_reason}")
        print(f"Model used  : {config.bedrock_model_id}")

    except Exception as exc:
        print("-" * 60)
        exc_name = type(exc).__name__
        exc_msg  = str(exc)

        if "NoCredentialsError" in exc_name or "NoCredentials" in exc_msg:
            print(
                "\n[No credentials] AWS credentials are not configured.\n"
                "Set one of the following (see .env.example for details):\n"
                "  - AWS_BEARER_TOKEN_BEDROCK\n"
                "  - AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY\n"
                "  - AWS_PROFILE pointing to ~/.aws/credentials\n"
            )
        elif "AccessDenied" in exc_msg or "UnauthorizedClientException" in exc_msg:
            print(
                "\n[Access denied] Credentials found but Bedrock access is denied.\n"
                "Ensure the IAM principal has bedrock:InvokeModel permission and\n"
                f"that model access is enabled for {config.bedrock_model_id} in\n"
                f"the AWS console (region: {config.aws_region}).\n"
            )
        elif "ValidationException" in exc_msg or "ResourceNotFoundException" in exc_msg:
            print(
                f"\n[Model error] The model ID '{config.bedrock_model_id}' was rejected.\n"
                "Check BEDROCK_MODEL_ID in your .env file.\n"
                "Valid IDs: amazon.nova-2-lite-v1:0 | us.amazon.nova-2-lite-v1:0\n"
                f"Raw error: {exc_name}: {exc_msg}\n"
            )
        else:
            print(f"\nAgent invocation failed: {exc_name}: {exc_msg}\n")
            raise


if __name__ == "__main__":
    main()
