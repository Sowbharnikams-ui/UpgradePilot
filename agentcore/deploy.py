"""
UpgradePilot — AgentCore Deployment Script (Phase 13)

Deploys the UpgradePilot container image to Amazon Bedrock AgentCore Runtime
using the boto3 bedrock-agentcore-control API (Method B — Manual Deployment).

PREREQUISITES before running this script:
  1. AWS credentials configured (env vars, ~/.aws/credentials, or IAM role).
  2. An ECR repository created for the image.
  3. The container image built and pushed to ECR:
       docker buildx build --platform linux/arm64 -t upgradepilot:latest --load .
       aws ecr get-login-password --region <REGION> | \
         docker login --username AWS --password-stdin \
         <ACCOUNT_ID>.dkr.ecr.<REGION>.amazonaws.com
       docker tag upgradepilot:latest \
         <ACCOUNT_ID>.dkr.ecr.<REGION>.amazonaws.com/upgradepilot:latest
       docker push <ACCOUNT_ID>.dkr.ecr.<REGION>.amazonaws.com/upgradepilot:latest
  4. An IAM Role with:
       - AmazonBedrockAgentCoreExecutionRolePolicy (or equivalent)
       - bedrock:InvokeModel for Amazon Nova 2 Lite
     Set the ARN as AGENTCORE_ROLE_ARN environment variable.

Usage:
    export AWS_REGION=us-east-1
    export AGENTCORE_ECR_URI=<ACCOUNT_ID>.dkr.ecr.us-east-1.amazonaws.com/upgradepilot:latest
    export AGENTCORE_ROLE_ARN=arn:aws:iam::<ACCOUNT_ID>:role/UpgradePilotAgentCoreRole
    python agentcore/deploy.py

NEVER hardcode credentials, account IDs, or role ARNs in this file.
"""

from __future__ import annotations

import json
import os
import sys

_REQUIRED_ENV = ("AWS_REGION", "AGENTCORE_ECR_URI", "AGENTCORE_ROLE_ARN")


def _check_prerequisites() -> dict[str, str]:
    """Validate required environment variables are set (not their values)."""
    missing = [k for k in _REQUIRED_ENV if not os.getenv(k)]
    if missing:
        print("ERROR: Missing required environment variables:")
        for k in missing:
            print(f"  - {k}")
        print("\nSee agentcore/deploy.py docstring for setup instructions.")
        sys.exit(1)
    return {k: os.environ[k] for k in _REQUIRED_ENV}


def deploy() -> dict:
    """
    Create or update the UpgradePilot AgentCore Runtime.
    Returns the full response dict from create_agent_runtime.
    """
    env = _check_prerequisites()
    region      = env["AWS_REGION"]
    ecr_uri     = env["AGENTCORE_ECR_URI"]
    role_arn    = env["AGENTCORE_ROLE_ARN"]
    agent_name  = os.getenv("AGENTCORE_AGENT_NAME", "upgradepilot")

    try:
        import boto3
    except ImportError:
        print("ERROR: boto3 is not installed. Run: pip install -r requirements.txt")
        sys.exit(1)

    print(f"Deploying UpgradePilot to AgentCore Runtime...")
    print(f"  Region    : {region}")
    print(f"  Agent name: {agent_name}")
    print(f"  Image     : {ecr_uri}")
    print(f"  Role ARN  : {role_arn[:40]}...  [truncated for security]")

    client = boto3.client("bedrock-agentcore-control", region_name=region)

    response = client.create_agent_runtime(
        agentRuntimeName=agent_name,
        description=(
            "UpgradePilot — AI Dependency Release Engineer. "
            "Assesses upgrade risk and executes controlled dependency upgrades."
        ),
        agentRuntimeArtifact={
            "containerConfiguration": {
                "containerUri": ecr_uri,
            }
        },
        networkConfiguration={"networkMode": "PUBLIC"},
        roleArn=role_arn,
    )

    print("\n✅ AgentCore Runtime created successfully!")
    print(f"  ARN    : {response['agentRuntimeArn']}")
    print(f"  Status : {response.get('status', 'unknown')}")
    print(f"\nSave this ARN as AGENTCORE_RUNTIME_ARN for invocation.")

    # Write ARN to a local (gitignored) file for convenience
    arn_file = "agentcore/.runtime_arn"
    with open(arn_file, "w") as f:
        f.write(response["agentRuntimeArn"])
    print(f"ARN saved to {arn_file} (gitignored).")

    return response


if __name__ == "__main__":
    deploy()
