# UpgradePilot — Amazon Bedrock AgentCore Deployment Container
# Platform: linux/arm64  (required by AgentCore Runtime)
#
# Build:
#   docker buildx build --platform linux/arm64 -t upgradepilot:latest --load .
#
# Test locally:
#   docker run --platform linux/arm64 -p 8080:8080 \
#     -e AWS_ACCESS_KEY_ID="$env:AWS_ACCESS_KEY_ID" \
#     -e AWS_SECRET_ACCESS_KEY="$env:AWS_SECRET_ACCESS_KEY" \
#     -e AWS_REGION="us-east-1" \
#     -e BEDROCK_MODEL_ID="us.amazon.nova-2-lite-v1:0" \
#     upgradepilot:latest
#
# NEVER hardcode AWS credentials in this file or any environment it builds.
# Use IAM Role (preferred) or environment variables at runtime only.

FROM --platform=linux/arm64 python:3.13-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    && rm -rf /var/lib/apt/lists/*

# Copy dependency manifests first for layer caching
COPY requirements.txt requirements-agentcore.txt ./

# Install all dependencies
RUN pip install --no-cache-dir -r requirements.txt -r requirements-agentcore.txt

# Copy source code
COPY src/ ./src/
COPY agentcore/ ./agentcore/
COPY main.py ./

# Create data directory for audit log
RUN mkdir -p /app/data

# Expose AgentCore Runtime port
EXPOSE 8080

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8080/ping')" || exit 1

# Run UpgradePilot AgentCore Runtime
CMD ["python", "agentcore/runtime.py"]
