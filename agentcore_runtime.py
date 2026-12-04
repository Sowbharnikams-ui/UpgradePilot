"""
UpgradePilot — Amazon Bedrock AgentCore Runtime Entry Point
Phase 13

This module wraps the existing UpgradePilot Strands agent as an
Amazon Bedrock AgentCore Runtime service.

It exposes the standard AgentCore /invocations endpoint via
BedrockAgentCoreApp and delegates all processing to the existing
create_agent() factory from Phase 2+.

Why this file lives at the project root:
  The agentcore CLI (CodeZip build) excludes the project's agentcore/
  config directory from the deployment artifact, so the entrypoint must
  sit outside it. agentcore/runtime.py loads this file, so local runs,
  tests, and the Dockerfile keep working unchanged.

AgentCore Runtime requirements:
  - POST /invocations  — agent processing endpoint
  - GET  /ping         — health-check endpoint
  - Runs on port 8080

Authentication:
  AWS credentials must be supplied at runtime via:
    - The IAM execution role attached to the AgentCore Runtime (deployed)
    - Or the standard boto3 credential chain (local)
  NEVER hardcode credentials here.

Local testing:
    python agentcore_runtime.py
    curl http://localhost:8080/ping
    curl -X POST http://localhost:8080/invocations \
         -H "Content-Type: application/json" \
         -d '{"prompt": "Inspect the repository at /my/repo for dependency upgrades"}'
"""

from __future__ import annotations

import logging
import os
import sys
import tempfile
from pathlib import Path

# Allow running without package installation. Locate the directory that
# contains src/upgradepilot — the project root locally, or the artifact
# root when deployed. Also works when executed via agentcore/runtime.py.
_HERE = Path(__file__).resolve().parent
for _candidate in (_HERE, _HERE.parent):
    _SRC = _candidate / "src"
    if (_SRC / "upgradepilot").is_dir():
        if str(_SRC) not in sys.path:
            sys.path.insert(0, str(_SRC))
        break

from bedrock_agentcore.runtime import BedrockAgentCoreApp

from upgradepilot.agent import create_agent
from upgradepilot.audit import AuditLog
from upgradepilot.config import load_config

# ── Logging ────────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [UpgradePilot] %(message)s",
)
logger = logging.getLogger("upgradepilot.agentcore")

# ── Audit log location ─────────────────────────────────────────────────────────
# AgentCore runs the deployment package from a read-only directory, so the
# default relative path (data/audit.db) cannot be written there, and each
# session runs in its own short-lived microVM. When the default location is not
# writable, the session's audit log is kept in the temp directory, and the
# records written during each invocation are returned to the caller in the
# response. agentcore/invoke_agent.py saves them in the caller's audit log,
# which the Streamlit dashboard reads.


def _is_writable(db_path: Path) -> bool:
    """True if SQLite can create or modify db_path (probes the real filesystem)."""
    probe = db_path.resolve().parent
    while not probe.exists():
        probe = probe.parent
    try:
        with tempfile.TemporaryFile(dir=probe):
            pass
        if db_path.exists():
            with open(db_path, "ab"):
                pass
    except OSError:
        return False
    return True


if not os.getenv("AUDIT_DB_PATH") and not _is_writable(Path("data/audit.db")):
    os.environ["AUDIT_DB_PATH"] = str(Path(tempfile.gettempdir()) / "upgradepilot" / "audit.db")


def _last_audit_id() -> int:
    """Highest audit row id before an invocation (0 if the log does not exist)."""
    path = Path(config.audit_db_path)
    if not path.exists():
        return 0
    try:
        latest = AuditLog(str(path)).recent(limit=1)
        return (latest[0].id or 0) if latest else 0
    except Exception as exc:  # noqa: BLE001 — auditing must never break a response
        logger.warning("Could not read audit log: %s", exc)
        return 0


def _audit_records_since(last_id: int) -> list[dict]:
    """Audit rows written after last_id, oldest first."""
    path = Path(config.audit_db_path)
    if not path.exists():
        return []
    try:
        entries = AuditLog(str(path)).recent(limit=50)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not read audit log: %s", exc)
        return []
    return [e.to_dict() for e in reversed(entries) if (e.id or 0) > last_id]

# ── AgentCore app ──────────────────────────────────────────────────────────────
app = BedrockAgentCoreApp()

# Initialise the UpgradePilot Strands agent once at startup.
# AWS credentials are resolved by boto3 credential chain at invocation time —
# not at construction time — so agent init succeeds even without credentials.
logger.info("Initialising UpgradePilot agent...")
config = load_config()
agent  = create_agent(config)
logger.info(
    "Agent ready. Model: %s  Tools: %s",
    config.bedrock_model_id,
    agent.tool_names,
)
logger.info("Audit log: %s", config.audit_db_path)


# ── Invocation handler ─────────────────────────────────────────────────────────

@app.entrypoint
def invoke(payload: dict) -> dict:
    """
    Process an UpgradePilot request via Amazon Bedrock AgentCore.

    Expected payload:
        {"prompt": "<user request>"}

    Returns:
        {"result": "<agent response text>", "stop_reason": "<stop reason>",
         "audit_records": [<audit log rows written during this invocation>]}

    The agent has access to all nine UpgradePilot tools:
        inspect_repository, fetch_changelog, check_security_advisories,
        run_risk_assessment, run_safety_gate, execute_upgrade,
        run_post_upgrade_validation, create_github_pr, log_upgrade_run

    Safety constraints from Phase 8 are always enforced — the Safety Gate
    cannot be bypassed regardless of the prompt.
    """
    prompt = (payload or {}).get("prompt", "")
    if not prompt or not prompt.strip():
        logger.warning("Empty prompt received")
        return {
            "result": (
                "Please provide a prompt. Example: "
                "'Inspect repository at /path/to/repo for dependency upgrades'"
            ),
            "error": "empty_prompt",
        }

    logger.info("Invoking agent with prompt (first 120 chars): %s", prompt[:120])
    last_audit_id = _last_audit_id()

    try:
        result = agent(prompt)

        # Extract text from AgentResult
        content = result.message.get("content", [])
        response_text = "\n".join(
            block["text"]
            for block in content
            if isinstance(block, dict) and "text" in block
        )

        return {
            "result":        response_text,
            "stop_reason":   result.stop_reason,
            "audit_records": _audit_records_since(last_audit_id),
        }

    except Exception as exc:  # noqa: BLE001
        logger.error("Agent invocation failed: %s: %s", type(exc).__name__, exc)
        return {
            "result": f"Agent invocation failed: {type(exc).__name__}: {exc}",
            "error":  type(exc).__name__,
            "audit_records": _audit_records_since(last_audit_id),
        }


# ── Local entry point ──────────────────────────────────────────────────────────
if __name__ == "__main__":
    port = int(os.getenv("PORT", "8080"))
    logger.info("Starting UpgradePilot AgentCore Runtime on port %d", port)
    app.run()
