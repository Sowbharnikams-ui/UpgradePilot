"""
UpgradePilot — AgentCore Invocation Script (Phase 13)

Tests an already-deployed UpgradePilot AgentCore Runtime endpoint.

Usage:
    export AWS_REGION=us-east-1
    export AGENTCORE_RUNTIME_ARN=arn:aws:bedrock-agentcore:us-east-1:<account>:runtime/upgradepilot-<suffix>
    python agentcore/invoke_agent.py

NEVER hardcode credentials or ARNs in this file.
"""

from __future__ import annotations

import json
import os
import sys
import uuid


def _store_audit_records(records: list, session_id: str) -> int:
    """
    Save audit records returned by the deployed runtime into the local audit
    log (the database the Streamlit dashboard reads). Returns the number saved.
    """
    import dataclasses
    from pathlib import Path

    src = Path(__file__).resolve().parent.parent / "src"
    if str(src) not in sys.path:
        sys.path.insert(0, str(src))
    from upgradepilot.audit import AuditEntry, AuditLog
    from upgradepilot.config import load_config

    names = {f.name for f in dataclasses.fields(AuditEntry)} - {"id"}
    log = AuditLog(load_config().audit_db_path)
    saved = 0
    for rec in records:
        if not isinstance(rec, dict):
            continue
        fields = {k: rec[k] for k in names if rec.get(k) is not None}
        fields["dependency"] = str(fields.get("dependency", ""))
        fields["confidence"] = float(fields.get("confidence") or 0.0)
        note = f"Deployed run on AgentCore (session {session_id}). {fields.get('notes', '')}"
        fields["notes"] = note.strip()[:500]
        log.record(AuditEntry(**fields))
        saved += 1
    return saved


def invoke(prompt: str | None = None) -> dict:
    """Invoke the deployed UpgradePilot agent and return the parsed response."""
    region  = os.getenv("AWS_REGION", "us-east-1")
    runtime_arn = os.getenv("AGENTCORE_RUNTIME_ARN")

    if not runtime_arn:
        # Try to read from local file written by deploy.py
        arn_file = "agentcore/.runtime_arn"
        if os.path.exists(arn_file):
            with open(arn_file) as f:
                runtime_arn = f.read().strip()
        else:
            print(
                "ERROR: AGENTCORE_RUNTIME_ARN environment variable not set.\n"
                "Run deploy.py first, or set the variable manually."
            )
            sys.exit(1)

    if not prompt:
        prompt = (
            "Hello! Please confirm you are UpgradePilot and list the tools available to you."
        )

    session_id = str(uuid.uuid4()).replace("-", "") + "00000"  # >= 33 chars required

    try:
        import boto3
    except ImportError:
        print("ERROR: boto3 is not installed.")
        sys.exit(1)

    payload = json.dumps({"prompt": prompt}).encode()

    print(f"Invoking UpgradePilot AgentCore Runtime...")
    print(f"  Region      : {region}")
    print(f"  Runtime ARN : {runtime_arn[:60]}...")
    print(f"  Session ID  : {session_id}")
    print(f"  Prompt      : {prompt[:100]}")

    client = boto3.client("bedrock-agentcore", region_name=region)

    response = client.invoke_agent_runtime(
        agentRuntimeArn=runtime_arn,
        runtimeSessionId=session_id,
        payload=payload,
        qualifier="DEFAULT",
    )

    body = response["response"].read()
    result = json.loads(body)

    shown = {k: v for k, v in result.items() if k != "audit_records"} if isinstance(result, dict) else result
    print("\nAgent response received:")
    print(json.dumps(shown, indent=2, default=str)[:2000])

    records = result.get("audit_records") if isinstance(result, dict) else None
    if records:
        saved = _store_audit_records(records, session_id)
        print(f"\nAudit records saved to the local audit log: {saved}")
    return result


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # Windows consoles: never crash on output
    prompt = sys.argv[1] if len(sys.argv) > 1 else None
    invoke(prompt)
