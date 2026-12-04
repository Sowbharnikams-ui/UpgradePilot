"""
UpgradePilot — AgentCore runtime loader (Phase 13).

The real runtime code lives in ../agentcore_runtime.py, because the agentcore
CLI excludes this agentcore/ config directory from the deployment artifact.

This file executes that module in its own namespace, so existing usage keeps
working unchanged:
    python agentcore/runtime.py        (local run, Dockerfile CMD)
    module.app / module.invoke / module.agent   (tests)
"""

from pathlib import Path

_RUNTIME = Path(__file__).resolve().parent.parent / "agentcore_runtime.py"
exec(compile(_RUNTIME.read_text(encoding="utf-8"), str(_RUNTIME), "exec"), globals())
