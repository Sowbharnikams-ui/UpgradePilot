"""
Workflow guard — forwards tool-produced evidence between UpgradePilot tools.

Why this exists
---------------
The agent's tools hand large dicts to each other (changelog evidence →
risk assessment → Safety Gate decision → upgrade → PR → audit log). In live
runs, Nova 2 Lite called the evidence tools correctly but then passed empty
``{}`` dicts to run_risk_assessment and run_safety_gate instead of copying
the large results. Every workflow therefore failed safe to BLOCK
("Risk assessment input is missing or malformed").

Passing data through the model also meant the model could, in principle,
hand-write a risk assessment, security evidence or a Safety Gate decision.

What it does
------------
This Strands hook provider is registered on the agent in create_agent():

  * After a tool runs, its real output is recorded, keyed by
    (dependency, current_version, target_version).
  * Before a downstream tool runs, its dict arguments are replaced with the
    recorded tool output for the same dependency and versions.

Recorded values ALWAYS take precedence over model-supplied arguments, so:

  * run_risk_assessment sees the real changelog / security / repo evidence;
  * run_safety_gate evaluates the real risk assessment and OSV evidence;
  * execute_upgrade and create_github_pr only see the decision that
    run_safety_gate actually produced. If the gate has not run for that
    dependency and version, the decision is MISSING and the upgrade/PR is
    refused by the existing precondition checks;
  * log_upgrade_run records what actually happened.

At the end of each agent invocation, any Safety Gate decision that the
model did not log itself is written to the audit log automatically, so the
audit trail does not depend on the model remembering the final step.

Direct (non-agent) calls to the tool functions are unaffected; the guard
only acts inside the agent's tool-invocation loop.
"""

from __future__ import annotations

import ast
import logging
import threading
from typing import Any

from strands.experimental.hooks import AfterToolInvocationEvent, BeforeToolInvocationEvent
from strands.hooks import (
    AfterInvocationEvent,
    BeforeInvocationEvent,
    HookProvider,
    HookRegistry,
)

logger = logging.getLogger("upgradepilot.workflow_guard")

Key = tuple[str, str, str]

_MISSING_DECISION_REASON = (
    "run_safety_gate has not produced a decision for this dependency and "
    "version in this session."
)


def _key(dependency: Any, current: Any, target: Any) -> Key:
    return (
        str(dependency or "").strip().lower(),
        str(current or "").strip(),
        str(target or "").strip(),
    )


def _parse_result(result: Any) -> dict | None:
    """Recover the dict a decorated tool returned from its ToolResult."""
    if not isinstance(result, dict) or result.get("status") != "success":
        return None
    for block in result.get("content") or []:
        text = block.get("text") if isinstance(block, dict) else None
        if not text:
            continue
        try:
            value = ast.literal_eval(text)
        except (ValueError, SyntaxError, MemoryError, RecursionError):
            continue
        if isinstance(value, dict):
            return value
    return None


class WorkflowGuard(HookProvider):
    """Records tool outputs and forwards them to downstream tools."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._repo: dict | None = None
        self._records: dict[str, dict[Key, dict]] = {
            "changelog": {}, "security": {}, "risk": {}, "gate": {},
            "upgrade": {}, "validation": {}, "pr": {},
        }
        self._last_risk_key: Key | None = None
        # Per-invocation bookkeeping for automatic audit logging.
        self._gated_now: list[Key] = []
        self._logged_now: set[Key] = set()

    # ── Strands hook registration ──────────────────────────────────────────────
    def register_hooks(self, registry: HookRegistry, **kwargs: Any) -> None:
        registry.add_callback(BeforeInvocationEvent, self._start_invocation)
        registry.add_callback(BeforeToolInvocationEvent, self._before)
        registry.add_callback(AfterToolInvocationEvent, self._after)
        registry.add_callback(AfterInvocationEvent, self._finish_invocation)

    # ── Invocation boundaries: make sure every gated run is audited ────────────
    def _start_invocation(self, event: BeforeInvocationEvent) -> None:
        with self._lock:
            self._gated_now = []
            self._logged_now = set()

    def _finish_invocation(self, event: AfterInvocationEvent) -> None:
        with self._lock:
            pending = [k for k in dict.fromkeys(self._gated_now) if k not in self._logged_now]
            snapshots = [
                (key, {kind: self._records[kind].get(key) for kind in self._records})
                for key in pending
            ]
            ecosystems = {
                key: (snap["gate"] or {}).get("ecosystem", "") for key, snap in snapshots
            }
        if not snapshots:
            return

        from upgradepilot.tools.audit_logger import log_upgrade_run

        for key, snap in snapshots:
            dep, cur, tgt = key
            try:
                result = log_upgrade_run(
                    dependency_name=(snap["gate"] or {}).get("dependency") or dep,
                    ecosystem=ecosystems[key],
                    old_version=cur,
                    target_version=tgt,
                    safety_decision=snap["gate"] or {},
                    upgrade_result=snap["upgrade"] or {},
                    validation_result=snap["validation"] or {},
                    pr_result=snap["pr"] or {},
                    risk_assessment=snap["risk"] or {},
                    security_evidence=snap["security"] or {},
                    changelog_evidence=snap["changelog"] or {},
                    notes="Recorded automatically by the workflow guard "
                          "(the agent did not call log_upgrade_run).",
                )
                logger.info("workflow_guard: auto-logged %s %s->%s: %s", dep, cur, tgt, result)
            except Exception as exc:  # noqa: BLE001 — auditing must never break a response
                logger.error("workflow_guard: auto-log failed for %s: %s", dep, exc)

    # ── Lookup helper ──────────────────────────────────────────────────────────
    def get(self, kind: str, key: Key) -> dict | None:
        with self._lock:
            return self._records[kind].get(key)

    # ── After a tool runs: record its real output ──────────────────────────────
    def _after(self, event: AfterToolInvocationEvent) -> None:
        name = (event.tool_use or {}).get("name", "")
        args = (event.tool_use or {}).get("input") or {}

        # inspect_repository already returns a ToolResult-shaped dict whose
        # data lives under "repository" (its text content is a summary).
        if name == "inspect_repository":
            res = event.result if isinstance(event.result, dict) else {}
            if res.get("status") == "success" and isinstance(res.get("repository"), dict):
                with self._lock:
                    self._repo = {"status": "success", "repository": res["repository"]}
            return

        value = _parse_result(event.result)
        if value is None:
            return

        with self._lock:
            if name == "log_upgrade_run":
                if value.get("status") == "recorded":
                    self._logged_now.add(_key(args.get("dependency_name"),
                                              args.get("old_version"),
                                              args.get("target_version")))
            elif name in ("fetch_changelog", "check_security_advisories",
                          "run_risk_assessment", "execute_upgrade"):
                key = _key(args.get("dependency_name"), args.get("current_version"),
                           args.get("target_version"))
                kind = {
                    "fetch_changelog": "changelog",
                    "check_security_advisories": "security",
                    "run_risk_assessment": "risk",
                    "execute_upgrade": "upgrade",
                }[name]
                self._records[kind][key] = value
                if kind == "risk":
                    self._last_risk_key = key
            elif name == "run_safety_gate":
                key = _key(value.get("dependency"), value.get("current_version"),
                           value.get("target_version"))
                self._records["gate"][key] = value
                self._gated_now.append(key)
            elif name in ("run_post_upgrade_validation", "create_github_pr"):
                key = _key(args.get("dependency_name"), args.get("old_version"),
                           args.get("new_version"))
                kind = "validation" if name == "run_post_upgrade_validation" else "pr"
                self._records[kind][key] = value

    # ── Before a tool runs: replace model-supplied dicts with recorded ones ────
    def _before(self, event: BeforeToolInvocationEvent) -> None:
        tool_use = event.tool_use or {}
        name = tool_use.get("name", "")
        args = dict(tool_use.get("input") or {})
        replaced: list[str] = []

        def use(arg: str, value: dict | None) -> None:
            if value is not None:
                args[arg] = value
                replaced.append(arg)

        with self._lock:
            rec = self._records
            if name == "run_risk_assessment":
                key = _key(args.get("dependency_name"), args.get("current_version"),
                           args.get("target_version"))
                use("repo_evidence", self._repo)
                use("changelog_evidence", rec["changelog"].get(key))
                use("security_evidence", rec["security"].get(key))

            elif name == "run_safety_gate":
                key = self._last_risk_key
                if key is not None:
                    use("risk_assessment", rec["risk"].get(key))
                    use("changelog_evidence", rec["changelog"].get(key))
                    use("security_evidence", rec["security"].get(key))
                use("repo_evidence", self._repo)

            elif name == "execute_upgrade":
                key = _key(args.get("dependency_name"), args.get("current_version"),
                           args.get("target_version"))
                gate = rec["gate"].get(key)
                args["safety_decision"] = gate or {
                    "decision": "MISSING", "reason": _MISSING_DECISION_REASON,
                }
                replaced.append("safety_decision")

            elif name == "create_github_pr":
                key = _key(args.get("dependency_name"), args.get("old_version"),
                           args.get("new_version"))
                gate = rec["gate"].get(key)
                args["safety_decision"] = gate or {
                    "decision": "MISSING", "reason": _MISSING_DECISION_REASON,
                }
                args["upgrade_result"] = rec["upgrade"].get(key) or {"status": "not_run"}
                args["validation_result"] = rec["validation"].get(key) or {"status": "NOT_RUN"}
                replaced += ["safety_decision", "upgrade_result", "validation_result"]
                use("changelog_evidence", rec["changelog"].get(key))
                use("security_evidence", rec["security"].get(key))

            elif name == "log_upgrade_run":
                key = _key(args.get("dependency_name"), args.get("old_version"),
                           args.get("target_version"))
                use("safety_decision", rec["gate"].get(key))
                use("upgrade_result", rec["upgrade"].get(key))
                use("validation_result", rec["validation"].get(key))
                use("pr_result", rec["pr"].get(key))
                use("risk_assessment", rec["risk"].get(key))
                use("security_evidence", rec["security"].get(key))
                use("changelog_evidence", rec["changelog"].get(key))

        if replaced:
            event.tool_use = {**tool_use, "input": args}
            logger.info("workflow_guard: %s <- recorded %s", name, ", ".join(replaced))
