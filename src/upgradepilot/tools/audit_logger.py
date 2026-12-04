"""
Audit-logging Strands tool — Phase 12.

Wraps AuditLog.record() as a Strands @tool so the agent can persist
a workflow run to the SQLite audit log at the end of each upgrade cycle.
"""

from __future__ import annotations

from strands import tool

from upgradepilot.audit import AuditEntry, AuditLog, build_evidence_summary
from upgradepilot.config import load_config


@tool
def log_upgrade_run(
    dependency_name: str,
    ecosystem: str,
    old_version: str,
    target_version: str,
    safety_decision: dict,
    upgrade_result: dict,
    validation_result: dict,
    pr_result: dict,
    risk_assessment: dict,
    security_evidence: dict,
    changelog_evidence: dict,
    notes: str = "",
) -> dict:
    """
    Persist a dependency upgrade workflow run to the SQLite audit log.

    Call this tool at the END of each upgrade cycle to record the full
    provenance trail: what was decided, why, and what happened.

    Credentials are never stored. The database path is read from config
    (env: AUDIT_DB_PATH, default: data/audit.db).

    Args:
        dependency_name:    Package name.
        ecosystem:          'python' | 'nodejs' | 'java'.
        old_version:        Version before upgrade.
        target_version:     Version after upgrade (or attempted).
        safety_decision:    to_dict() from run_safety_gate().
        upgrade_result:     to_dict() from execute_upgrade().
        validation_result:  to_dict() from run_post_upgrade_validation().
        pr_result:          to_dict() from create_github_pr().
        risk_assessment:    to_dict() from run_risk_assessment().
        security_evidence:  to_dict() from check_security_advisories().
        changelog_evidence: to_dict() from fetch_changelog().
        notes:              Optional free-form notes.

    Returns:
        {"status": "recorded", "entry_id": int} or {"status": "error", "error": str}
    """
    config = load_config()

    try:
        gate    = (safety_decision or {}).get("decision", "")
        up_st   = (upgrade_result   or {}).get("status", "")
        val_st  = (validation_result or {}).get("status", "NOT_RUN")
        pr_url  = (pr_result or {}).get("pr_url", "") or ""
        pr_st   = (pr_result or {}).get("status", "N/A") or "N/A"

        # Map internal statuses to audit fields
        action = _map_action(gate, up_st)
        final  = _map_final(gate, up_st, val_st, pr_st)

        summary = build_evidence_summary(risk_assessment, security_evidence, changelog_evidence)

        entry = AuditEntry(
            dependency=dependency_name or "",
            ecosystem=ecosystem or "",
            old_version=old_version or "",
            target_version=target_version or "",
            risk_level=(risk_assessment or {}).get("risk_level", "UNKNOWN"),
            confidence=float((risk_assessment or {}).get("confidence", 0.0)),
            evidence_summary=summary,
            safety_decision=gate,
            action_taken=action,
            test_result=val_st if val_st else "NOT_RUN",
            pr_url=pr_url,
            pr_status=pr_st,
            final_status=final,
            repository_path=(upgrade_result or {}).get("repository_path", ""),
            notes=str(notes)[:500],
        )

        audit_log = AuditLog(config.audit_db_path)
        entry_id  = audit_log.record(entry)
        return {"status": "recorded", "entry_id": entry_id}

    except Exception as exc:  # noqa: BLE001
        return {"status": "error", "error": f"{type(exc).__name__}: {exc}"}


def _map_action(gate: str, up_status: str) -> str:
    if gate == "BLOCK":
        return "BLOCKED"
    if gate == "REQUIRE_REVIEW":
        return "SKIPPED"
    if gate == "ALLOW_UPGRADE":
        if up_status in ("", "not_run"):
            # Approved by the gate but no upgrade was attempted
            # (e.g. an assessment-only run on the deployed runtime).
            return "PENDING"
        if up_status == "success":
            return "UPGRADED"
        if up_status == "skipped":
            return "SKIPPED"
        return "FAILED"
    return "PENDING"


def _map_final(gate: str, up_status: str, val_status: str, pr_status: str) -> str:
    if gate == "BLOCK":
        return "BLOCKED"
    if gate == "REQUIRE_REVIEW":
        return "REVIEW_REQUIRED"
    if gate == "ALLOW_UPGRADE" and up_status in ("", "not_run"):
        return "PENDING"
    if up_status != "success":
        return "FAILED"
    if val_status == "FAILED":
        return "FAILED"
    if val_status == "INCONCLUSIVE":
        return "PENDING"
    if pr_status in ("auth_error", "error"):
        # Upgrade applied and tests passed, but the pull request was not opened.
        return "FAILED"
    if pr_status == "created":
        return "COMPLETE"
    if pr_status == "already_exists":
        return "COMPLETE"
    if val_status == "PASSED":
        return "COMPLETE"
    return "PENDING"
