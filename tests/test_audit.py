"""
Phase 12 - Audit log and dashboard data tests.
No network, no AWS, no Streamlit runtime needed.
"""
from __future__ import annotations
import sys, json
from pathlib import Path
from datetime import datetime, timezone
import pytest

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from upgradepilot.audit import (
    AuditLog, AuditEntry, build_evidence_summary,
)
from upgradepilot.tools.audit_logger import (
    log_upgrade_run, _map_action, _map_final,
)
from upgradepilot.safety import ALLOW_UPGRADE, REQUIRE_REVIEW, BLOCK


# ── Fixtures ───────────────────────────────────────────────────────────────────

@pytest.fixture
def db(tmp_path):
    """Fresh in-memory-equivalent AuditLog backed by a tmp file."""
    return AuditLog(str(tmp_path / "test_audit.db"))

def _entry(**kwargs) -> AuditEntry:
    defaults = dict(
        dependency="requests", ecosystem="python",
        old_version="2.28.0", target_version="2.32.0",
        risk_level="LOW", confidence=0.9,
        safety_decision=ALLOW_UPGRADE, action_taken="UPGRADED",
        test_result="PASSED", pr_url="https://github.com/o/r/pull/1",
        pr_status="created", final_status="COMPLETE",
    )
    defaults.update(kwargs)
    return AuditEntry(**defaults)

def _allow_gate():
    return {"decision": ALLOW_UPGRADE, "risk_level": "LOW", "confidence": 0.9,
            "reason": "All checks passed.", "policy_checks": [],
            "requires_human": False, "auto_merge_allowed": False}

def _block_gate():
    return {"decision": BLOCK, "risk_level": "CRITICAL", "confidence": 0.95,
            "reason": "CRITICAL risk.", "policy_checks": [],
            "requires_human": True, "auto_merge_allowed": False}

def _review_gate():
    return {"decision": REQUIRE_REVIEW, "risk_level": "HIGH", "confidence": 0.8,
            "reason": "HIGH risk.", "policy_checks": [],
            "requires_human": True, "auto_merge_allowed": False}

def _upgrade_ok(tmp_path=None):
    return {"status": "success", "dependency": "requests",
            "old_version": "2.28.0", "new_version": "2.32.0",
            "ecosystem": "python", "repository_path": str(tmp_path or "/repo"),
            "changed_files": ["requirements.txt"],
            "commands": [], "command_output": [], "warnings": [], "error": None,
            "safety_decision": ALLOW_UPGRADE}

def _val_passed():
    return {"status": "PASSED", "tests": {}, "failure_analysis": None,
            "recommendation": "CONTINUE"}

def _val_failed():
    return {"status": "FAILED", "tests": {}, "failure_analysis": None,
            "recommendation": "ROLLBACK"}

def _pr_created():
    return {"status": "created", "pr_url": "https://github.com/o/r/pull/99",
            "pr_number": 99, "branch_name": "upgradepilot/requests/2.32.0",
            "repository": "o/r", "reason": "PR created.", "warnings": []}

def _ra():
    return {"risk_level": "LOW", "confidence": 0.9, "recommendation": "UPGRADE",
            "security_impact": "None.", "breaking_changes": [], "evidence": [],
            "reasoning_summary": "ok", "model_id": "nova", "parse_warnings": []}


# ══════════════════════════════════════════════════════════════════════════════
# A. AuditLog — persistence
# ══════════════════════════════════════════════════════════════════════════════

class TestAuditPersistence:
    def test_record_returns_integer_id(self, db):
        eid = db.record(_entry())
        assert isinstance(eid, int) and eid > 0

    def test_ids_are_sequential(self, db):
        id1 = db.record(_entry())
        id2 = db.record(_entry())
        assert id2 > id1

    def test_count_increments(self, db):
        assert db.count() == 0
        db.record(_entry())
        assert db.count() == 1
        db.record(_entry())
        assert db.count() == 2

    def test_get_returns_correct_entry(self, db):
        eid = db.record(_entry(dependency="flask", old_version="3.0.0"))
        e = db.get(eid)
        assert e is not None
        assert e.dependency == "flask"
        assert e.old_version == "3.0.0"

    def test_get_returns_none_for_missing_id(self, db):
        assert db.get(99999) is None

    def test_recent_returns_newest_first(self, db):
        db.record(_entry(dependency="a"))
        db.record(_entry(dependency="b"))
        db.record(_entry(dependency="c"))
        recent = db.recent(limit=3)
        assert recent[0].dependency == "c"
        assert recent[-1].dependency == "a"

    def test_recent_respects_limit(self, db):
        for _ in range(10):
            db.record(_entry())
        assert len(db.recent(limit=5)) == 5

    def test_for_dependency_filters(self, db):
        db.record(_entry(dependency="requests"))
        db.record(_entry(dependency="flask"))
        db.record(_entry(dependency="requests"))
        results = db.for_dependency("requests")
        assert all(e.dependency == "requests" for e in results)
        assert len(results) == 2

    def test_persists_across_instances(self, tmp_path):
        path = str(tmp_path / "persistent.db")
        log1 = AuditLog(path)
        eid = log1.record(_entry(dependency="persistent-test"))
        log2 = AuditLog(path)
        e = log2.get(eid)
        assert e is not None and e.dependency == "persistent-test"

    def test_all_fields_round_trip(self, db):
        e_in = _entry(
            dependency="mylib", ecosystem="nodejs", old_version="1.0.0",
            target_version="2.0.0", risk_level="HIGH", confidence=0.75,
            evidence_summary="risk=HIGH conf=75%", safety_decision=BLOCK,
            action_taken="BLOCKED", test_result="NOT_RUN",
            pr_url="", pr_status="N/A", final_status="BLOCKED",
            repository_path="/my/repo", notes="Blocked by safety gate",
        )
        eid = db.record(e_in)
        e_out = db.get(eid)
        assert e_out.dependency == "mylib"
        assert e_out.risk_level == "HIGH"
        assert e_out.confidence == 0.75
        assert e_out.action_taken == "BLOCKED"
        assert e_out.notes == "Blocked by safety gate"


# ══════════════════════════════════════════════════════════════════════════════
# B. AuditLog — retrieval and update
# ══════════════════════════════════════════════════════════════════════════════

class TestAuditRetrieval:
    def test_update_final_status(self, db):
        eid = db.record(_entry(final_status="PENDING"))
        db.update(eid, final_status="COMPLETE")
        assert db.get(eid).final_status == "COMPLETE"

    def test_update_pr_url(self, db):
        eid = db.record(_entry(pr_url=""))
        db.update(eid, pr_url="https://github.com/o/r/pull/5", pr_status="created")
        e = db.get(eid)
        assert e.pr_url == "https://github.com/o/r/pull/5"
        assert e.pr_status == "created"

    def test_update_unknown_field_ignored(self, db):
        eid = db.record(_entry())
        result = db.update(eid, nonexistent_field="value")
        assert result is False

    def test_update_returns_false_for_missing_id(self, db):
        result = db.update(99999, final_status="COMPLETE")
        assert result is False

    def test_empty_db_recent_returns_empty(self, db):
        assert db.recent() == []

    def test_empty_db_for_dep_returns_empty(self, db):
        assert db.for_dependency("requests") == []

    def test_to_dict_contains_all_keys(self, db):
        eid = db.record(_entry())
        e = db.get(eid)
        d = e.to_dict()
        for k in ("id","timestamp","dependency","ecosystem","old_version","target_version",
                  "risk_level","confidence","evidence_summary","safety_decision",
                  "action_taken","test_result","pr_url","pr_status","final_status",
                  "repository_path","notes"):
            assert k in d, f"Missing key: {k}"

    def test_to_dict_is_json_serialisable(self, db):
        eid = db.record(_entry())
        e = db.get(eid)
        json.dumps(e.to_dict())

    def test_timestamp_is_set_automatically(self, db):
        eid = db.record(_entry())
        e = db.get(eid)
        assert e.timestamp and len(e.timestamp) > 10


# ══════════════════════════════════════════════════════════════════════════════
# C. Evidence summary builder
# ══════════════════════════════════════════════════════════════════════════════

class TestEvidenceSummary:
    def test_includes_risk_level(self):
        s = build_evidence_summary(risk_assessment={"risk_level": "HIGH", "confidence": 0.8,
                                                     "recommendation": "REVIEW"})
        assert "HIGH" in s

    def test_includes_confidence(self):
        s = build_evidence_summary(risk_assessment={"risk_level": "LOW", "confidence": 0.9,
                                                     "recommendation": "UPGRADE"})
        assert "90%" in s

    def test_includes_advisory_count(self):
        s = build_evidence_summary(security_evidence={
            "advisory_count": {"total": 3}, "severity_summary": ["CRITICAL"]})
        assert "3" in s or "advisories" in s

    def test_includes_breaking_changes(self):
        s = build_evidence_summary(changelog_evidence={"breaking_changes": ["API removed"]})
        assert "breaking" in s.lower()

    def test_no_error_on_empty_inputs(self):
        s = build_evidence_summary()
        assert isinstance(s, str)

    def test_no_error_on_none_inputs(self):
        s = build_evidence_summary(None, None, None)
        assert isinstance(s, str)

    def test_capped_at_500_chars(self):
        long_ev = {"breaking_changes": ["x" * 200] * 10}
        s = build_evidence_summary(changelog_evidence=long_ev)
        assert len(s) <= 500


# ══════════════════════════════════════════════════════════════════════════════
# D. Action / final-status mapping
# ══════════════════════════════════════════════════════════════════════════════

class TestStatusMapping:
    def test_allow_success_maps_upgraded(self):
        assert _map_action(ALLOW_UPGRADE, "success") == "UPGRADED"

    def test_block_maps_blocked(self):
        assert _map_action(BLOCK, "success") == "BLOCKED"

    def test_review_maps_skipped(self):
        assert _map_action(REQUIRE_REVIEW, "") == "SKIPPED"

    def test_allow_error_maps_failed(self):
        assert _map_action(ALLOW_UPGRADE, "error") == "FAILED"

    def test_final_complete_when_pr_created(self):
        assert _map_final(ALLOW_UPGRADE, "success", "PASSED", "created") == "COMPLETE"

    def test_final_blocked(self):
        assert _map_final(BLOCK, "success", "PASSED", "N/A") == "BLOCKED"

    def test_final_review_required(self):
        assert _map_final(REQUIRE_REVIEW, "", "", "N/A") == "REVIEW_REQUIRED"

    def test_final_failed_on_val_fail(self):
        assert _map_final(ALLOW_UPGRADE, "success", "FAILED", "N/A") == "FAILED"

    def test_final_failed_on_upgrade_fail(self):
        assert _map_final(ALLOW_UPGRADE, "error", "NOT_RUN", "N/A") == "FAILED"

    def test_allow_not_attempted_maps_pending(self):
        # Gate approved but no upgrade ran (e.g. assessment-only run on AgentCore)
        assert _map_action(ALLOW_UPGRADE, "") == "PENDING"
        assert _map_final(ALLOW_UPGRADE, "", "NOT_RUN", "N/A") == "PENDING"

    def test_final_failed_when_pr_fails(self):
        assert _map_final(ALLOW_UPGRADE, "success", "PASSED", "auth_error") == "FAILED"
        assert _map_final(ALLOW_UPGRADE, "success", "PASSED", "error") == "FAILED"


# ══════════════════════════════════════════════════════════════════════════════
# E. log_upgrade_run @tool
# ══════════════════════════════════════════════════════════════════════════════

class TestLogUpgradeRunTool:

    def _invoke(self, tmp_path, gate=None, upgrade=None, val=None, pr=None):
        """Call log_upgrade_run with a tmp db path via monkeypatched config."""
        import upgradepilot.tools.audit_logger as al_mod
        from upgradepilot.config import UpgradePilotConfig

        real_load = al_mod.load_config

        def fake_load():
            cfg = UpgradePilotConfig()
            cfg.audit_db_path = str(tmp_path / "audit.db")
            return cfg

        al_mod.load_config = fake_load
        try:
            return log_upgrade_run(
                dependency_name="requests",
                ecosystem="python",
                old_version="2.28.0",
                target_version="2.32.0",
                safety_decision=gate or _allow_gate(),
                upgrade_result=upgrade or _upgrade_ok(tmp_path),
                validation_result=val or _val_passed(),
                pr_result=pr or _pr_created(),
                risk_assessment=_ra(),
                security_evidence={},
                changelog_evidence={},
            )
        finally:
            al_mod.load_config = real_load

    def test_returns_recorded_status(self, tmp_path):
        r = self._invoke(tmp_path)
        assert r["status"] == "recorded"

    def test_returns_entry_id(self, tmp_path):
        r = self._invoke(tmp_path)
        assert isinstance(r["entry_id"], int) and r["entry_id"] > 0

    def test_entry_persisted(self, tmp_path):
        r = self._invoke(tmp_path)
        log = AuditLog(str(tmp_path / "audit.db"))
        e = log.get(r["entry_id"])
        assert e is not None
        assert e.dependency == "requests"

    def test_blocked_workflow_recorded(self, tmp_path):
        r = self._invoke(tmp_path, gate=_block_gate(),
                         upgrade={"status": "skipped", "changed_files": [],
                                   "repository_path": str(tmp_path)})
        log = AuditLog(str(tmp_path / "audit.db"))
        e = log.get(r["entry_id"])
        assert e.safety_decision == BLOCK
        assert e.final_status == "BLOCKED"

    def test_review_workflow_recorded(self, tmp_path):
        r = self._invoke(tmp_path, gate=_review_gate(),
                         upgrade={"status": "skipped", "changed_files": [],
                                   "repository_path": str(tmp_path)})
        log = AuditLog(str(tmp_path / "audit.db"))
        e = log.get(r["entry_id"])
        assert e.final_status == "REVIEW_REQUIRED"

    def test_failed_test_workflow_recorded(self, tmp_path):
        r = self._invoke(tmp_path, val=_val_failed())
        log = AuditLog(str(tmp_path / "audit.db"))
        e = log.get(r["entry_id"])
        assert e.test_result == "FAILED"
        assert e.final_status == "FAILED"

    def test_is_strands_tool(self):
        from strands.tools.decorator import DecoratedFunctionTool
        assert isinstance(log_upgrade_run, DecoratedFunctionTool)

    def test_tool_spec_name(self):
        assert log_upgrade_run.tool_spec["name"] == "log_upgrade_run"


# ══════════════════════════════════════════════════════════════════════════════
# F. Dashboard data formatting (pure functions, no Streamlit runtime)
# ══════════════════════════════════════════════════════════════════════════════

class TestDashboardFormatting:
    """Tests for the data-formatting helpers used by the dashboard."""

    def test_risk_badge_low(self):
        # Import only the helper functions, not the Streamlit app
        from upgradepilot.audit import AuditEntry
        e = AuditEntry(dependency="x", risk_level="LOW")
        assert e.risk_level == "LOW"

    def test_to_dict_dependency_field(self):
        e = AuditEntry(dependency="requests", old_version="2.28", target_version="2.32")
        d = e.to_dict()
        assert d["dependency"] == "requests"
        assert d["old_version"] == "2.28"
        assert d["target_version"] == "2.32"

    def test_empty_state_is_handled(self, db):
        """Dashboard empty state: recent() returns an empty list."""
        assert db.recent() == []
        assert db.count() == 0

    def test_failed_workflow_state(self, db):
        """Dashboard failure state: FAILED entries are returned correctly."""
        db.record(_entry(final_status="FAILED", test_result="FAILED",
                          action_taken="UPGRADED", pr_url=""))
        entries = db.recent()
        assert len(entries) == 1
        assert entries[0].final_status == "FAILED"

    def test_mixed_states_returned(self, db):
        db.record(_entry(final_status="COMPLETE"))
        db.record(_entry(final_status="FAILED"))
        db.record(_entry(final_status="BLOCKED"))
        db.record(_entry(final_status="REVIEW_REQUIRED"))
        entries = db.recent()
        statuses = {e.final_status for e in entries}
        assert statuses == {"COMPLETE", "FAILED", "BLOCKED", "REVIEW_REQUIRED"}

    def test_confidence_stored_as_float(self, db):
        eid = db.record(_entry(confidence=0.87))
        e = db.get(eid)
        assert abs(e.confidence - 0.87) < 0.001


# ══════════════════════════════════════════════════════════════════════════════
# G. Agent registration
# ══════════════════════════════════════════════════════════════════════════════

class TestAgentRegistration:
    def test_agent_has_log_upgrade_run(self):
        from unittest.mock import MagicMock, patch
        with patch("upgradepilot.agent.BedrockModel", return_value=MagicMock()):
            from upgradepilot.agent import create_agent
            from upgradepilot.config import UpgradePilotConfig
            assert "log_upgrade_run" in create_agent(UpgradePilotConfig()).tool_names

    def test_agent_has_all_nine_tools(self):
        from unittest.mock import MagicMock, patch
        with patch("upgradepilot.agent.BedrockModel", return_value=MagicMock()):
            from upgradepilot.agent import create_agent
            from upgradepilot.config import UpgradePilotConfig
            names = create_agent(UpgradePilotConfig()).tool_names
            for t in ("inspect_repository","fetch_changelog","check_security_advisories",
                      "run_risk_assessment","run_safety_gate","execute_upgrade",
                      "run_post_upgrade_validation","create_github_pr","log_upgrade_run"):
                assert t in names
