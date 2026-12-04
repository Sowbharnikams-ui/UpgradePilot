"""
Phase 8 - Deterministic Safety Gate tests.
No AWS credentials or network access required.
"""
from __future__ import annotations
import json, sys
from pathlib import Path
from unittest.mock import MagicMock, patch
import pytest

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from upgradepilot.safety import (
    ALLOW_UPGRADE, BLOCK, REQUIRE_REVIEW,
    SafetyDecision, SafetyPolicy, evaluate,
)

def _ra(risk_level="LOW", confidence=0.9, recommendation="UPGRADE",
        breaking_changes=None, parse_warnings=None,
        dep="requests", eco="python", cur="2.28.0", tgt="2.32.0"):
    return {"dependency": dep, "ecosystem": eco, "current_version": cur,
            "target_version": tgt, "risk_level": risk_level,
            "confidence": confidence, "recommendation": recommendation,
            "security_impact": "None.", "breaking_changes": breaking_changes or [],
            "affected_project_areas": [], "affected_apis": [],
            "evidence": ["ok"], "reasoning_summary": "ok",
            "uncertainties": [], "model_id": "us.amazon.nova-2-lite-v1:0",
            "parse_warnings": parse_warnings or []}

def _sec(target_status="not_affected", new_in_target=0, affecting_target=0, severity=None):
    return {"status": "success", "dependency": "requests", "ecosystem": "python",
            "current_version": "2.28.0", "target_version": "2.32.0",
            "advisories": [], "current_version_status": "not_affected",
            "target_version_status": target_status, "severity_summary": severity or [],
            "advisory_count": {"total": new_in_target + affecting_target,
                               "affecting_current": 0, "affecting_target": affecting_target,
                               "new_in_target": new_in_target, "resolved_by_target": 0},
            "sources": [], "warnings": []}

def _repo():
    return {"status": "success",
            "repository": {"path": "/repo", "project_types": ["python"],
                           "manifests": {"requirements.txt": ["requests==2.28.0"]},
                           "directory_structure": [], "metadata": {},
                           "stats": {"manifest_count": 1,
                                     "total_dependency_declarations": 1,
                                     "entries_catalogued": 5}},
            "content": [{"text": "ok"}]}

def _cl():
    return {"status": "success", "dependency": "requests", "ecosystem": "python",
            "current_version": "2.28.0", "target_version": "2.32.0",
            "releases": [], "breaking_changes": [], "deprecations": [],
            "migration_notes": [], "sources": [], "warnings": [], "changelog_url": None}

_MISSING = object()

def _eval(ra=_MISSING, sec=_MISSING, repo=_MISSING, cl=_MISSING, policy=None):
    return evaluate(
        risk_assessment=_ra() if ra is _MISSING else ra,
        security_evidence=_sec() if sec is _MISSING else sec,
        repo_evidence=_repo() if repo is _MISSING else repo,
        changelog_evidence=_cl() if cl is _MISSING else cl,
        policy=policy)


class TestOutputStructure:
    def test_returns_safety_decision(self):
        assert isinstance(_eval(), SafetyDecision)
    def test_to_dict_has_all_required_keys(self):
        d = _eval().to_dict()
        for k in ("decision","reason","risk_level","confidence","policy_checks",
                  "requires_human","auto_merge_allowed","dependency","ecosystem",
                  "current_version","target_version"):
            assert k in d, f"Missing: {k}"
    def test_decision_valid(self):
        assert _eval().decision in (ALLOW_UPGRADE, REQUIRE_REVIEW, BLOCK)
    def test_policy_checks_non_empty_list(self):
        r = _eval()
        assert isinstance(r.policy_checks, list) and len(r.policy_checks) > 0
    def test_reason_non_empty_string(self):
        assert len(_eval().reason) > 0
    def test_requires_human_bool(self):
        assert isinstance(_eval().requires_human, bool)
    def test_auto_merge_allowed_bool(self):
        assert isinstance(_eval().auto_merge_allowed, bool)
    def test_to_dict_json_serialisable(self):
        json.dumps(_eval().to_dict())
    def test_dependency_preserved(self):
        assert _eval(ra=_ra(dep="mylib")).to_dict()["dependency"] == "mylib"
    def test_versions_preserved(self):
        d = _eval(ra=_ra(cur="1.0.0", tgt="2.0.0")).to_dict()
        assert d["current_version"] == "1.0.0" and d["target_version"] == "2.0.0"


class TestAllowUpgrade:
    def test_low_high_confidence_allows(self):
        assert _eval(ra=_ra("LOW", 0.95, "UPGRADE")).decision == ALLOW_UPGRADE
    def test_requires_human_false(self):
        assert _eval(ra=_ra("LOW", 0.9, "UPGRADE")).requires_human is False
    def test_auto_merge_false_by_default(self):
        assert _eval(ra=_ra("LOW", 0.9, "UPGRADE")).auto_merge_allowed is False
    def test_auto_merge_true_when_policy_allows(self):
        r = _eval(ra=_ra("LOW", 0.9, "UPGRADE"), policy=SafetyPolicy(allow_auto_merge=True))
        assert r.decision == ALLOW_UPGRADE and r.auto_merge_allowed is True


class TestRequireReview:
    def test_medium_risk(self):
        assert _eval(ra=_ra("MEDIUM", 0.9, "UPGRADE")).decision == REQUIRE_REVIEW
    def test_high_risk(self):
        assert _eval(ra=_ra("HIGH", 0.9, "REVIEW")).decision == REQUIRE_REVIEW
    def test_unknown_risk(self):
        assert _eval(ra=_ra("UNKNOWN", 0.5, "REVIEW")).decision == REQUIRE_REVIEW
    def test_low_confidence(self):
        assert _eval(ra=_ra("LOW", 0.5, "UPGRADE")).decision == REQUIRE_REVIEW
    def test_breaking_changes(self):
        assert _eval(ra=_ra("LOW", 0.9, breaking_changes=["API removed"])).decision == REQUIRE_REVIEW
    def test_model_recommends_review(self):
        assert _eval(ra=_ra("LOW", 0.9, "REVIEW")).decision == REQUIRE_REVIEW
    def test_insufficient_evidence_rec(self):
        assert _eval(ra=_ra("UNKNOWN", 0.1, "INSUFFICIENT_EVIDENCE")).decision == REQUIRE_REVIEW
    def test_requires_human_true(self):
        assert _eval(ra=_ra("MEDIUM")).requires_human is True
    def test_auto_merge_false_for_review(self):
        assert _eval(ra=_ra("MEDIUM")).auto_merge_allowed is False
    def test_all_evidence_missing(self):
        assert _eval(ra=_ra("LOW", 0.9), sec=None, repo=None, cl=None).decision == REQUIRE_REVIEW


class TestBlock:
    def test_critical_blocks(self):
        assert _eval(ra=_ra("CRITICAL", 0.9, "BLOCK")).decision == BLOCK
    def test_target_vulnerable_blocks(self):
        assert _eval(ra=_ra("LOW", 0.9, "UPGRADE"), sec=_sec("vulnerable")).decision == BLOCK
    def test_introduces_issues_blocks(self):
        assert _eval(ra=_ra("LOW", 0.9, "UPGRADE"), sec=_sec("introduces_issues")).decision == BLOCK
    def test_new_vulns_blocks(self):
        assert _eval(ra=_ra("LOW", 0.9, "UPGRADE"), sec=_sec(new_in_target=2)).decision == BLOCK
    def test_parse_errors_block(self):
        assert _eval(ra=_ra("LOW", 0.9, "UPGRADE", parse_warnings=["corrected"])).decision == BLOCK
    def test_missing_ra_blocks(self):
        assert _eval(ra={}).decision == BLOCK
    def test_none_ra_blocks(self):
        assert _eval(ra=None).decision == BLOCK
    def test_invalid_risk_level_blocks(self):
        assert _eval(ra=_ra("MAYBE")).decision == BLOCK
    def test_block_requires_human(self):
        assert _eval(ra=_ra("CRITICAL")).requires_human is True
    def test_block_no_auto_merge(self):
        assert _eval(ra=_ra("CRITICAL")).auto_merge_allowed is False


class TestAdversarial:
    def test_upgrade_but_target_vulnerable(self):
        r = _eval(ra=_ra("LOW", 0.99, "UPGRADE"), sec=_sec("vulnerable", affecting_target=1))
        assert r.decision == BLOCK
    def test_upgrade_but_critical(self):
        assert _eval(ra=_ra("CRITICAL", 0.95, "UPGRADE")).decision == BLOCK
    def test_upgrade_but_new_cve(self):
        assert _eval(ra=_ra("LOW", 0.98, "UPGRADE"), sec=_sec(new_in_target=1)).decision == BLOCK
    def test_upgrade_but_parse_errors(self):
        assert _eval(ra=_ra("LOW", 0.99, "UPGRADE", parse_warnings=["corrected"])).decision == BLOCK
    def test_upgrade_but_breaking_changes(self):
        r = _eval(ra=_ra("LOW", 0.9, "UPGRADE", breaking_changes=["Removed X"]))
        assert r.decision == REQUIRE_REVIEW
    def test_upgrade_but_low_confidence(self):
        assert _eval(ra=_ra("LOW", 0.4, "UPGRADE")).decision == REQUIRE_REVIEW
    def test_upgrade_but_high_risk(self):
        assert _eval(ra=_ra("HIGH", 0.85, "UPGRADE")).decision == REQUIRE_REVIEW
    def test_upgrade_but_medium_risk(self):
        assert _eval(ra=_ra("MEDIUM", 0.9, "UPGRADE")).decision == REQUIRE_REVIEW
    def test_perfect_confidence_critical_still_blocks(self):
        assert _eval(ra=_ra("CRITICAL", 1.0, "UPGRADE")).decision == BLOCK
    def test_perfect_confidence_target_vuln_still_blocks(self):
        assert _eval(ra=_ra("LOW", 1.0, "UPGRADE"), sec=_sec("vulnerable")).decision == BLOCK
    def test_multiple_adversarial(self):
        assert _eval(ra=_ra("CRITICAL", 0.99, "UPGRADE"), sec=_sec("vulnerable", 3)).decision == BLOCK


class TestPolicyConfiguration:
    def test_lower_confidence_threshold_allows(self):
        r = _eval(ra=_ra("LOW", 0.6), policy=SafetyPolicy(min_confidence_for_upgrade=0.5))
        assert r.decision == ALLOW_UPGRADE
    def test_medium_threshold_allows_medium(self):
        p = SafetyPolicy(max_risk_for_auto_upgrade="MEDIUM", require_review_on_medium=False)
        assert _eval(ra=_ra("MEDIUM", 0.9), policy=p).decision == ALLOW_UPGRADE
    def test_disable_block_on_parse_errors(self):
        p = SafetyPolicy(block_on_parse_errors=False)
        r = _eval(ra=_ra("LOW", 0.9, parse_warnings=["w"]), policy=p)
        assert r.decision != BLOCK
    def test_disable_require_review_on_breaking(self):
        p = SafetyPolicy(require_review_on_breaking=False)
        assert _eval(ra=_ra("LOW", 0.9, breaking_changes=["x"]), policy=p).decision == ALLOW_UPGRADE
    def test_auto_merge_false_for_review_even_if_policy_true(self):
        p = SafetyPolicy(allow_auto_merge=True)
        r = _eval(ra=_ra("MEDIUM"), policy=p)
        assert r.decision == REQUIRE_REVIEW and r.auto_merge_allowed is False
    def test_invalid_confidence_raises(self):
        with pytest.raises(ValueError):
            SafetyPolicy(min_confidence_for_upgrade=1.5)
    def test_invalid_max_risk_raises(self):
        with pytest.raises(ValueError):
            SafetyPolicy(max_risk_for_auto_upgrade="EXTREME")
    def test_default_policy_conservative(self):
        assert _eval(ra=_ra("MEDIUM", 0.95)).decision != ALLOW_UPGRADE
    def test_disable_block_on_critical(self):
        p = SafetyPolicy(block_on_critical=False)
        r = _eval(ra=_ra("CRITICAL", 0.9), policy=p)
        assert r.decision != BLOCK
    def test_disable_block_target_vulnerable(self):
        p = SafetyPolicy(block_on_target_vulnerable=False)
        r = _eval(ra=_ra("LOW", 0.9), sec=_sec("vulnerable"), policy=p)
        assert r.decision != BLOCK


class TestIndividualChecks:
    def test_b1_fires(self):
        r = _eval(ra=_ra(parse_warnings=["w"]))
        assert r.decision == BLOCK and any("B1" in c for c in r.policy_checks)
    def test_b2_fires(self):
        r = _eval(ra=_ra("LOW", 0.9), sec=_sec("vulnerable"))
        assert r.decision == BLOCK and any("B2" in c for c in r.policy_checks)
    def test_b3_fires(self):
        r = _eval(ra=_ra("LOW", 0.9), sec=_sec(new_in_target=1))
        assert r.decision == BLOCK and any("B3" in c for c in r.policy_checks)
    def test_b4_fires(self):
        r = _eval(ra=_ra("CRITICAL"))
        assert r.decision == BLOCK and any("B4" in c for c in r.policy_checks)
    def test_r1_fires(self):
        r = _eval(ra=_ra("UNKNOWN"))
        assert any("R1" in c for c in r.policy_checks)
    def test_r2_fires(self):
        r = _eval(ra=_ra("LOW", 0.9), sec=None, repo=None, cl=None)
        assert any("R2" in c for c in r.policy_checks)
    def test_r3_fires(self):
        r = _eval(ra=_ra("LOW", 0.9, breaking_changes=["x"]))
        assert any("R3" in c for c in r.policy_checks)
    def test_r4_fires(self):
        r = _eval(ra=_ra("HIGH"))
        assert any("R4" in c for c in r.policy_checks)
    def test_r5_fires(self):
        r = _eval(ra=_ra("MEDIUM"))
        assert any("R5" in c for c in r.policy_checks)
    def test_r6_fires(self):
        p = SafetyPolicy(require_review_on_medium=False)
        r = _eval(ra=_ra("MEDIUM", 0.9), policy=p)
        assert any("R6" in c for c in r.policy_checks)
    def test_r7_fires(self):
        r = _eval(ra=_ra("LOW", 0.3))
        assert any("R7" in c for c in r.policy_checks)
    def test_r8_fires(self):
        r = _eval(ra=_ra("LOW", 0.9, "REVIEW"))
        assert any("R8" in c for c in r.policy_checks)


class TestAuditLog:
    def test_starts_with_input(self):
        assert any("INPUT:" in c for c in _eval().policy_checks)
    def test_contains_security_line(self):
        assert any("SECURITY:" in c for c in _eval().policy_checks)
    def test_ends_with_decision_or_merge(self):
        last = _eval().policy_checks[-1]
        assert "DECISION:" in last or "AUTO_MERGE:" in last
    def test_block_log_mentions_block(self):
        assert any("BLOCK" in c for c in _eval(ra=_ra("CRITICAL")).policy_checks)
    def test_allow_log_has_pass(self):
        assert any("PASS" in c for c in _eval(ra=_ra("LOW", 0.9)).policy_checks)
    def test_all_checks_are_strings(self):
        assert all(isinstance(c, str) for c in _eval().policy_checks)
    def test_multiple_review_reasons_logged(self):
        r = _eval(ra=_ra("HIGH", 0.9, breaking_changes=["x"]))
        assert any("R3" in c for c in r.policy_checks)
        assert any("R4" in c for c in r.policy_checks)


class TestFailSafe:
    def test_none_ra_blocks(self):
        assert _eval(ra=None).decision == BLOCK
    def test_empty_ra_blocks(self):
        assert _eval(ra={}).decision == BLOCK
    def test_unrecognised_risk_blocks(self):
        assert _eval(ra=_ra("EXTREME")).decision == BLOCK
    def test_missing_sec_alone_not_block(self):
        r = _eval(ra=_ra("LOW", 0.9), sec=None, repo=_repo(), cl=_cl())
        assert r.decision in (ALLOW_UPGRADE, REQUIRE_REVIEW)
    def test_failed_sec_not_block(self):
        r = _eval(ra=_ra("LOW", 0.9), sec={"status":"error","advisory_count":{}},
                  repo=_repo(), cl=_cl())
        assert r.decision != BLOCK
    def test_boundary_confidence_at_threshold_passes(self):
        p = SafetyPolicy(min_confidence_for_upgrade=0.7)
        r = _eval(ra=_ra("LOW", 0.7), policy=p)
        assert not any("R7" in c and "REQUIRE_REVIEW" in c for c in r.policy_checks)
    def test_boundary_confidence_below_threshold_review(self):
        p = SafetyPolicy(min_confidence_for_upgrade=0.7)
        assert _eval(ra=_ra("LOW", 0.699), policy=p).decision == REQUIRE_REVIEW


class TestToolRegistration:
    @patch("upgradepilot.agent.BedrockModel")
    def test_agent_has_safety_gate(self, mock_bedrock):
        mock_bedrock.return_value = MagicMock()
        from upgradepilot.agent import create_agent
        from upgradepilot.config import UpgradePilotConfig
        assert "run_safety_gate" in create_agent(UpgradePilotConfig()).tool_names

    @patch("upgradepilot.agent.BedrockModel")
    def test_agent_has_all_five_tools(self, mock_bedrock):
        mock_bedrock.return_value = MagicMock()
        from upgradepilot.agent import create_agent
        from upgradepilot.config import UpgradePilotConfig
        names = create_agent(UpgradePilotConfig()).tool_names
        for t in ("inspect_repository","fetch_changelog","check_security_advisories",
                  "run_risk_assessment","run_safety_gate"):
            assert t in names

    def test_tool_is_strands_decorated(self):
        from strands.tools.decorator import DecoratedFunctionTool
        from upgradepilot.tools.safety_gate import run_safety_gate
        assert isinstance(run_safety_gate, DecoratedFunctionTool)

    def test_tool_spec_name(self):
        from upgradepilot.tools.safety_gate import run_safety_gate
        assert run_safety_gate.tool_spec["name"] == "run_safety_gate"

    def test_tool_returns_dict(self):
        from upgradepilot.tools.safety_gate import run_safety_gate
        r = run_safety_gate(risk_assessment=_ra(), security_evidence=_sec(),
                            repo_evidence=_repo(), changelog_evidence=_cl())
        assert isinstance(r, dict) and r["decision"] in (ALLOW_UPGRADE, REQUIRE_REVIEW, BLOCK)


class TestReadOnly:
    def test_no_files_created(self, tmp_path):
        before = set(tmp_path.iterdir())
        _eval()
        assert set(tmp_path.iterdir()) == before

    def test_evaluate_is_pure(self):
        r1 = _eval(ra=_ra("LOW", 0.9))
        r2 = _eval(ra=_ra("LOW", 0.9))
        assert r1.decision == r2.decision and r1.reason == r2.reason

    def test_input_not_modified(self):
        ra = _ra("LOW", 0.9)
        orig = dict(ra)
        _eval(ra=ra)
        assert ra == orig

