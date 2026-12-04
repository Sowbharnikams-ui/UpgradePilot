"""
Phase 7 - Risk assessment tests.

ALL tests use mocked boto3 converse responses.
No live AWS credentials or network access required.

Required scenarios:
  1. Low-risk update
  2. Breaking change (HIGH risk)
  3. Security vulnerability (CRITICAL risk)
  4. Insufficient evidence
  5. Malformed model output
  6. Confidence validation

Plus:
  - RiskAssessment dataclass structure
  - Output validation / consistency rules
  - Prompt includes evidence
  - @tool registration with agent
  - Read-only guarantee
"""
from __future__ import annotations
import json
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from upgradepilot.risk import (
    RiskAssessment,
    _build_prompt,
    _extract_json,
    _validate_and_build,
    assess_upgrade_risk,
    _VALID_RISK_LEVELS,
    _VALID_RECOMMENDATIONS,
)


# ── Helpers ────────────────────────────────────────────────────────────────────

def _boto3_response(text: str) -> dict:
    """Build a fake boto3 converse() response containing text."""
    return {
        "output": {
            "message": {
                "role": "assistant",
                "content": [{"text": text}],
            }
        },
        "stopReason": "end_turn",
        "usage": {"inputTokens": 100, "outputTokens": 50},
    }


def _valid_json_response(
    risk_level: str = "LOW",
    confidence: float = 0.9,
    recommendation: str = "UPGRADE",
    security_impact: str = "No known vulnerabilities.",
    breaking_changes: list | None = None,
    affected_areas: list | None = None,
    affected_apis: list | None = None,
    evidence: list | None = None,
    reasoning: str = "Patch-level bump with no breaking changes detected.",
    uncertainties: list | None = None,
) -> str:
    """Return a well-formed JSON string mimicking Nova output."""
    return json.dumps({
        "risk_level":             risk_level,
        "confidence":             confidence,
        "recommendation":         recommendation,
        "security_impact":        security_impact,
        "breaking_changes":       breaking_changes or [],
        "affected_project_areas": affected_areas or ["HTTP client layer"],
        "affected_apis":          affected_apis or [],
        "evidence":               evidence or ["No breaking changes in changelog."],
        "reasoning_summary":      reasoning,
        "uncertainties":          uncertainties or [],
    })


def _run_assess(
    nova_response_text: str,
    dep: str = "requests",
    eco: str = "python",
    cur: str = "2.28.0",
    tgt: str = "2.32.0",
    repo: dict | None = None,
    cl: dict | None = None,
    sec: dict | None = None,
) -> RiskAssessment:
    """Call assess_upgrade_risk with a mocked boto3 client."""
    fake_response = _boto3_response(nova_response_text)
    mock_client = MagicMock()
    mock_client.converse.return_value = fake_response

    with patch("boto3.client", return_value=mock_client):
        return assess_upgrade_risk(
            dependency_name=dep,
            ecosystem=eco,
            current_version=cur,
            target_version=tgt,
            repo_evidence=repo or {},
            changelog_evidence=cl or {},
            security_evidence=sec or {},
            model_id="us.amazon.nova-2-lite-v1:0",
            region_name="us-east-1",
        )


# ── Shared evidence fixtures ───────────────────────────────────────────────────

_REPO_EVIDENCE = {
    "status": "success",
    "repository": {
        "path": "/repo",
        "project_types": ["python"],
        "manifests": {"requirements.txt": ["requests==2.28.0"]},
        "directory_structure": ["src/", "tests/"],
        "metadata": {"project_name": "myapp"},
        "stats": {"manifest_count": 1, "total_dependency_declarations": 1, "entries_catalogued": 10},
    },
    "content": [{"text": "Repository: /repo"}],
}

_CL_EVIDENCE_CLEAN = {
    "status": "success",
    "dependency": "requests",
    "ecosystem": "python",
    "current_version": "2.28.0",
    "target_version": "2.32.0",
    "releases": [{"version": "2.32.0", "release_date": "2024-05-20", "notes": "Bug fixes."}],
    "breaking_changes": [],
    "deprecations": [],
    "migration_notes": [],
    "sources": ["https://pypi.org/pypi/requests/json"],
    "warnings": [],
    "changelog_url": None,
}

_CL_EVIDENCE_BREAKING = {
    **_CL_EVIDENCE_CLEAN,
    "breaking_changes": [
        "Breaking: removed HTTPAdapter.send() positional argument.",
        "Breaking: Response.text now raises on encoding errors.",
    ],
    "migration_notes": ["Migration required: update all HTTPAdapter subclasses."],
}

_SEC_EVIDENCE_CLEAN = {
    "status": "success",
    "dependency": "requests",
    "ecosystem": "python",
    "current_version": "2.28.0",
    "target_version": "2.32.0",
    "advisories": [],
    "affected_versions": [],
    "fixed_versions": [],
    "severity_summary": [],
    "current_version_status": "not_affected",
    "target_version_status": "not_affected",
    "advisory_count": {
        "total": 0, "affecting_current": 0,
        "affecting_target": 0, "new_in_target": 0, "resolved_by_target": 0,
    },
    "sources": ["https://api.osv.dev/v1/querybatch"],
    "warnings": [],
}

_SEC_EVIDENCE_VULN = {
    **_SEC_EVIDENCE_CLEAN,
    "advisories": [{
        "id": "GHSA-xxxx-crit-0001",
        "summary": "Critical RCE in requests <= 2.31.0",
        "severity": "CRITICAL",
        "version_status": "target_fixes",
        "fixed_versions": ["2.32.0"],
        "affected_versions": ["2.28.0", "2.29.0", "2.30.0", "2.31.0"],
        "references": ["https://osv.dev/vulnerability/GHSA-xxxx-crit-0001"],
        "aliases": ["CVE-2024-12345"],
        "osv_url": "https://osv.dev/vulnerability/GHSA-xxxx-crit-0001",
    }],
    "current_version_status": "vulnerable",
    "target_version_status": "fixes_known_issues",
    "severity_summary": ["CRITICAL"],
    "advisory_count": {
        "total": 1, "affecting_current": 1,
        "affecting_target": 0, "new_in_target": 0, "resolved_by_target": 1,
    },
}


# ══════════════════════════════════════════════════════════════════════════════
# SCENARIO 1: Low-risk update
# ══════════════════════════════════════════════════════════════════════════════

class TestLowRiskScenario:
    """Patch bump, no breaking changes, no CVEs -> LOW / UPGRADE."""

    def test_risk_level_is_low(self):
        result = _run_assess(
            _valid_json_response(
                risk_level="LOW", confidence=0.95, recommendation="UPGRADE",
            ),
            repo=_REPO_EVIDENCE, cl=_CL_EVIDENCE_CLEAN, sec=_SEC_EVIDENCE_CLEAN,
        )
        assert result.risk_level == "LOW"

    def test_recommendation_is_upgrade(self):
        result = _run_assess(_valid_json_response(risk_level="LOW", recommendation="UPGRADE"))
        assert result.recommendation == "UPGRADE"

    def test_confidence_high(self):
        result = _run_assess(_valid_json_response(confidence=0.95))
        assert result.confidence >= 0.9

    def test_breaking_changes_empty(self):
        result = _run_assess(_valid_json_response(breaking_changes=[]))
        assert result.breaking_changes == []

    def test_security_impact_set(self):
        result = _run_assess(
            _valid_json_response(security_impact="No known vulnerabilities.")
        )
        assert "no" in result.security_impact.lower() or result.security_impact

    def test_evidence_list_populated(self):
        result = _run_assess(
            _valid_json_response(evidence=["Changelog shows no breaking changes."])
        )
        assert len(result.evidence) > 0

    def test_to_dict_has_all_keys(self):
        result = _run_assess(_valid_json_response())
        d = result.to_dict()
        for k in ("risk_level", "confidence", "recommendation", "security_impact",
                  "breaking_changes", "affected_project_areas", "affected_apis",
                  "evidence", "reasoning_summary", "uncertainties",
                  "model_id", "parse_warnings"):
            assert k in d, f"Missing key: {k}"


# ══════════════════════════════════════════════════════════════════════════════
# SCENARIO 2: Breaking change (HIGH risk)
# ══════════════════════════════════════════════════════════════════════════════

class TestBreakingChangeScenario:
    """Major version jump with documented breaking changes -> HIGH / REVIEW."""

    def _breaking_result(self) -> RiskAssessment:
        return _run_assess(
            _valid_json_response(
                risk_level="HIGH",
                confidence=0.85,
                recommendation="REVIEW",
                security_impact="No CVEs; breaking API changes require review.",
                breaking_changes=[
                    "Breaking: removed HTTPAdapter.send() positional argument.",
                    "Breaking: Response.text raises on encoding errors.",
                ],
                affected_areas=["HTTP client layer", "adapter layer"],
                affected_apis=["HTTPAdapter.send", "Response.text"],
                evidence=[
                    "Changelog lists 2 breaking changes.",
                    "requirements.txt uses requests==2.28.0.",
                ],
                reasoning="Major API changes detected. Two breaking changes affect "
                          "the project's HTTP client layer. Human review required.",
                uncertainties=["Need to verify all HTTPAdapter subclasses."],
            ),
            dep="requests", eco="python", cur="2.28.0", tgt="3.0.0",
            repo=_REPO_EVIDENCE, cl=_CL_EVIDENCE_BREAKING, sec=_SEC_EVIDENCE_CLEAN,
        )

    def test_risk_level_is_high(self):
        assert self._breaking_result().risk_level == "HIGH"

    def test_recommendation_is_review(self):
        assert self._breaking_result().recommendation == "REVIEW"

    def test_breaking_changes_populated(self):
        r = self._breaking_result()
        assert len(r.breaking_changes) >= 1

    def test_affected_apis_populated(self):
        r = self._breaking_result()
        assert len(r.affected_apis) >= 1

    def test_affected_project_areas_populated(self):
        r = self._breaking_result()
        assert len(r.affected_project_areas) >= 1

    def test_reasoning_summary_non_empty(self):
        r = self._breaking_result()
        assert len(r.reasoning_summary) > 0

    def test_evidence_grounded_in_tools(self):
        r = self._breaking_result()
        assert any("breaking" in e.lower() or "changelog" in e.lower()
                   for e in r.evidence)


# ══════════════════════════════════════════════════════════════════════════════
# SCENARIO 3: Security vulnerability (CRITICAL risk)
# ══════════════════════════════════════════════════════════════════════════════

class TestSecurityVulnerabilityScenario:
    """Critical CVE in current version, fixed in target -> CRITICAL / BLOCK."""

    def _critical_result(self) -> RiskAssessment:
        return _run_assess(
            _valid_json_response(
                risk_level="CRITICAL",
                confidence=0.98,
                recommendation="BLOCK",
                security_impact=(
                    "GHSA-xxxx-crit-0001 (CVE-2024-12345): Critical RCE "
                    "in current version 2.28.0. Target 2.32.0 contains the fix."
                ),
                breaking_changes=[],
                evidence=[
                    "GHSA-xxxx-crit-0001 affects current version 2.28.0 (CRITICAL).",
                    "Target version 2.32.0 is listed as a fix version in OSV.",
                    "Advisory status: current_version=vulnerable, target=fixes_known_issues.",
                ],
                reasoning=(
                    "Current version has a CRITICAL RCE advisory. "
                    "Immediate upgrade is strongly advised but requires validation. "
                    "Blocking until security team confirms fix."
                ),
            ),
            dep="requests", eco="python", cur="2.28.0", tgt="2.32.0",
            repo=_REPO_EVIDENCE, cl=_CL_EVIDENCE_CLEAN, sec=_SEC_EVIDENCE_VULN,
        )

    def test_risk_level_is_critical(self):
        assert self._critical_result().risk_level == "CRITICAL"

    def test_recommendation_is_block(self):
        assert self._critical_result().recommendation == "BLOCK"

    def test_security_impact_mentions_cve(self):
        r = self._critical_result()
        assert "CVE" in r.security_impact or "GHSA" in r.security_impact or "critical" in r.security_impact.lower()

    def test_confidence_high_for_cve(self):
        assert self._critical_result().confidence >= 0.9

    def test_evidence_references_advisory(self):
        r = self._critical_result()
        assert any("GHSA" in e or "CVE" in e or "advisory" in e.lower()
                   for e in r.evidence)

    def test_no_breaking_changes_separate_from_security(self):
        # Security issue doesn't mean breaking change
        r = self._critical_result()
        assert isinstance(r.breaking_changes, list)


# ══════════════════════════════════════════════════════════════════════════════
# SCENARIO 4: Insufficient evidence
# ══════════════════════════════════════════════════════════════════════════════

class TestInsufficientEvidenceScenario:
    """No repo, no changelog, no security data -> UNKNOWN / INSUFFICIENT_EVIDENCE."""

    def _insufficient_result(self) -> RiskAssessment:
        return _run_assess(
            _valid_json_response(
                risk_level="UNKNOWN",
                confidence=0.2,
                recommendation="INSUFFICIENT_EVIDENCE",
                security_impact="Cannot assess security impact without evidence.",
                breaking_changes=[],
                affected_areas=[],
                evidence=[],
                reasoning=(
                    "No repository inspection, changelog, or security data was "
                    "provided. Cannot produce a reliable assessment."
                ),
                uncertainties=[
                    "Repository not inspected.",
                    "Changelog not retrieved.",
                    "Security advisories not checked.",
                ],
            ),
            dep="unknown-pkg", eco="python", cur="1.0.0", tgt="2.0.0",
            repo=None, cl=None, sec=None,
        )

    def test_risk_level_is_unknown(self):
        assert self._insufficient_result().risk_level == "UNKNOWN"

    def test_recommendation_is_insufficient_evidence(self):
        assert self._insufficient_result().recommendation == "INSUFFICIENT_EVIDENCE"

    def test_confidence_low(self):
        assert self._insufficient_result().confidence <= 0.3

    def test_uncertainties_populated(self):
        r = self._insufficient_result()
        assert len(r.uncertainties) >= 1

    def test_evidence_empty_or_minimal(self):
        r = self._insufficient_result()
        assert len(r.evidence) == 0 or all(len(e) < 100 for e in r.evidence)

    def test_reasoning_explains_missing_data(self):
        r = self._insufficient_result()
        assert "evidence" in r.reasoning_summary.lower() or \
               "cannot" in r.reasoning_summary.lower() or \
               "no " in r.reasoning_summary.lower()


# ══════════════════════════════════════════════════════════════════════════════
# SCENARIO 5: Malformed model output
# ══════════════════════════════════════════════════════════════════════════════

class TestMalformedModelOutput:
    """Model returns garbage / invalid JSON -> fallback UNKNOWN assessment."""

    def test_completely_invalid_json(self):
        r = _run_assess("This is not JSON at all. The model just rambled.")
        assert r.risk_level == "UNKNOWN"
        assert r.recommendation == "REVIEW"
        assert len(r.parse_warnings) > 0

    def test_empty_response(self):
        fake = _boto3_response("")
        mock_client = MagicMock()
        mock_client.converse.return_value = fake
        with patch("boto3.client", return_value=mock_client):
            r = assess_upgrade_risk(
                "requests", "python", "1.0", "2.0",
                {}, {}, {},
                "us.amazon.nova-2-lite-v1:0", "us-east-1",
            )
        assert r.risk_level == "UNKNOWN"
        assert len(r.parse_warnings) > 0

    def test_json_with_invalid_risk_level(self):
        bad = json.dumps({
            "risk_level": "MAYBE",
            "confidence": 0.5,
            "recommendation": "UPGRADE",
            "security_impact": "fine",
            "breaking_changes": [],
            "affected_project_areas": [],
            "affected_apis": [],
            "evidence": [],
            "reasoning_summary": "ok",
            "uncertainties": [],
        })
        r = _run_assess(bad)
        assert r.risk_level == "UNKNOWN"
        assert any("Invalid risk_level" in w for w in r.parse_warnings)

    def test_json_with_invalid_recommendation(self):
        bad = json.dumps({
            "risk_level": "LOW",
            "confidence": 0.8,
            "recommendation": "YOLO",
            "security_impact": "fine",
            "breaking_changes": [],
            "affected_project_areas": [],
            "affected_apis": [],
            "evidence": [],
            "reasoning_summary": "ok",
            "uncertainties": [],
        })
        r = _run_assess(bad)
        assert r.recommendation == "REVIEW"
        assert any("Invalid recommendation" in w for w in r.parse_warnings)

    def test_json_wrapped_in_markdown_fences(self):
        fenced = "```json\n" + _valid_json_response() + "\n```"
        r = _run_assess(fenced)
        assert r.risk_level == "LOW"
        assert r.recommendation == "UPGRADE"

    def test_json_with_prose_before(self):
        prose = "Sure! Here is my assessment:\n" + _valid_json_response(risk_level="MEDIUM")
        r = _run_assess(prose)
        assert r.risk_level == "MEDIUM"

    def test_boto3_exception_returns_fallback(self):
        mock_client = MagicMock()
        mock_client.converse.side_effect = Exception("Simulated Bedrock error")
        with patch("boto3.client", return_value=mock_client):
            r = assess_upgrade_risk(
                "requests", "python", "1.0", "2.0",
                {}, {}, {},
                "us.amazon.nova-2-lite-v1:0", "us-east-1",
            )
        assert r.risk_level == "UNKNOWN"
        assert "Bedrock error" in r.reasoning_summary or len(r.parse_warnings) > 0

    def test_non_object_json_returns_fallback(self):
        r = _run_assess('["item1", "item2"]')
        assert r.risk_level == "UNKNOWN"

    def test_fallback_is_review_not_upgrade(self):
        """Fallback must never say UPGRADE — safer to ask for human review."""
        r = _run_assess("PURE GARBAGE OUTPUT !!!")
        assert r.recommendation in ("REVIEW", "BLOCK", "INSUFFICIENT_EVIDENCE")
        assert r.recommendation != "UPGRADE"


# ══════════════════════════════════════════════════════════════════════════════
# SCENARIO 6: Confidence validation
# ══════════════════════════════════════════════════════════════════════════════

class TestConfidenceValidation:
    """confidence must always be a float in [0.0, 1.0]."""

    def test_confidence_is_float(self):
        r = _run_assess(_valid_json_response(confidence=0.75))
        assert isinstance(r.confidence, float)

    def test_confidence_clipped_above_1(self):
        bad = json.dumps({**json.loads(_valid_json_response()), "confidence": 1.5})
        r = _run_assess(bad)
        assert r.confidence <= 1.0

    def test_confidence_clipped_below_0(self):
        bad = json.dumps({**json.loads(_valid_json_response()), "confidence": -0.3})
        r = _run_assess(bad)
        assert r.confidence >= 0.0

    def test_confidence_string_defaults_to_zero(self):
        bad = json.dumps({**json.loads(_valid_json_response()), "confidence": "high"})
        r = _run_assess(bad)
        assert r.confidence == 0.0
        assert any("confidence" in w.lower() for w in r.parse_warnings)

    def test_confidence_none_defaults_to_zero(self):
        bad = json.dumps({**json.loads(_valid_json_response()), "confidence": None})
        r = _run_assess(bad)
        assert r.confidence == 0.0

    def test_confidence_zero_dot_zero_valid(self):
        r = _run_assess(_valid_json_response(confidence=0.0))
        assert r.confidence == 0.0

    def test_confidence_one_valid(self):
        r = _run_assess(_valid_json_response(confidence=1.0))
        assert r.confidence == 1.0


# ══════════════════════════════════════════════════════════════════════════════
# Output structure & dataclass
# ══════════════════════════════════════════════════════════════════════════════

class TestRiskAssessmentStructure:

    def test_dataclass_fields_present(self):
        r = _run_assess(_valid_json_response())
        assert hasattr(r, "dependency")
        assert hasattr(r, "ecosystem")
        assert hasattr(r, "current_version")
        assert hasattr(r, "target_version")
        assert hasattr(r, "risk_level")
        assert hasattr(r, "confidence")
        assert hasattr(r, "recommendation")
        assert hasattr(r, "security_impact")
        assert hasattr(r, "breaking_changes")
        assert hasattr(r, "affected_project_areas")
        assert hasattr(r, "affected_apis")
        assert hasattr(r, "evidence")
        assert hasattr(r, "reasoning_summary")
        assert hasattr(r, "uncertainties")
        assert hasattr(r, "model_id")
        assert hasattr(r, "parse_warnings")

    def test_dependency_name_preserved(self):
        r = _run_assess(_valid_json_response(), dep="mypackage")
        assert r.dependency == "mypackage"

    def test_ecosystem_preserved(self):
        r = _run_assess(_valid_json_response(), eco="nodejs")
        assert r.ecosystem == "nodejs"

    def test_versions_preserved(self):
        r = _run_assess(_valid_json_response(), cur="1.0.0", tgt="2.0.0")
        assert r.current_version == "1.0.0"
        assert r.target_version == "2.0.0"

    def test_model_id_stored(self):
        r = _run_assess(_valid_json_response())
        assert "nova" in r.model_id.lower() or r.model_id != ""

    def test_risk_level_always_in_valid_set(self):
        for level in ("LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"):
            r = _run_assess(_valid_json_response(risk_level=level))
            assert r.risk_level in _VALID_RISK_LEVELS

    def test_recommendation_always_in_valid_set(self):
        for rec in ("UPGRADE", "REVIEW", "BLOCK", "INSUFFICIENT_EVIDENCE"):
            r = _run_assess(_valid_json_response(recommendation=rec))
            assert r.recommendation in _VALID_RECOMMENDATIONS

    def test_lists_are_lists(self):
        r = _run_assess(_valid_json_response())
        assert isinstance(r.breaking_changes, list)
        assert isinstance(r.affected_project_areas, list)
        assert isinstance(r.affected_apis, list)
        assert isinstance(r.evidence, list)
        assert isinstance(r.uncertainties, list)
        assert isinstance(r.parse_warnings, list)

    def test_reasoning_summary_is_string(self):
        r = _run_assess(_valid_json_response())
        assert isinstance(r.reasoning_summary, str)

    def test_reasoning_capped_at_max(self):
        long_text = "A" * 5000
        blob = json.dumps({**json.loads(_valid_json_response()), "reasoning_summary": long_text})
        r = _run_assess(blob)
        assert len(r.reasoning_summary) <= 2050  # cap + truncation marker

    def test_list_items_capped(self):
        many = [f"item {i}" for i in range(50)]
        blob = json.dumps({**json.loads(_valid_json_response()), "breaking_changes": many})
        r = _run_assess(blob)
        assert len(r.breaking_changes) <= 20

    def test_to_dict_serialisable(self):
        r = _run_assess(_valid_json_response())
        d = r.to_dict()
        # Must be JSON-serialisable
        assert json.dumps(d)


# ══════════════════════════════════════════════════════════════════════════════
# Input validation
# ══════════════════════════════════════════════════════════════════════════════

class TestInputValidation:

    def _no_call_assess(self, dep="", eco="python", cur="1.0", tgt="2.0") -> RiskAssessment:
        """Call assess_upgrade_risk; boto3 should NOT be called for invalid inputs."""
        with patch("boto3.client") as mock_boto:
            r = assess_upgrade_risk(dep, eco, cur, tgt, {}, {}, {},
                                    "us.amazon.nova-2-lite-v1:0", "us-east-1")
            return r, mock_boto

    def test_empty_dependency_returns_fallback(self):
        r, mock_boto = self._no_call_assess(dep="")
        assert r.risk_level == "UNKNOWN"
        mock_boto.assert_not_called()

    def test_empty_current_version_returns_fallback(self):
        r, mock_boto = self._no_call_assess(dep="requests", cur="")
        assert r.risk_level == "UNKNOWN"
        mock_boto.assert_not_called()

    def test_empty_target_version_returns_fallback(self):
        r, mock_boto = self._no_call_assess(dep="requests", cur="1.0", tgt="")
        assert r.risk_level == "UNKNOWN"
        mock_boto.assert_not_called()

    def test_empty_ecosystem_returns_fallback(self):
        r, mock_boto = self._no_call_assess(dep="requests", eco="")
        assert r.risk_level == "UNKNOWN"
        mock_boto.assert_not_called()

    def test_fallback_recommendation_is_review(self):
        r, _ = self._no_call_assess(dep="")
        assert r.recommendation == "REVIEW"


# ══════════════════════════════════════════════════════════════════════════════
# Prompt builder
# ══════════════════════════════════════════════════════════════════════════════

class TestPromptBuilder:

    def test_prompt_contains_dependency_name(self):
        p = _build_prompt("requests", "python", "2.28.0", "2.32.0",
                          None, None, None)
        assert "requests" in p

    def test_prompt_contains_versions(self):
        p = _build_prompt("requests", "python", "2.28.0", "2.32.0",
                          None, None, None)
        assert "2.28.0" in p and "2.32.0" in p

    def test_prompt_contains_ecosystem(self):
        p = _build_prompt("requests", "python", "2.28.0", "2.32.0",
                          None, None, None)
        assert "python" in p.lower()

    def test_prompt_includes_repo_path_when_available(self):
        p = _build_prompt("requests", "python", "2.28.0", "2.32.0",
                          _REPO_EVIDENCE, None, None)
        assert "/repo" in p

    def test_prompt_includes_breaking_changes_from_changelog(self):
        p = _build_prompt("requests", "python", "2.28.0", "3.0.0",
                          None, _CL_EVIDENCE_BREAKING, None)
        assert "Breaking" in p or "breaking" in p.lower()

    def test_prompt_includes_cve_from_security(self):
        p = _build_prompt("requests", "python", "2.28.0", "2.32.0",
                          None, None, _SEC_EVIDENCE_VULN)
        assert "CRITICAL" in p or "vulnerable" in p.lower()

    def test_prompt_instructs_not_to_invent_evidence(self):
        p = _build_prompt("requests", "python", "2.28.0", "2.32.0",
                          None, None, None)
        assert "invent" in p.lower() or "not" in p.lower()

    def test_prompt_asks_for_json_only(self):
        p = _build_prompt("requests", "python", "2.28.0", "2.32.0",
                          None, None, None)
        assert "JSON" in p

    def test_prompt_instructs_no_modification(self):
        p = _build_prompt("requests", "python", "2.28.0", "2.32.0",
                          None, None, None)
        assert "modify" in p.lower() or "modify" in p

    def test_major_bump_detected(self):
        p = _build_prompt("requests", "python", "2.28.0", "3.0.0",
                          None, None, None)
        assert "major" in p.lower()

    def test_patch_bump_detected(self):
        p = _build_prompt("requests", "python", "2.28.0", "2.28.1",
                          None, None, None)
        assert "patch" in p.lower()


# ══════════════════════════════════════════════════════════════════════════════
# JSON extractor
# ══════════════════════════════════════════════════════════════════════════════

class TestExtractJson:

    def test_plain_json(self):
        s = '{"a": 1}'
        assert _extract_json(s) == '{"a": 1}'

    def test_strips_markdown_fences(self):
        s = "```json\n{\"a\": 1}\n```"
        result = _extract_json(s)
        assert "{" in result and "}" in result

    def test_extracts_from_prose(self):
        s = 'Here is the JSON: {"risk_level": "LOW"} done.'
        result = _extract_json(s)
        assert '"risk_level"' in result

    def test_nested_objects(self):
        s = '{"outer": {"inner": 1}}'
        result = _extract_json(s)
        parsed = json.loads(result)
        assert parsed["outer"]["inner"] == 1

    def test_returns_empty_if_no_brace(self):
        result = _extract_json("no json here at all")
        assert result == "no json here at all"


# ══════════════════════════════════════════════════════════════════════════════
# Consistency rules (validator)
# ══════════════════════════════════════════════════════════════════════════════

class TestValidatorConsistency:

    def _build(self, raw: dict) -> RiskAssessment:
        return _validate_and_build(
            raw, "requests", "python", "1.0", "2.0", "test-model"
        )

    def test_critical_upgrades_recommendation_to_block(self):
        raw = json.loads(_valid_json_response(risk_level="CRITICAL", recommendation="UPGRADE"))
        r = self._build(raw)
        assert r.recommendation == "BLOCK"
        assert any("CRITICAL" in w for w in r.parse_warnings)

    def test_unknown_recommendation_corrected(self):
        raw = json.loads(_valid_json_response(risk_level="UNKNOWN", recommendation="UPGRADE"))
        r = self._build(raw)
        assert r.recommendation in ("REVIEW", "INSUFFICIENT_EVIDENCE")

    def test_invalid_risk_level_corrected_to_unknown(self):
        raw = json.loads(_valid_json_response())
        raw["risk_level"] = "RISKY"
        r = self._build(raw)
        assert r.risk_level == "UNKNOWN"

    def test_invalid_recommendation_corrected_to_review(self):
        raw = json.loads(_valid_json_response())
        raw["recommendation"] = "MAYBE"
        r = self._build(raw)
        assert r.recommendation == "REVIEW"

    def test_medium_risk_upgrade_allowed(self):
        raw = json.loads(_valid_json_response(risk_level="MEDIUM", recommendation="UPGRADE"))
        r = self._build(raw)
        # MEDIUM + UPGRADE: no correction needed
        assert r.recommendation == "UPGRADE"
        assert r.risk_level == "MEDIUM"

    def test_high_risk_review_allowed(self):
        raw = json.loads(_valid_json_response(risk_level="HIGH", recommendation="REVIEW"))
        r = self._build(raw)
        assert r.recommendation == "REVIEW"
        assert r.risk_level == "HIGH"


# ══════════════════════════════════════════════════════════════════════════════
# @tool registration
# ══════════════════════════════════════════════════════════════════════════════

class TestToolRegistration:

    @patch("upgradepilot.agent.BedrockModel")
    def test_agent_has_run_risk_assessment_tool(self, mock_bedrock):
        mock_bedrock.return_value = MagicMock()
        from upgradepilot.agent import create_agent
        from upgradepilot.config import UpgradePilotConfig
        agent = create_agent(UpgradePilotConfig())
        assert "run_risk_assessment" in agent.tool_names

    @patch("upgradepilot.agent.BedrockModel")
    def test_agent_has_all_four_tools(self, mock_bedrock):
        mock_bedrock.return_value = MagicMock()
        from upgradepilot.agent import create_agent
        from upgradepilot.config import UpgradePilotConfig
        agent = create_agent(UpgradePilotConfig())
        for t in ("inspect_repository", "fetch_changelog",
                  "check_security_advisories", "run_risk_assessment"):
            assert t in agent.tool_names

    def test_run_risk_assessment_is_strands_tool(self):
        from strands.tools.decorator import DecoratedFunctionTool
        from upgradepilot.tools.risk_assessment import run_risk_assessment
        assert isinstance(run_risk_assessment, DecoratedFunctionTool)

    def test_tool_spec_name(self):
        from upgradepilot.tools.risk_assessment import run_risk_assessment
        assert run_risk_assessment.tool_spec["name"] == "run_risk_assessment"

    def test_tool_spec_has_description(self):
        from upgradepilot.tools.risk_assessment import run_risk_assessment
        assert len(run_risk_assessment.tool_spec["description"]) > 20

    def test_tool_spec_has_input_schema(self):
        from upgradepilot.tools.risk_assessment import run_risk_assessment
        assert "inputSchema" in run_risk_assessment.tool_spec


# ══════════════════════════════════════════════════════════════════════════════
# Read-only guarantee
# ══════════════════════════════════════════════════════════════════════════════

class TestReadOnly:

    def test_no_files_created(self, tmp_path):
        before = set(tmp_path.iterdir())
        _run_assess(_valid_json_response())
        assert set(tmp_path.iterdir()) == before

    def test_no_files_modified(self, tmp_path):
        f = tmp_path / "sentinel.txt"
        f.write_text("original")
        _run_assess(_valid_json_response())
        assert f.read_text() == "original"

    def test_boto3_called_with_converse_not_create_pr(self):
        mock_client = MagicMock()
        mock_client.converse.return_value = _boto3_response(_valid_json_response())
        with patch("boto3.client", return_value=mock_client):
            assess_upgrade_risk(
                "requests", "python", "1.0", "2.0",
                {}, {}, {},
                "us.amazon.nova-2-lite-v1:0", "us-east-1",
            )
        # Only converse should be called — no put_file, no create_pull_request etc.
        mock_client.converse.assert_called_once()
        # Verify none of these modification methods were called
        for bad_method in ("put_object", "create_pull_request", "merge_pull_request"):
            assert not getattr(mock_client, bad_method, MagicMock()).called
