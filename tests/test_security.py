"""
Phase 6 — Security advisory tool structural tests.

ALL tests in this file use mocked HTTP responses.
No real network access is required for this suite.

Tests cover:
  - Output structure / required keys
  - Input validation (empty fields, invalid ecosystem)
  - Network / HTTP failure handling
  - Python (PyPI) advisory detection
  - Node.js (npm) advisory detection
  - Java (Maven) advisory detection
  - Current-version-vulnerable / target-version-fixes scenarios
  - Target-version still-vulnerable scenario
  - New issue introduced by upgrade
  - No advisories found (clean package)
  - Severity extraction (CVSS, ecosystem_specific, database_specific)
  - Fixed-version extraction from ranges
  - Affected-version listing
  - Bounded output (advisory cap)
  - Read-only behaviour (no file modification)
  - Agent registration
"""

from __future__ import annotations

import json
import sys
import urllib.error
from pathlib import Path
from unittest.mock import MagicMock, call, patch

import pytest

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from upgradepilot.tools.security import check_security_advisories


# ── Mock-response factories ────────────────────────────────────────────────────

def _mock_urlopen(data: dict | list) -> MagicMock:
    """Return a mock that acts as a context-manager yielding JSON bytes."""
    body = json.dumps(data).encode()
    cm = MagicMock()
    cm.__enter__ = MagicMock(return_value=cm)
    cm.__exit__  = MagicMock(return_value=False)
    cm.read      = MagicMock(return_value=body)
    return cm


def _http_error(code: int = 404) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        url="https://api.osv.dev/v1/querybatch",
        code=code, msg="Not Found", hdrs=None, fp=None,  # type: ignore[arg-type]
    )


def _url_error() -> urllib.error.URLError:
    return urllib.error.URLError(reason="Name or service not known")


# ── Shared OSV fixture data ────────────────────────────────────────────────────

# querybatch response: current_version has GHSA-xxxx, target does not
_BATCH_CUR_ONLY = {
    "results": [
        {"vulns": [{"id": "GHSA-xxxx-1234-abcd", "modified": "2024-01-01T00:00:00Z"}]},
        {"vulns": []},
    ]
}

# querybatch response: both versions have GHSA-xxxx (still vulnerable)
_BATCH_BOTH = {
    "results": [
        {"vulns": [{"id": "GHSA-xxxx-1234-abcd", "modified": "2024-01-01T00:00:00Z"}]},
        {"vulns": [{"id": "GHSA-xxxx-1234-abcd", "modified": "2024-01-01T00:00:00Z"}]},
    ]
}

# querybatch response: no advisories for either version
_BATCH_NONE = {
    "results": [
        {"vulns": []},
        {"vulns": []},
    ]
}

# querybatch response: target introduces a NEW issue not in current
_BATCH_NEW_IN_TARGET = {
    "results": [
        {"vulns": []},
        {"vulns": [{"id": "GHSA-yyyy-5678-efgh", "modified": "2024-06-01T00:00:00Z"}]},
    ]
}

# Full advisory record returned by GET /v1/vulns/{id}
def _full_advisory(
    adv_id: str = "GHSA-xxxx-1234-abcd",
    severity_field: str = "HIGH",       # in database_specific
    cvss_score: str | None = None,      # if set, goes into top-level severity[]
    fixed: list[str] | None = None,
    affected_versions: list[str] | None = None,
    aliases: list[str] | None = None,
) -> dict:
    adv: dict = {
        "id":        adv_id,
        "summary":   f"Test advisory {adv_id}",
        "details":   f"Detailed description for {adv_id}.",
        "published": "2024-01-01T00:00:00Z",
        "modified":  "2024-03-15T00:00:00Z",
        "aliases":   aliases or ["CVE-2024-99999"],
        "references": [
            {"type": "WEB", "url": f"https://github.com/advisories/{adv_id}"},
            {"type": "WEB", "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-99999"},
        ],
        "affected": [
            {
                "package": {"name": "requests", "ecosystem": "PyPI"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": "2.0.0"},
                            {"fixed": (fixed or ["2.32.0"])[0]},
                        ],
                    }
                ],
                "versions": affected_versions or ["2.28.0", "2.29.0", "2.30.0", "2.31.0"],
                "database_specific": {"severity": severity_field},
            }
        ],
    }
    if cvss_score is not None:
        adv["severity"] = [{"type": "CVSS_V3", "score": cvss_score}]
    return adv


# ── Helper: build side_effect list for a typical call ─────────────────────────

def _side_effects_cur_fixes(full_adv: dict | None = None) -> list:
    """querybatch (cur has issue, tgt clean) then one full-record GET."""
    adv = full_adv or _full_advisory()
    return [
        _mock_urlopen(_BATCH_CUR_ONLY),
        _mock_urlopen(adv),
    ]


# ══════════════════════════════════════════════════════════════════════════════
# 1. Output structure
# ══════════════════════════════════════════════════════════════════════════════

class TestOutputStructure:

    def _call(self, side_effects):
        with patch("urllib.request.urlopen", side_effect=side_effects):
            return check_security_advisories(
                "requests", "python", "2.28.0", "2.32.0"
            )

    def test_has_all_required_keys(self):
        result = self._call(_side_effects_cur_fixes())
        required = (
            "status", "dependency", "ecosystem", "current_version",
            "target_version", "advisories", "affected_versions",
            "fixed_versions", "severity_summary", "current_version_status",
            "target_version_status", "advisory_count", "sources", "warnings",
        )
        for k in required:
            assert k in result, f"Missing key: {k}"

    def test_status_success(self):
        result = self._call(_side_effects_cur_fixes())
        assert result["status"] == "success"

    def test_dependency_preserved(self):
        result = self._call(_side_effects_cur_fixes())
        assert result["dependency"] == "requests"

    def test_ecosystem_preserved(self):
        result = self._call(_side_effects_cur_fixes())
        assert result["ecosystem"] == "python"

    def test_versions_preserved(self):
        result = self._call(_side_effects_cur_fixes())
        assert result["current_version"] == "2.28.0"
        assert result["target_version"]  == "2.32.0"

    def test_advisories_is_list(self):
        result = self._call(_side_effects_cur_fixes())
        assert isinstance(result["advisories"], list)

    def test_advisory_count_is_dict(self):
        result = self._call(_side_effects_cur_fixes())
        cnt = result["advisory_count"]
        assert isinstance(cnt, dict)
        for k in ("total", "affecting_current", "affecting_target",
                  "new_in_target", "resolved_by_target"):
            assert k in cnt

    def test_sources_is_non_empty_list(self):
        result = self._call(_side_effects_cur_fixes())
        assert isinstance(result["sources"], list)
        assert len(result["sources"]) > 0

    def test_sources_contain_osv_url(self):
        result = self._call(_side_effects_cur_fixes())
        assert any("osv.dev" in s for s in result["sources"])

    def test_warnings_is_list(self):
        result = self._call(_side_effects_cur_fixes())
        assert isinstance(result["warnings"], list)

    def test_osv_ecosystem_field_present(self):
        result = self._call(_side_effects_cur_fixes())
        assert "osv_ecosystem" in result
        assert result["osv_ecosystem"] == "PyPI"


# ══════════════════════════════════════════════════════════════════════════════
# 2. Advisory record structure
# ══════════════════════════════════════════════════════════════════════════════

class TestAdvisoryRecordStructure:

    def _get_advisory(self) -> dict:
        with patch("urllib.request.urlopen",
                   side_effect=_side_effects_cur_fixes()):
            result = check_security_advisories(
                "requests", "python", "2.28.0", "2.32.0"
            )
        assert result["advisories"], "Expected at least one advisory"
        return result["advisories"][0]

    def test_advisory_has_id(self):
        assert self._get_advisory()["id"] == "GHSA-xxxx-1234-abcd"

    def test_advisory_has_summary(self):
        assert isinstance(self._get_advisory()["summary"], str)

    def test_advisory_has_severity(self):
        assert "severity" in self._get_advisory()

    def test_advisory_has_fixed_versions(self):
        adv = self._get_advisory()
        assert "fixed_versions" in adv
        assert isinstance(adv["fixed_versions"], list)

    def test_advisory_has_affected_versions(self):
        adv = self._get_advisory()
        assert "affected_versions" in adv

    def test_advisory_has_references(self):
        adv = self._get_advisory()
        assert isinstance(adv["references"], list)
        assert len(adv["references"]) > 0

    def test_advisory_has_osv_url(self):
        adv = self._get_advisory()
        assert "osv_url" in adv
        assert "osv.dev" in adv["osv_url"]

    def test_advisory_has_version_status(self):
        adv = self._get_advisory()
        assert "version_status" in adv

    def test_advisory_has_aliases(self):
        adv = self._get_advisory()
        assert "aliases" in adv

    def test_advisory_published_date_format(self):
        adv = self._get_advisory()
        pub = adv.get("published")
        if pub:
            assert len(pub) == 10          # YYYY-MM-DD


# ══════════════════════════════════════════════════════════════════════════════
# 3. Input validation
# ══════════════════════════════════════════════════════════════════════════════

class TestInputValidation:

    def test_empty_dependency_returns_error(self):
        r = check_security_advisories("", "python", "1.0", "2.0")
        assert r["status"] == "error"

    def test_whitespace_dependency_returns_error(self):
        r = check_security_advisories("   ", "python", "1.0", "2.0")
        assert r["status"] == "error"

    def test_empty_current_version_returns_error(self):
        r = check_security_advisories("requests", "python", "", "2.0")
        assert r["status"] == "error"

    def test_empty_target_version_returns_error(self):
        r = check_security_advisories("requests", "python", "1.0", "")
        assert r["status"] == "error"

    def test_invalid_ecosystem_returns_error(self):
        r = check_security_advisories("requests", "ruby", "1.0", "2.0")
        assert r["status"] == "error"
        assert any("ecosystem" in w.lower() or "ruby" in w for w in r["warnings"])

    def test_empty_ecosystem_returns_error(self):
        r = check_security_advisories("requests", "", "1.0", "2.0")
        assert r["status"] == "error"

    def test_error_result_has_required_keys(self):
        r = check_security_advisories("", "python", "1.0", "2.0")
        for k in ("status", "dependency", "ecosystem", "advisories",
                  "sources", "warnings"):
            assert k in r

    def test_error_advisories_is_empty_list(self):
        r = check_security_advisories("", "python", "1.0", "2.0")
        assert r["advisories"] == []


# ══════════════════════════════════════════════════════════════════════════════
# 4. Network / HTTP failure handling
# ══════════════════════════════════════════════════════════════════════════════

class TestNetworkFailures:

    def test_http_error_on_querybatch_returns_error(self):
        with patch("urllib.request.urlopen", side_effect=_http_error(503)):
            r = check_security_advisories("requests", "python", "2.28.0", "2.32.0")
        assert r["status"] == "error"
        assert any("503" in w or "HTTP" in w for w in r["warnings"])

    def test_url_error_on_querybatch_returns_error(self):
        with patch("urllib.request.urlopen", side_effect=_url_error()):
            r = check_security_advisories("requests", "python", "2.28.0", "2.32.0")
        assert r["status"] == "error"
        assert len(r["warnings"]) > 0

    def test_http_error_on_full_record_adds_warning_not_crash(self):
        """querybatch succeeds but individual GET /v1/vulns/{id} fails."""
        with patch("urllib.request.urlopen", side_effect=[
            _mock_urlopen(_BATCH_CUR_ONLY),  # querybatch succeeds
            _http_error(500),                # full record fetch fails
        ]):
            r = check_security_advisories("requests", "python", "2.28.0", "2.32.0")
        # Should still succeed overall, but warn about failed fetch
        assert r["status"] == "success"
        assert any("GHSA-xxxx" in w or "Could not fetch" in w
                   for w in r["warnings"])

    def test_npm_network_error_returns_error(self):
        with patch("urllib.request.urlopen", side_effect=_url_error()):
            r = check_security_advisories("lodash", "nodejs", "4.17.19", "4.17.21")
        assert r["status"] == "error"

    def test_maven_network_error_returns_error(self):
        with patch("urllib.request.urlopen", side_effect=_url_error()):
            r = check_security_advisories(
                "org.springframework:spring-core", "java", "5.3.20", "6.0.0"
            )
        assert r["status"] == "error"


# ══════════════════════════════════════════════════════════════════════════════
# 5. Ecosystem routing / OSV ecosystem strings
# ══════════════════════════════════════════════════════════════════════════════

class TestEcosystemRouting:

    def _capture_post_body(self, ecosystem_internal: str, dep: str) -> dict:
        """Run the tool and capture the JSON body sent to OSV."""
        captured_bodies: list[bytes] = []

        original_urlopen = __import__("urllib.request", fromlist=["urlopen"]).urlopen

        def mock_open(req, timeout=None):
            if hasattr(req, "data") and req.data:
                captured_bodies.append(req.data)
            return _mock_urlopen(_BATCH_NONE)

        with patch("urllib.request.urlopen", side_effect=mock_open):
            check_security_advisories(dep, ecosystem_internal, "1.0.0", "2.0.0")

        assert captured_bodies, "No request body captured"
        return json.loads(captured_bodies[0])

    def test_python_maps_to_pypi(self):
        body = self._capture_post_body("python", "requests")
        eco = body["queries"][0]["package"]["ecosystem"]
        assert eco == "PyPI"

    def test_nodejs_maps_to_npm(self):
        body = self._capture_post_body("nodejs", "lodash")
        eco = body["queries"][0]["package"]["ecosystem"]
        assert eco == "npm"

    def test_java_maps_to_maven(self):
        body = self._capture_post_body("java", "org.springframework:spring-core")
        eco = body["queries"][0]["package"]["ecosystem"]
        assert eco == "Maven"

    def test_osv_ecosystem_in_result_for_python(self):
        with patch("urllib.request.urlopen",
                   return_value=_mock_urlopen(_BATCH_NONE)):
            r = check_security_advisories("requests", "python", "1.0", "2.0")
        assert r["osv_ecosystem"] == "PyPI"

    def test_osv_ecosystem_in_result_for_nodejs(self):
        with patch("urllib.request.urlopen",
                   return_value=_mock_urlopen(_BATCH_NONE)):
            r = check_security_advisories("lodash", "nodejs", "1.0", "2.0")
        assert r["osv_ecosystem"] == "npm"

    def test_osv_ecosystem_in_result_for_java(self):
        with patch("urllib.request.urlopen",
                   return_value=_mock_urlopen(_BATCH_NONE)):
            r = check_security_advisories(
                "org.springframework:spring-core", "java", "5.3", "6.0"
            )
        assert r["osv_ecosystem"] == "Maven"


# ══════════════════════════════════════════════════════════════════════════════
# 6. Version-specific assessment
# ══════════════════════════════════════════════════════════════════════════════

class TestVersionAssessment:

    def test_current_vulnerable_when_batch_has_cur_only(self):
        with patch("urllib.request.urlopen",
                   side_effect=_side_effects_cur_fixes()):
            r = check_security_advisories(
                "requests", "python", "2.28.0", "2.32.0"
            )
        assert r["current_version_status"] == "vulnerable"

    def test_target_fixes_when_cur_only_in_batch(self):
        with patch("urllib.request.urlopen",
                   side_effect=_side_effects_cur_fixes()):
            r = check_security_advisories(
                "requests", "python", "2.28.0", "2.32.0"
            )
        assert r["target_version_status"] == "fixes_known_issues"

    def test_advisory_version_status_is_target_fixes(self):
        with patch("urllib.request.urlopen",
                   side_effect=_side_effects_cur_fixes()):
            r = check_security_advisories(
                "requests", "python", "2.28.0", "2.32.0"
            )
        adv = r["advisories"][0]
        assert adv["version_status"] == "target_fixes"

    def test_target_still_vulnerable_when_both_affected(self):
        with patch("urllib.request.urlopen", side_effect=[
            _mock_urlopen(_BATCH_BOTH),
            _mock_urlopen(_full_advisory()),
        ]):
            r = check_security_advisories(
                "requests", "python", "2.28.0", "2.32.0"
            )
        assert r["target_version_status"] == "vulnerable"

    def test_advisory_version_status_is_target_vulnerable(self):
        with patch("urllib.request.urlopen", side_effect=[
            _mock_urlopen(_BATCH_BOTH),
            _mock_urlopen(_full_advisory()),
        ]):
            r = check_security_advisories(
                "requests", "python", "2.28.0", "2.32.0"
            )
        adv = r["advisories"][0]
        assert adv["version_status"] == "target_vulnerable"

    def test_no_advisories_when_batch_empty(self):
        with patch("urllib.request.urlopen",
                   return_value=_mock_urlopen(_BATCH_NONE)):
            r = check_security_advisories(
                "requests", "python", "2.28.0", "2.32.0"
            )
        assert r["advisories"] == []
        assert r["advisory_count"]["total"] == 0

    def test_not_affected_status_when_no_advisories(self):
        with patch("urllib.request.urlopen",
                   return_value=_mock_urlopen(_BATCH_NONE)):
            r = check_security_advisories(
                "requests", "python", "2.28.0", "2.32.0"
            )
        assert r["current_version_status"] == "not_affected"
        assert r["target_version_status"]  == "not_affected"

    def test_new_issue_introduced_by_upgrade(self):
        with patch("urllib.request.urlopen", side_effect=[
            _mock_urlopen(_BATCH_NEW_IN_TARGET),
            _mock_urlopen(_full_advisory("GHSA-yyyy-5678-efgh")),
        ]):
            r = check_security_advisories(
                "requests", "python", "2.28.0", "2.32.0"
            )
        assert r["advisory_count"]["new_in_target"] == 1
        assert r["target_version_status"] in ("introduces_issues", "vulnerable")

    def test_advisory_count_resolved_by_target(self):
        with patch("urllib.request.urlopen",
                   side_effect=_side_effects_cur_fixes()):
            r = check_security_advisories(
                "requests", "python", "2.28.0", "2.32.0"
            )
        assert r["advisory_count"]["resolved_by_target"] == 1
        assert r["advisory_count"]["affecting_current"] == 1
        assert r["advisory_count"]["affecting_target"]  == 0


# ══════════════════════════════════════════════════════════════════════════════
# 7. Severity extraction
# ══════════════════════════════════════════════════════════════════════════════

class TestSeverityExtraction:

    def _run_with_adv(self, adv: dict) -> dict:
        with patch("urllib.request.urlopen", side_effect=[
            _mock_urlopen(_BATCH_CUR_ONLY),
            _mock_urlopen(adv),
        ]):
            return check_security_advisories(
                "requests", "python", "2.28.0", "2.32.0"
            )

    def test_high_from_database_specific(self):
        r = self._run_with_adv(_full_advisory(severity_field="HIGH"))
        assert r["advisories"][0]["severity"] == "HIGH"

    def test_critical_from_database_specific(self):
        r = self._run_with_adv(_full_advisory(severity_field="CRITICAL"))
        assert r["advisories"][0]["severity"] == "CRITICAL"

    def test_low_from_database_specific(self):
        r = self._run_with_adv(_full_advisory(severity_field="LOW"))
        assert r["advisories"][0]["severity"] == "LOW"

    def test_severity_summary_populated(self):
        r = self._run_with_adv(_full_advisory(severity_field="HIGH"))
        assert "HIGH" in r["severity_summary"]

    def test_unknown_severity_when_no_field(self):
        adv = _full_advisory()
        # Remove severity fields
        for affected in adv["affected"]:
            affected.pop("database_specific", None)
            affected.pop("ecosystem_specific", None)
        adv.pop("severity", None)
        r = self._run_with_adv(adv)
        assert r["advisories"][0]["severity"] == "UNKNOWN"

    def test_cvss_high_score_maps_to_high(self):
        # CVSS score 7.5 → HIGH
        adv = _full_advisory(cvss_score="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N/7.5")
        # Remove database_specific severity so only CVSS matters
        for affected in adv["affected"]:
            affected.pop("database_specific", None)
        r = self._run_with_adv(adv)
        assert r["advisories"][0]["severity"] == "HIGH"

    def test_cvss_critical_score_maps_to_critical(self):
        adv = _full_advisory(cvss_score="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/9.8")
        for affected in adv["affected"]:
            affected.pop("database_specific", None)
        r = self._run_with_adv(adv)
        assert r["advisories"][0]["severity"] == "CRITICAL"


# ══════════════════════════════════════════════════════════════════════════════
# 8. Fixed-version and affected-version extraction
# ══════════════════════════════════════════════════════════════════════════════

class TestVersionExtraction:

    def test_fixed_versions_extracted_from_ranges(self):
        adv = _full_advisory(fixed=["2.32.0"])
        with patch("urllib.request.urlopen", side_effect=[
            _mock_urlopen(_BATCH_CUR_ONLY), _mock_urlopen(adv),
        ]):
            r = check_security_advisories(
                "requests", "python", "2.28.0", "2.32.0"
            )
        assert "2.32.0" in r["advisories"][0]["fixed_versions"]
        assert "2.32.0" in r["fixed_versions"]

    def test_affected_versions_extracted(self):
        adv = _full_advisory(
            affected_versions=["2.28.0", "2.29.0", "2.30.0", "2.31.0"]
        )
        with patch("urllib.request.urlopen", side_effect=[
            _mock_urlopen(_BATCH_CUR_ONLY), _mock_urlopen(adv),
        ]):
            r = check_security_advisories(
                "requests", "python", "2.28.0", "2.32.0"
            )
        adv_record = r["advisories"][0]
        assert "2.28.0" in adv_record["affected_versions"]

    def test_multiple_fixed_versions(self):
        # Advisory fixed in two different branches
        adv = _full_advisory()
        adv["affected"][0]["ranges"].append({
            "type": "ECOSYSTEM",
            "events": [{"introduced": "3.0.0"}, {"fixed": "3.1.5"}],
        })
        with patch("urllib.request.urlopen", side_effect=[
            _mock_urlopen(_BATCH_CUR_ONLY), _mock_urlopen(adv),
        ]):
            r = check_security_advisories(
                "requests", "python", "2.28.0", "2.32.0"
            )
        assert len(r["advisories"][0]["fixed_versions"]) >= 2

    def test_top_level_fixed_versions_deduplicated(self):
        # Two advisories with the same fix version
        batch = {
            "results": [
                {"vulns": [
                    {"id": "GHSA-aaaa-0001-zzzz", "modified": "2024-01-01T00:00:00Z"},
                    {"id": "GHSA-bbbb-0002-zzzz", "modified": "2024-01-01T00:00:00Z"},
                ]},
                {"vulns": []},
            ]
        }
        adv_a = _full_advisory("GHSA-aaaa-0001-zzzz", fixed=["2.32.0"])
        adv_b = _full_advisory("GHSA-bbbb-0002-zzzz", fixed=["2.32.0"])
        with patch("urllib.request.urlopen", side_effect=[
            _mock_urlopen(batch),
            _mock_urlopen(adv_a),
            _mock_urlopen(adv_b),
        ]):
            r = check_security_advisories(
                "requests", "python", "2.28.0", "2.32.0"
            )
        assert r["fixed_versions"].count("2.32.0") == 1


# ══════════════════════════════════════════════════════════════════════════════
# 9. No-fabrication / clean package
# ══════════════════════════════════════════════════════════════════════════════

class TestNoFabrication:

    def test_clean_package_has_empty_advisories(self):
        with patch("urllib.request.urlopen",
                   return_value=_mock_urlopen(_BATCH_NONE)):
            r = check_security_advisories(
                "some-safe-package", "python", "1.0.0", "2.0.0"
            )
        assert r["advisories"] == []
        assert r["affected_versions"] == []
        assert r["fixed_versions"]    == []
        assert r["severity_summary"]  == []

    def test_no_invented_cve_ids(self):
        with patch("urllib.request.urlopen",
                   return_value=_mock_urlopen(_BATCH_NONE)):
            r = check_security_advisories(
                "some-safe-package", "python", "1.0.0", "2.0.0"
            )
        for adv in r["advisories"]:
            assert adv["id"]   # real IDs come from OSV, empty advisories list here
        # Should be empty — no invented records
        assert len(r["advisories"]) == 0

    def test_warning_mentions_no_advisories(self):
        with patch("urllib.request.urlopen",
                   return_value=_mock_urlopen(_BATCH_NONE)):
            r = check_security_advisories(
                "some-safe-package", "python", "1.0.0", "2.0.0"
            )
        assert any("No known advisories" in w or "advisory" in w.lower()
                   for w in r["warnings"])


# ══════════════════════════════════════════════════════════════════════════════
# 10. Bounded output
# ══════════════════════════════════════════════════════════════════════════════

class TestBoundedOutput:

    def test_advisory_cap_respected(self):
        from upgradepilot.tools.security import _MAX_FULL_ADVISORIES

        # Return more IDs than the cap
        many_ids = [f"GHSA-{i:04d}-{i:04d}-{i:04d}" for i in range(30)]
        batch = {
            "results": [
                {"vulns": [{"id": vid, "modified": "2024-01-01T00:00:00Z"}
                           for vid in many_ids]},
                {"vulns": []},
            ]
        }
        side_effects = [_mock_urlopen(batch)] + [
            _mock_urlopen(_full_advisory(vid)) for vid in many_ids
        ]
        with patch("urllib.request.urlopen", side_effect=side_effects):
            r = check_security_advisories(
                "requests", "python", "2.28.0", "2.32.0"
            )
        assert len(r["advisories"]) <= _MAX_FULL_ADVISORIES

    def test_cap_warning_added_when_exceeded(self):
        from upgradepilot.tools.security import _MAX_FULL_ADVISORIES

        many_ids = [f"GHSA-{i:04d}-{i:04d}-{i:04d}"
                    for i in range(_MAX_FULL_ADVISORIES + 5)]
        batch = {
            "results": [
                {"vulns": [{"id": vid, "modified": "2024-01-01T00:00:00Z"}
                           for vid in many_ids]},
                {"vulns": []},
            ]
        }
        side_effects = [_mock_urlopen(batch)] + [
            _mock_urlopen(_full_advisory(vid)) for vid in many_ids
        ]
        with patch("urllib.request.urlopen", side_effect=side_effects):
            r = check_security_advisories(
                "requests", "python", "2.28.0", "2.32.0"
            )
        assert any("showing" in w.lower() or "first" in w.lower()
                   for w in r["warnings"])

    def test_detail_text_capped(self):
        from upgradepilot.tools.security import _MAX_DETAIL_CHARS

        long_adv = _full_advisory()
        long_adv["details"] = "A" * 5_000
        with patch("urllib.request.urlopen", side_effect=[
            _mock_urlopen(_BATCH_CUR_ONLY),
            _mock_urlopen(long_adv),
        ]):
            r = check_security_advisories(
                "requests", "python", "2.28.0", "2.32.0"
            )
        adv = r["advisories"][0]
        assert len(adv["details"]) <= _MAX_DETAIL_CHARS + 20  # + truncation marker

    def test_affected_versions_capped_at_50(self):
        adv = _full_advisory(
            affected_versions=[f"1.0.{i}" for i in range(100)]
        )
        with patch("urllib.request.urlopen", side_effect=[
            _mock_urlopen(_BATCH_CUR_ONLY),
            _mock_urlopen(adv),
        ]):
            r = check_security_advisories(
                "requests", "python", "2.28.0", "2.32.0"
            )
        assert len(r["advisories"][0]["affected_versions"]) <= 50


# ══════════════════════════════════════════════════════════════════════════════
# 11. Read-only behaviour
# ══════════════════════════════════════════════════════════════════════════════

class TestReadOnly:

    def test_no_files_created(self, tmp_path):
        before = set(tmp_path.iterdir())
        with patch("urllib.request.urlopen",
                   return_value=_mock_urlopen(_BATCH_NONE)):
            check_security_advisories(
                "requests", "python", "2.28.0", "2.32.0"
            )
        assert set(tmp_path.iterdir()) == before

    def test_no_files_created_with_advisories(self, tmp_path):
        before = set(tmp_path.iterdir())
        with patch("urllib.request.urlopen",
                   side_effect=_side_effects_cur_fixes()):
            check_security_advisories(
                "requests", "python", "2.28.0", "2.32.0"
            )
        assert set(tmp_path.iterdir()) == before


# ══════════════════════════════════════════════════════════════════════════════
# 12. Node.js & Java smoke tests
# ══════════════════════════════════════════════════════════════════════════════

class TestNodeAndJava:

    def test_nodejs_success_with_no_advisories(self):
        with patch("urllib.request.urlopen",
                   return_value=_mock_urlopen(_BATCH_NONE)):
            r = check_security_advisories(
                "lodash", "nodejs", "4.17.19", "4.17.21"
            )
        assert r["status"] == "success"
        assert r["osv_ecosystem"] == "npm"

    def test_nodejs_advisory_detected(self):
        batch = {
            "results": [
                {"vulns": [{"id": "GHSA-npm-0001-zzzz",
                            "modified": "2024-01-01T00:00:00Z"}]},
                {"vulns": []},
            ]
        }
        adv = _full_advisory("GHSA-npm-0001-zzzz")
        adv["affected"][0]["package"]["ecosystem"] = "npm"
        with patch("urllib.request.urlopen", side_effect=[
            _mock_urlopen(batch), _mock_urlopen(adv)
        ]):
            r = check_security_advisories(
                "lodash", "nodejs", "4.17.19", "4.17.21"
            )
        assert r["advisory_count"]["affecting_current"] == 1

    def test_java_success_with_no_advisories(self):
        with patch("urllib.request.urlopen",
                   return_value=_mock_urlopen(_BATCH_NONE)):
            r = check_security_advisories(
                "org.springframework:spring-core", "java", "5.3.20", "6.0.0"
            )
        assert r["status"] == "success"
        assert r["osv_ecosystem"] == "Maven"

    def test_java_invalid_coordinate_still_queries_osv(self):
        """
        Unlike the changelog tool, the security tool passes the name through
        directly to OSV (Maven coordinate format is valid for OSV).
        A plain artifact name without groupId will be sent as-is.
        """
        with patch("urllib.request.urlopen",
                   return_value=_mock_urlopen(_BATCH_NONE)):
            r = check_security_advisories(
                "spring-core", "java", "5.3.20", "6.0.0"
            )
        # Should still return success (OSV just won't find anything)
        assert r["status"] == "success"


# ══════════════════════════════════════════════════════════════════════════════
# 13. Agent registration
# ══════════════════════════════════════════════════════════════════════════════

class TestAgentRegistration:

    @patch("upgradepilot.agent.BedrockModel")
    def test_agent_has_check_security_advisories_tool(self, mock_bedrock):
        mock_bedrock.return_value = MagicMock()
        from upgradepilot.agent import create_agent
        from upgradepilot.config import UpgradePilotConfig
        agent = create_agent(UpgradePilotConfig())
        assert "check_security_advisories" in agent.tool_names

    @patch("upgradepilot.agent.BedrockModel")
    def test_agent_retains_all_three_tools(self, mock_bedrock):
        mock_bedrock.return_value = MagicMock()
        from upgradepilot.agent import create_agent
        from upgradepilot.config import UpgradePilotConfig
        agent = create_agent(UpgradePilotConfig())
        assert "inspect_repository"       in agent.tool_names
        assert "fetch_changelog"          in agent.tool_names
        assert "check_security_advisories" in agent.tool_names

    def test_tool_is_strands_decorated(self):
        from strands.tools.decorator import DecoratedFunctionTool
        assert isinstance(check_security_advisories, DecoratedFunctionTool)

    def test_tool_spec_name(self):
        spec = check_security_advisories.tool_spec
        assert spec["name"] == "check_security_advisories"

    def test_tool_spec_has_input_schema(self):
        spec = check_security_advisories.tool_spec
        assert "inputSchema" in spec

    def test_tool_spec_has_description(self):
        spec = check_security_advisories.tool_spec
        assert "description" in spec
        assert len(spec["description"]) > 10
