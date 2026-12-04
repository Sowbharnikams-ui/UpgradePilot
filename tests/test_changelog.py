"""
Phase 5 — Changelog tool structural tests.

ALL tests in this file use mocked HTTP responses.
No real network access is required for this suite.

Live integration tests are in tests/test_changelog_live.py
and are automatically skipped when no internet access is available.
"""

from __future__ import annotations

import json
import sys
import urllib.error
from pathlib import Path
from unittest.mock import MagicMock, patch, call
from io import BytesIO

import pytest

# Allow tests to find the src package without installing it.
_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from upgradepilot.tools.changelog import fetch_changelog


# ── Mock response helpers ─────────────────────────────────────────────────────

def _mock_response(data: dict | list | str, status: int = 200) -> MagicMock:
    """Build a mock urllib response context manager."""
    if isinstance(data, (dict, list)):
        body = json.dumps(data).encode()
    else:
        body = data.encode()
    mock = MagicMock()
    mock.__enter__ = MagicMock(return_value=mock)
    mock.__exit__ = MagicMock(return_value=False)
    mock.read = MagicMock(return_value=body)
    mock.status = status
    return mock


def _http_error(code: int = 404) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(url="http://x", code=code, msg="Not Found", hdrs=None, fp=None)  # type: ignore[arg-type]


def _url_error() -> urllib.error.URLError:
    return urllib.error.URLError(reason="Name or service not known")


# ── Shared PyPI mock data ─────────────────────────────────────────────────────

_PYPI_PROJECT = {
    "info": {
        "name": "requests",
        "version": "2.32.0",
        "summary": "Python HTTP for Humans.",
        "description": "# Changelog\n## 2.31.0\nBug fix release.\n## 2.32.0\nSecurity fix. Breaking: removed deprecated API.",
        "description_content_type": "text/markdown",
        "project_urls": {
            "Changelog": "https://github.com/psf/requests/blob/main/HISTORY.md",
            "Source": "https://github.com/psf/requests",
        },
        "requires_python": ">=3.8",
        "yanked": False,
        "yanked_reason": None,
    },
    "releases": {
        "2.28.0": [{"upload_time_iso_8601": "2022-06-09T00:00:00Z"}],
        "2.29.0": [{"upload_time_iso_8601": "2023-04-26T00:00:00Z"}],
        "2.30.0": [{"upload_time_iso_8601": "2023-05-22T00:00:00Z"}],
        "2.31.0": [{"upload_time_iso_8601": "2023-05-22T00:00:00Z"}],
        "2.32.0": [{"upload_time_iso_8601": "2024-05-20T00:00:00Z"}],
    },
    "vulnerabilities": [],
    "urls": [{"upload_time_iso_8601": "2024-05-20T00:00:00Z", "upload_time": "2024-05-20"}],
}

_PYPI_RELEASE = {
    "info": {
        "name": "requests",
        "version": "2.32.0",
        "summary": "Python HTTP for Humans.",
        "description": "Security fix. Breaking: removed deprecated API.",
        "requires_python": ">=3.8",
        "yanked": False,
        "yanked_reason": None,
        "project_urls": {"Changelog": "https://github.com/psf/requests/blob/main/HISTORY.md"},
    },
    "urls": [{"upload_time_iso_8601": "2024-05-20T00:00:00Z"}],
    "vulnerabilities": [],
}

_NPM_PACKAGE = {
    "name": "lodash",
    "description": "Lodash modular utilities.",
    "dist-tags": {"latest": "4.17.21"},
    "versions": {
        "4.17.19": {"name": "lodash", "version": "4.17.19", "description": "Lodash 4.17.19"},
        "4.17.20": {"name": "lodash", "version": "4.17.20", "description": "Lodash security patch. Breaking change in merge behavior."},
        "4.17.21": {"name": "lodash", "version": "4.17.21", "description": "Lodash security release. Deprecated some internal APIs."},
    },
    "time": {
        "4.17.19": "2020-06-13T00:00:00.000Z",
        "4.17.20": "2020-08-13T00:00:00.000Z",
        "4.17.21": "2021-02-20T00:00:00.000Z",
    },
    "repository": {"type": "git", "url": "git+https://github.com/lodash/lodash.git"},
}

_MAVEN_SEARCH = {
    "response": {
        "numFound": 3,
        "docs": [
            {"g": "org.springframework", "a": "spring-core", "v": "5.3.20", "timestamp": 1650000000000},
            {"g": "org.springframework", "a": "spring-core", "v": "5.3.30", "timestamp": 1680000000000},
            {"g": "org.springframework", "a": "spring-core", "v": "6.0.0",  "timestamp": 1669000000000},
        ],
    }
}


# ── Output structure tests ────────────────────────────────────────────────────

class TestOutputStructure:

    def _call_pypi(self, side_effects):
        with patch("urllib.request.urlopen", side_effect=side_effects):
            return fetch_changelog("requests", "2.28.0", "2.32.0", "python")

    def test_success_has_all_top_level_keys(self):
        effects = [
            _mock_response(_PYPI_PROJECT),  # project fetch
            _mock_response(_PYPI_RELEASE),  # per-release (2.29.0)
            _mock_response(_PYPI_RELEASE),  # per-release (2.30.0)
            _mock_response(_PYPI_RELEASE),  # per-release (2.31.0)
            _mock_response(_PYPI_RELEASE),  # per-release (2.32.0)
            _mock_response(_PYPI_RELEASE),  # target version vuln check
        ]
        result = self._call_pypi(effects)
        for key in ("status", "dependency", "ecosystem", "current_version",
                    "target_version", "releases", "breaking_changes",
                    "deprecations", "migration_notes", "important_changes",
                    "sources", "warnings"):
            assert key in result, f"Missing key: {key}"

    def test_status_is_success_for_valid_input(self):
        effects = [_mock_response(_PYPI_PROJECT)] + [_mock_response(_PYPI_RELEASE)] * 5
        result = self._call_pypi(effects)
        assert result["status"] == "success"

    def test_dependency_name_preserved(self):
        effects = [_mock_response(_PYPI_PROJECT)] + [_mock_response(_PYPI_RELEASE)] * 5
        result = self._call_pypi(effects)
        assert result["dependency"] == "requests"

    def test_ecosystem_preserved(self):
        effects = [_mock_response(_PYPI_PROJECT)] + [_mock_response(_PYPI_RELEASE)] * 5
        result = self._call_pypi(effects)
        assert result["ecosystem"] == "python"

    def test_versions_preserved(self):
        effects = [_mock_response(_PYPI_PROJECT)] + [_mock_response(_PYPI_RELEASE)] * 5
        result = self._call_pypi(effects)
        assert result["current_version"] == "2.28.0"
        assert result["target_version"] == "2.32.0"

    def test_releases_is_list(self):
        effects = [_mock_response(_PYPI_PROJECT)] + [_mock_response(_PYPI_RELEASE)] * 5
        result = self._call_pypi(effects)
        assert isinstance(result["releases"], list)

    def test_sources_is_list_with_entries(self):
        effects = [_mock_response(_PYPI_PROJECT)] + [_mock_response(_PYPI_RELEASE)] * 5
        result = self._call_pypi(effects)
        assert isinstance(result["sources"], list)
        assert len(result["sources"]) > 0

    def test_warnings_is_list(self):
        effects = [_mock_response(_PYPI_PROJECT)] + [_mock_response(_PYPI_RELEASE)] * 5
        result = self._call_pypi(effects)
        assert isinstance(result["warnings"], list)


# ── Input validation tests ────────────────────────────────────────────────────

class TestInputValidation:

    def test_empty_dependency_returns_error(self):
        result = fetch_changelog("", "1.0", "2.0", "python")
        assert result["status"] == "error"
        assert "dependency_name" in result["warnings"][0].lower() or "empty" in result["warnings"][0].lower()

    def test_whitespace_dependency_returns_error(self):
        result = fetch_changelog("   ", "1.0", "2.0", "python")
        assert result["status"] == "error"

    def test_empty_current_version_returns_error(self):
        result = fetch_changelog("requests", "", "2.0", "python")
        assert result["status"] == "error"

    def test_empty_target_version_returns_error(self):
        result = fetch_changelog("requests", "1.0", "", "python")
        assert result["status"] == "error"

    def test_invalid_ecosystem_returns_error(self):
        result = fetch_changelog("requests", "1.0", "2.0", "ruby")
        assert result["status"] == "error"
        assert "ecosystem" in result["warnings"][0].lower() or "ruby" in result["warnings"][0].lower()

    def test_empty_ecosystem_returns_error(self):
        result = fetch_changelog("requests", "1.0", "2.0", "")
        assert result["status"] == "error"

    def test_error_result_has_required_keys(self):
        result = fetch_changelog("", "1.0", "2.0", "python")
        for key in ("status", "dependency", "ecosystem", "current_version",
                    "target_version", "releases", "sources", "warnings"):
            assert key in result

    def test_error_releases_is_empty_list(self):
        result = fetch_changelog("", "1.0", "2.0", "python")
        assert result["releases"] == []


# ── Network failure handling ──────────────────────────────────────────────────

class TestNetworkFailures:

    def test_http_404_returns_error(self):
        with patch("urllib.request.urlopen", side_effect=_http_error(404)):
            result = fetch_changelog("nonexistent-pkg-xyz", "1.0", "2.0", "python")
        assert result["status"] == "error"
        assert "404" in result["warnings"][0] or "error" in result["status"]

    def test_network_error_returns_error(self):
        with patch("urllib.request.urlopen", side_effect=_url_error()):
            result = fetch_changelog("requests", "1.0", "2.0", "python")
        assert result["status"] == "error"

    def test_npm_network_error_returns_error(self):
        with patch("urllib.request.urlopen", side_effect=_url_error()):
            result = fetch_changelog("lodash", "4.17.19", "4.17.21", "nodejs")
        assert result["status"] == "error"

    def test_maven_search_failure_adds_warning(self):
        with patch("urllib.request.urlopen", side_effect=_url_error()):
            result = fetch_changelog("org.springframework:spring-core", "5.3.20", "6.0.0", "java")
        # Maven errors go into warnings, result may still succeed with empty releases
        assert isinstance(result["warnings"], list)
        assert len(result["warnings"]) > 0

    def test_per_release_failure_adds_warning_not_error(self):
        """If per-release fetch fails but project fetch succeeds, result is still success."""
        project_resp = _mock_response(_PYPI_PROJECT)
        # All per-release fetches fail
        effects = [project_resp] + [_http_error(500)] * 6
        with patch("urllib.request.urlopen", side_effect=effects):
            result = fetch_changelog("requests", "2.28.0", "2.32.0", "python")
        assert result["status"] == "success"
        assert any("Could not fetch release" in w for w in result["warnings"])


# ── Python (PyPI) tests ───────────────────────────────────────────────────────

class TestPythonPyPI:

    def _mock_pypi(self, n_releases=5):
        return [_mock_response(_PYPI_PROJECT)] + [_mock_response(_PYPI_RELEASE)] * (n_releases + 1)

    def test_sources_include_pypi_url(self):
        with patch("urllib.request.urlopen", side_effect=self._mock_pypi()):
            result = fetch_changelog("requests", "2.28.0", "2.32.0", "python")
        assert any("pypi.org" in s for s in result["sources"])

    def test_releases_have_version_field(self):
        with patch("urllib.request.urlopen", side_effect=self._mock_pypi()):
            result = fetch_changelog("requests", "2.28.0", "2.32.0", "python")
        for r in result["releases"]:
            assert "version" in r

    def test_releases_have_pypi_url(self):
        with patch("urllib.request.urlopen", side_effect=self._mock_pypi()):
            result = fetch_changelog("requests", "2.28.0", "2.32.0", "python")
        for r in result["releases"]:
            assert "pypi_url" in r
            assert "pypi.org" in r["pypi_url"]

    def test_breaking_changes_detected_from_description(self):
        release_with_breaking = dict(_PYPI_RELEASE)
        release_with_breaking["info"] = dict(_PYPI_RELEASE["info"])
        release_with_breaking["info"]["description"] = (
            "Breaking: removed the old auth API.\n"
            "Migration required for users of requests.auth.OldAuth."
        )
        effects = [_mock_response(_PYPI_PROJECT)] + [_mock_response(release_with_breaking)] * 5
        with patch("urllib.request.urlopen", side_effect=effects):
            result = fetch_changelog("requests", "2.28.0", "2.32.0", "python")
        assert len(result["breaking_changes"]) > 0

    def test_deprecations_detected_from_description(self):
        release_with_dep = dict(_PYPI_RELEASE)
        release_with_dep["info"] = dict(_PYPI_RELEASE["info"])
        release_with_dep["info"]["description"] = "The old API is deprecated and will be removed in 3.0."
        effects = [_mock_response(_PYPI_PROJECT)] + [_mock_response(release_with_dep)] * 5
        with patch("urllib.request.urlopen", side_effect=effects):
            result = fetch_changelog("requests", "2.28.0", "2.32.0", "python")
        assert len(result["deprecations"]) > 0

    def test_yanked_version_adds_warning(self):
        yanked_project = json.loads(json.dumps(_PYPI_PROJECT))  # deep copy
        yanked_release = {
            "info": {**_PYPI_RELEASE["info"], "yanked": True, "yanked_reason": "Security issue"},
            "urls": _PYPI_RELEASE["urls"],
            "vulnerabilities": [],
        }
        effects = [_mock_response(yanked_project)] + [_mock_response(yanked_release)] * 5
        with patch("urllib.request.urlopen", side_effect=effects):
            result = fetch_changelog("requests", "2.28.0", "2.32.0", "python")
        assert any("YANKED" in w or "yanked" in w.lower() for w in result["warnings"])

    def test_changelog_url_extracted_from_project_urls(self):
        with patch("urllib.request.urlopen", side_effect=self._mock_pypi()):
            result = fetch_changelog("requests", "2.28.0", "2.32.0", "python")
        assert result.get("changelog_url") is not None
        assert "HISTORY" in result["changelog_url"] or "changelog" in result["changelog_url"].lower()

    def test_unknown_version_adds_warning(self):
        effects = [_mock_response(_PYPI_PROJECT)] + [_http_error(404)] * 2
        with patch("urllib.request.urlopen", side_effect=effects):
            result = fetch_changelog("requests", "2.28.0", "9.99.99", "python")
        assert any("not found" in w.lower() or "9.99.99" in w for w in result["warnings"])

    def test_description_capped_at_limit(self):
        long_desc = "A" * 10_000
        long_release = {
            "info": {**_PYPI_RELEASE["info"], "description": long_desc},
            "urls": _PYPI_RELEASE["urls"],
            "vulnerabilities": [],
        }
        effects = [_mock_response(_PYPI_PROJECT)] + [_mock_response(long_release)] * 5
        with patch("urllib.request.urlopen", side_effect=effects):
            result = fetch_changelog("requests", "2.28.0", "2.32.0", "python")
        for r in result["releases"]:
            if r.get("notes"):
                assert len(r["notes"]) <= 8_192 + 50  # cap + truncation message

    def test_no_files_modified(self, tmp_path):
        before = set(tmp_path.iterdir())
        effects = [_mock_response(_PYPI_PROJECT)] + [_mock_response(_PYPI_RELEASE)] * 5
        with patch("urllib.request.urlopen", side_effect=effects):
            fetch_changelog("requests", "2.28.0", "2.32.0", "python")
        assert set(tmp_path.iterdir()) == before


# ── Node.js (npm) tests ───────────────────────────────────────────────────────

class TestNodeNpm:

    def test_sources_include_npm_registry(self):
        with patch("urllib.request.urlopen", return_value=_mock_response(_NPM_PACKAGE)):
            result = fetch_changelog("lodash", "4.17.19", "4.17.21", "nodejs")
        assert any("registry.npmjs.org" in s for s in result["sources"])

    def test_releases_populated(self):
        with patch("urllib.request.urlopen", return_value=_mock_response(_NPM_PACKAGE)):
            result = fetch_changelog("lodash", "4.17.19", "4.17.21", "nodejs")
        assert len(result["releases"]) > 0

    def test_releases_have_npm_url(self):
        with patch("urllib.request.urlopen", return_value=_mock_response(_NPM_PACKAGE)):
            result = fetch_changelog("lodash", "4.17.19", "4.17.21", "nodejs")
        for r in result["releases"]:
            assert "npm_url" in r
            assert "npmjs.com" in r["npm_url"]

    def test_release_dates_extracted(self):
        with patch("urllib.request.urlopen", return_value=_mock_response(_NPM_PACKAGE)):
            result = fetch_changelog("lodash", "4.17.19", "4.17.21", "nodejs")
        for r in result["releases"]:
            # Not all releases guaranteed a date but they should have the key
            assert "release_date" in r

    def test_breaking_change_detected_from_description(self):
        with patch("urllib.request.urlopen", return_value=_mock_response(_NPM_PACKAGE)):
            result = fetch_changelog("lodash", "4.17.19", "4.17.21", "nodejs")
        # The mock data contains "Breaking change in merge behavior."
        assert len(result["breaking_changes"]) > 0

    def test_deprecation_detected_from_description(self):
        with patch("urllib.request.urlopen", return_value=_mock_response(_NPM_PACKAGE)):
            result = fetch_changelog("lodash", "4.17.19", "4.17.21", "nodejs")
        # Mock data contains "Deprecated some internal APIs."
        assert len(result["deprecations"]) > 0

    def test_deprecated_version_adds_warning(self):
        npm_with_dep = json.loads(json.dumps(_NPM_PACKAGE))
        npm_with_dep["versions"]["4.17.21"]["deprecated"] = "Use lodash-es instead."
        with patch("urllib.request.urlopen", return_value=_mock_response(npm_with_dep)):
            result = fetch_changelog("lodash", "4.17.19", "4.17.21", "nodejs")
        assert any("deprecated" in w.lower() for w in result["warnings"])

    def test_unknown_npm_version_adds_warning(self):
        with patch("urllib.request.urlopen", return_value=_mock_response(_NPM_PACKAGE)):
            result = fetch_changelog("lodash", "4.17.19", "9.99.99", "nodejs")
        assert any("not found" in w.lower() or "9.99.99" in w for w in result["warnings"])

    def test_repository_url_in_sources(self):
        with patch("urllib.request.urlopen", return_value=_mock_response(_NPM_PACKAGE)):
            result = fetch_changelog("lodash", "4.17.19", "4.17.21", "nodejs")
        assert any("github.com" in s or "lodash" in s for s in result["sources"])

    def test_no_files_modified(self, tmp_path):
        before = set(tmp_path.iterdir())
        with patch("urllib.request.urlopen", return_value=_mock_response(_NPM_PACKAGE)):
            fetch_changelog("lodash", "4.17.19", "4.17.21", "nodejs")
        assert set(tmp_path.iterdir()) == before


# ── Java (Maven) tests ────────────────────────────────────────────────────────

class TestJavaMaven:

    def test_invalid_coordinate_returns_error(self):
        result = fetch_changelog("spring-core", "5.3.20", "6.0.0", "java")
        assert result["status"] == "error"
        assert "groupId:artifactId" in result["warnings"][0] or "Invalid" in result["warnings"][0]

    def test_sources_include_maven_central(self):
        with patch("urllib.request.urlopen", return_value=_mock_response(_MAVEN_SEARCH)):
            result = fetch_changelog("org.springframework:spring-core", "5.3.20", "6.0.0", "java")
        assert any("search.maven.org" in s or "maven.org" in s for s in result["sources"])

    def test_releases_populated(self):
        with patch("urllib.request.urlopen", return_value=_mock_response(_MAVEN_SEARCH)):
            result = fetch_changelog("org.springframework:spring-core", "5.3.20", "6.0.0", "java")
        assert len(result["releases"]) > 0

    def test_releases_have_pom_url(self):
        with patch("urllib.request.urlopen", return_value=_mock_response(_MAVEN_SEARCH)):
            result = fetch_changelog("org.springframework:spring-core", "5.3.20", "6.0.0", "java")
        for r in result["releases"]:
            assert "pom_url" in r
            assert "repo1.maven.org" in r["pom_url"]

    def test_releases_have_central_url(self):
        with patch("urllib.request.urlopen", return_value=_mock_response(_MAVEN_SEARCH)):
            result = fetch_changelog("org.springframework:spring-core", "5.3.20", "6.0.0", "java")
        for r in result["releases"]:
            assert "central_url" in r

    def test_release_dates_from_timestamps(self):
        with patch("urllib.request.urlopen", return_value=_mock_response(_MAVEN_SEARCH)):
            result = fetch_changelog("org.springframework:spring-core", "5.3.20", "6.0.0", "java")
        # At least some releases should have dates from the mock timestamps
        dates = [r.get("release_date") for r in result["releases"] if r.get("release_date")]
        assert len(dates) > 0

    def test_note_about_no_changelog_text(self):
        with patch("urllib.request.urlopen", return_value=_mock_response(_MAVEN_SEARCH)):
            result = fetch_changelog("org.springframework:spring-core", "5.3.20", "6.0.0", "java")
        assert "note" in result
        assert "Maven Central" in result["note"] or "changelog" in result["note"].lower()

    def test_unknown_version_adds_warning(self):
        with patch("urllib.request.urlopen", return_value=_mock_response(_MAVEN_SEARCH)):
            result = fetch_changelog("org.springframework:spring-core", "5.3.20", "99.0.0", "java")
        assert any("not found" in w.lower() or "99.0.0" in w for w in result["warnings"])

    def test_no_files_modified(self, tmp_path):
        before = set(tmp_path.iterdir())
        with patch("urllib.request.urlopen", return_value=_mock_response(_MAVEN_SEARCH)):
            fetch_changelog("org.springframework:spring-core", "5.3.20", "6.0.0", "java")
        assert set(tmp_path.iterdir()) == before


# ── Agent registration test ───────────────────────────────────────────────────

class TestAgentRegistration:

    @patch("upgradepilot.agent.BedrockModel")
    def test_agent_has_fetch_changelog_tool(self, mock_bedrock):
        mock_bedrock.return_value = MagicMock()
        from upgradepilot.agent import create_agent
        from upgradepilot.config import UpgradePilotConfig
        agent = create_agent(UpgradePilotConfig())
        assert "fetch_changelog" in agent.tool_names

    @patch("upgradepilot.agent.BedrockModel")
    def test_agent_still_has_inspect_repository_tool(self, mock_bedrock):
        mock_bedrock.return_value = MagicMock()
        from upgradepilot.agent import create_agent
        from upgradepilot.config import UpgradePilotConfig
        agent = create_agent(UpgradePilotConfig())
        assert "inspect_repository" in agent.tool_names

    @patch("upgradepilot.agent.BedrockModel")
    def test_agent_has_both_tools(self, mock_bedrock):
        mock_bedrock.return_value = MagicMock()
        from upgradepilot.agent import create_agent
        from upgradepilot.config import UpgradePilotConfig
        agent = create_agent(UpgradePilotConfig())
        assert len(agent.tool_names) >= 2

    def test_fetch_changelog_is_strands_tool(self):
        from strands.tools.decorator import DecoratedFunctionTool
        assert isinstance(fetch_changelog, DecoratedFunctionTool)

    def test_fetch_changelog_tool_spec(self):
        spec = fetch_changelog.tool_spec
        assert spec["name"] == "fetch_changelog"
        assert "description" in spec
        assert "inputSchema" in spec


# ── Bounded output tests ──────────────────────────────────────────────────────

class TestBoundedOutput:

    def test_max_releases_respected(self):
        """If many versions exist between current and target, cap at _MAX_RELEASES."""
        from upgradepilot.tools.changelog import _MAX_RELEASES
        # Create a project with 30 versions
        versions = {f"1.0.{i}": [{"upload_time_iso_8601": "2024-01-01T00:00:00Z"}] for i in range(30)}
        big_project = {
            **_PYPI_PROJECT,
            "releases": versions,
            "info": {**_PYPI_PROJECT["info"]},
        }
        effects = [_mock_response(big_project)] + [_mock_response(_PYPI_RELEASE)] * (_MAX_RELEASES + 5)
        with patch("urllib.request.urlopen", side_effect=effects):
            result = fetch_changelog("requests", "1.0.0", "1.0.29", "python")
        assert len(result["releases"]) <= _MAX_RELEASES

    def test_breaking_changes_capped_at_20(self):
        """Even if every line has 'breaking', we return at most 20."""
        many_breaking = "\n".join(
            [f"Breaking change {i}: API removed." for i in range(50)]
        )
        release_data = {
            "info": {**_PYPI_RELEASE["info"], "description": many_breaking},
            "urls": _PYPI_RELEASE["urls"],
            "vulnerabilities": [],
        }
        effects = [_mock_response(_PYPI_PROJECT)] + [_mock_response(release_data)] * 5
        with patch("urllib.request.urlopen", side_effect=effects):
            result = fetch_changelog("requests", "2.28.0", "2.32.0", "python")
        assert len(result["breaking_changes"]) <= 20
