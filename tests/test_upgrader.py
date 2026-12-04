"""
Phase 9 - Upgrade execution tests.
Uses tmp_path repos. No network, no AWS credentials required.
"""
from __future__ import annotations
import json, sys
from pathlib import Path
from unittest.mock import MagicMock, patch
import pytest

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from upgradepilot.upgrader import (
    execute_upgrade, UpgradeResult,
    _validate_dep_name, _validate_version, _validate_repo_path,
    _within_repo, _edit_requirements_txt, _edit_pyproject_toml,
    _edit_package_json, _edit_pom_xml, _edit_gradle,
)
from upgradepilot.safety import ALLOW_UPGRADE, REQUIRE_REVIEW, BLOCK

# ── Shared fixture helpers ─────────────────────────────────────────────────────

def _allow(dep="requests", cur="2.28.0", tgt="2.32.0", eco="python"):
    return {"decision": ALLOW_UPGRADE, "reason": "All checks passed.",
            "risk_level": "LOW", "confidence": 0.9, "policy_checks": [],
            "requires_human": False, "auto_merge_allowed": False,
            "dependency": dep, "ecosystem": eco,
            "current_version": cur, "target_version": tgt}

def _block(reason="CRITICAL risk"):
    return {"decision": BLOCK, "reason": reason, "risk_level": "CRITICAL",
            "confidence": 0.9, "policy_checks": [], "requires_human": True,
            "auto_merge_allowed": False, "dependency": "requests",
            "ecosystem": "python", "current_version": "2.28.0", "target_version": "2.32.0"}

def _review(reason="HIGH risk"):
    return {"decision": REQUIRE_REVIEW, "reason": reason, "risk_level": "HIGH",
            "confidence": 0.8, "policy_checks": [], "requires_human": True,
            "auto_merge_allowed": False, "dependency": "requests",
            "ecosystem": "python", "current_version": "2.28.0", "target_version": "2.32.0"}

def _req_txt(tmp_path: Path, content: str) -> Path:
    f = tmp_path / "requirements.txt"
    f.write_text(content, encoding="utf-8")
    return f

def _pkg_json(tmp_path: Path, data: dict) -> Path:
    f = tmp_path / "package.json"
    f.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return f

def _pom(tmp_path: Path, content: str) -> Path:
    f = tmp_path / "pom.xml"
    f.write_text(content, encoding="utf-8")
    return f

def _gradle(tmp_path: Path, content: str, kts: bool = False) -> Path:
    name = "build.gradle.kts" if kts else "build.gradle"
    f = tmp_path / name
    f.write_text(content, encoding="utf-8")
    return f

def _run(tmp_path, dep="requests", cur="2.28.0", tgt="2.32.0",
         eco="python", decision=None):
    return execute_upgrade(
        repository_path=str(tmp_path),
        dependency_name=dep,
        current_version=cur,
        target_version=tgt,
        ecosystem=eco,
        safety_decision=decision if decision is not None else _allow(dep, cur, tgt, eco),
    )


# ══════════════════════════════════════════════════════════════════════════════
# A. Output structure
# ══════════════════════════════════════════════════════════════════════════════

class TestOutputStructure:
    def test_returns_upgrade_result(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        r = _run(tmp_path)
        assert isinstance(r, UpgradeResult)

    def test_to_dict_has_all_keys(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        d = _run(tmp_path).to_dict()
        for k in ("status","dependency","old_version","new_version","ecosystem",
                  "repository_path","changed_files","commands","command_output",
                  "warnings","error","safety_decision"):
            assert k in d, f"Missing key: {k}"

    def test_status_success_on_valid_upgrade(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        assert _run(tmp_path).status == "success"

    def test_dependency_preserved(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        assert _run(tmp_path).dependency == "requests"

    def test_new_version_preserved(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        assert _run(tmp_path).new_version == "2.32.0"

    def test_changed_files_non_empty(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        r = _run(tmp_path)
        assert len(r.changed_files) > 0

    def test_changed_files_are_relative(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        r = _run(tmp_path)
        for f in r.changed_files:
            assert not Path(f).is_absolute()

    def test_to_dict_json_serialisable(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        import json
        json.dumps(_run(tmp_path).to_dict())

    def test_safety_decision_field_set(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        r = _run(tmp_path)
        assert r.safety_decision == ALLOW_UPGRADE


# ══════════════════════════════════════════════════════════════════════════════
# B. Successful upgrade scenarios
# ══════════════════════════════════════════════════════════════════════════════

class TestSuccessfulUpgrade:

    def test_requirements_txt_version_updated(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\nflask>=3.0\n")
        _run(tmp_path)
        content = (tmp_path / "requirements.txt").read_text()
        assert "2.32.0" in content
        assert "requests==2.32.0" in content

    def test_requirements_txt_unrelated_dep_unchanged(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\nflask>=3.0\n")
        _run(tmp_path)
        content = (tmp_path / "requirements.txt").read_text()
        assert "flask>=3.0" in content

    def test_old_version_returned(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        r = _run(tmp_path)
        assert "2.28.0" in r.old_version

    def test_inline_comment_preserved(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0  # HTTP library\n")
        _run(tmp_path)
        content = (tmp_path / "requirements.txt").read_text()
        assert "HTTP library" in content

    def test_requirements_pinned_format(self, tmp_path):
        _req_txt(tmp_path, "requests>=2.28.0\n")
        _run(tmp_path)
        content = (tmp_path / "requirements.txt").read_text()
        assert "2.32.0" in content

    def test_package_json_updated(self, tmp_path):
        _pkg_json(tmp_path, {"name": "app", "dependencies": {"lodash": "^4.17.19"}})
        r = _run(tmp_path, dep="lodash", cur="4.17.19", tgt="4.17.21", eco="nodejs")
        assert r.status == "success"
        data = json.loads((tmp_path / "package.json").read_text())
        assert "4.17.21" in data["dependencies"]["lodash"]

    def test_package_json_dev_dep_updated(self, tmp_path):
        _pkg_json(tmp_path, {"name": "app", "devDependencies": {"jest": "^28.0.0"}})
        r = _run(tmp_path, dep="jest", cur="28.0.0", tgt="29.0.0", eco="nodejs")
        assert r.status == "success"
        data = json.loads((tmp_path / "package.json").read_text())
        assert "29.0.0" in data["devDependencies"]["jest"]

    def test_package_json_prefix_preserved(self, tmp_path):
        _pkg_json(tmp_path, {"name": "app", "dependencies": {"lodash": "^4.17.19"}})
        _run(tmp_path, dep="lodash", cur="4.17.19", tgt="4.17.21", eco="nodejs")
        data = json.loads((tmp_path / "package.json").read_text())
        assert data["dependencies"]["lodash"].startswith("^")

    def test_pom_xml_updated(self, tmp_path):
        pom = """<project>
  <dependencies>
    <dependency>
      <groupId>org.springframework</groupId>
      <artifactId>spring-core</artifactId>
      <version>5.3.20</version>
    </dependency>
  </dependencies>
</project>"""
        _pom(tmp_path, pom)
        r = _run(tmp_path, dep="org.springframework:spring-core",
                  cur="5.3.20", tgt="6.0.0", eco="java")
        assert r.status == "success"
        content = (tmp_path / "pom.xml").read_text()
        assert "6.0.0" in content
        assert "5.3.20" not in content

    def test_build_gradle_updated(self, tmp_path):
        gradle = "dependencies {\n    implementation 'com.google.guava:guava:30.0.0-jre'\n}\n"
        _gradle(tmp_path, gradle)
        r = _run(tmp_path, dep="com.google.guava:guava",
                  cur="30.0.0-jre", tgt="32.0.0-jre", eco="java")
        assert r.status == "success"
        content = (tmp_path / "build.gradle").read_text()
        assert "32.0.0-jre" in content

    def test_build_gradle_kts_updated(self, tmp_path):
        gradle = 'dependencies {\n    implementation("io.ktor:ktor-server-core:2.3.0")\n}\n'
        _gradle(tmp_path, gradle, kts=True)
        r = _run(tmp_path, dep="io.ktor:ktor-server-core",
                  cur="2.3.0", tgt="2.4.0", eco="java")
        assert r.status == "success"
        content = (tmp_path / "build.gradle.kts").read_text()
        assert "2.4.0" in content

    def test_pyproject_toml_updated(self, tmp_path):
        ppt = '[project]\nname = "myapp"\ndependencies = [\n  "httpx>=0.24.0",\n]\n'
        (tmp_path / "pyproject.toml").write_text(ppt, encoding="utf-8")
        r = _run(tmp_path, dep="httpx", cur="0.24.0", tgt="0.27.0", eco="python")
        assert r.status == "success"
        content = (tmp_path / "pyproject.toml").read_text()
        assert "0.27.0" in content


# ══════════════════════════════════════════════════════════════════════════════
# C. Safety Gate enforcement (BLOCK and REQUIRE_REVIEW → no changes)
# ══════════════════════════════════════════════════════════════════════════════

class TestSafetyGateEnforcement:

    def test_block_returns_skipped(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        r = _run(tmp_path, decision=_block())
        assert r.status == "skipped"

    def test_block_no_file_modification(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        before = (tmp_path / "requirements.txt").read_text()
        _run(tmp_path, decision=_block())
        after = (tmp_path / "requirements.txt").read_text()
        assert before == after

    def test_require_review_returns_skipped(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        r = _run(tmp_path, decision=_review())
        assert r.status == "skipped"

    def test_require_review_no_file_modification(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        before = (tmp_path / "requirements.txt").read_text()
        _run(tmp_path, decision=_review())
        after = (tmp_path / "requirements.txt").read_text()
        assert before == after

    def test_missing_decision_skips(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        r = _run(tmp_path, decision={})
        assert r.status in ("skipped", "error")
        after = (tmp_path / "requirements.txt").read_text()
        assert "2.28.0" in after

    def test_none_decision_skips(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        r = execute_upgrade(str(tmp_path), "requests", "2.28.0", "2.32.0",
                            "python", None)
        assert r.status in ("skipped", "error")

    def test_skipped_error_field_explains_reason(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        r = _run(tmp_path, decision=_block("CRITICAL risk"))
        assert r.error is not None
        assert "ALLOW_UPGRADE" in r.error or "BLOCK" in r.error

    def test_safety_decision_field_reflects_gate(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        r = _run(tmp_path, decision=_block())
        assert r.safety_decision == BLOCK


# ══════════════════════════════════════════════════════════════════════════════
# D. Input validation
# ══════════════════════════════════════════════════════════════════════════════

class TestInputValidation:

    def test_empty_dep_name_returns_error(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        r = execute_upgrade(str(tmp_path), "", "2.28.0", "2.32.0", "python", _allow("", "2.28.0", "2.32.0"))
        assert r.status == "error"

    def test_invalid_dep_name_returns_error(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        r = execute_upgrade(str(tmp_path), "../../evil", "2.28.0", "2.32.0", "python",
                            _allow("../../evil"))
        assert r.status == "error"

    def test_invalid_version_returns_error(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        r = execute_upgrade(str(tmp_path), "requests", "2.28.0", "$(evil)", "python",
                            _allow(tgt="$(evil)"))
        assert r.status == "error"

    def test_unsupported_ecosystem_returns_error(self, tmp_path):
        r = execute_upgrade(str(tmp_path), "requests", "2.28.0", "2.32.0", "ruby",
                            _allow(eco="ruby"))
        assert r.status == "error"

    def test_nonexistent_repo_path_returns_error(self):
        r = execute_upgrade("/nonexistent/path/xyz", "requests", "2.28.0", "2.32.0",
                            "python", _allow())
        assert r.status == "error"

    def test_file_path_not_directory_returns_error(self, tmp_path):
        f = tmp_path / "file.txt"
        f.write_text("x")
        r = execute_upgrade(str(f), "requests", "2.28.0", "2.32.0", "python", _allow())
        assert r.status == "error"

    def test_empty_repo_path_returns_error(self):
        r = execute_upgrade("", "requests", "2.28.0", "2.32.0", "python", _allow())
        assert r.status == "error"

    def test_no_manifest_found_returns_error(self, tmp_path):
        # Empty directory — no manifest
        r = _run(tmp_path)
        assert r.status == "error"
        assert "manifest" in r.error.lower() or "not found" in r.error.lower()

    def test_dep_not_in_manifest_returns_error(self, tmp_path):
        _req_txt(tmp_path, "flask>=3.0\n")  # no requests
        r = _run(tmp_path)
        assert r.status == "error"
        assert "not found" in r.error.lower()


# ══════════════════════════════════════════════════════════════════════════════
# E. Rollback on failure
# ══════════════════════════════════════════════════════════════════════════════

class TestRollback:

    def test_unrelated_files_untouched_on_success(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        other = tmp_path / "README.md"
        other.write_text("# project", encoding="utf-8")
        _run(tmp_path)
        assert other.read_text() == "# project"

    def test_only_manifest_changed(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        extra = tmp_path / "setup.py"
        extra.write_text("print('hi')", encoding="utf-8")
        before_setup = extra.read_text()
        r = _run(tmp_path)
        assert extra.read_text() == before_setup
        assert len(r.changed_files) == 1

    def test_manifest_restored_when_dep_not_found(self, tmp_path):
        content = "flask>=3.0\nnumpy>=1.24\n"
        _req_txt(tmp_path, content)
        _run(tmp_path)  # requests not in manifest -> error
        # File must be exactly as before
        assert (tmp_path / "requirements.txt").read_text() == content

    def test_package_json_restored_on_invalid_dep(self, tmp_path):
        data = {"name": "app", "dependencies": {"lodash": "^4.17.19"}}
        _pkg_json(tmp_path, data)
        original = (tmp_path / "package.json").read_text()
        r = _run(tmp_path, dep="nonexistent-pkg-xyz", eco="nodejs",
                  decision=_allow("nonexistent-pkg-xyz", eco="nodejs"))
        assert r.status == "error"
        assert (tmp_path / "package.json").read_text() == original


# ══════════════════════════════════════════════════════════════════════════════
# F. Validate helper functions
# ══════════════════════════════════════════════════════════════════════════════

class TestValidationHelpers:

    def test_valid_dep_name_passes(self):
        assert _validate_dep_name("requests") is None
        assert _validate_dep_name("@scope/pkg") is None
        assert _validate_dep_name("org.springframework:spring-core") is None
        assert _validate_dep_name("my-package_1.0") is None

    def test_empty_dep_name_fails(self):
        assert _validate_dep_name("") is not None
        assert _validate_dep_name("   ") is not None

    def test_path_traversal_in_dep_fails(self):
        assert _validate_dep_name("../../etc") is not None

    def test_valid_version_passes(self):
        assert _validate_version("2.32.0", "v") is None
        assert _validate_version("^4.17.21", "v") is None
        assert _validate_version(">=1.0.0", "v") is None
        assert _validate_version("1.0.0-beta.1", "v") is None

    def test_empty_version_fails(self):
        assert _validate_version("", "v") is not None

    def test_shell_injection_in_version_fails(self):
        assert _validate_version("$(rm -rf /)", "v") is not None
        assert _validate_version("; evil", "v") is not None

    def test_within_repo_true(self, tmp_path):
        f = tmp_path / "sub" / "file.txt"
        assert _within_repo(tmp_path / "requirements.txt", tmp_path)

    def test_within_repo_false_outside(self, tmp_path):
        outside = tmp_path.parent / "other_file.txt"
        assert not _within_repo(outside, tmp_path)


# ══════════════════════════════════════════════════════════════════════════════
# G. Manifest editor unit tests
# ══════════════════════════════════════════════════════════════════════════════

class TestManifestEditors:

    def test_req_txt_basic(self, tmp_path):
        f = _req_txt(tmp_path, "requests==2.28.0\n")
        old, err = _edit_requirements_txt(f, "requests", "2.32.0")
        assert err is None
        assert "2.28" in old
        assert "requests==2.32.0" in f.read_text()

    def test_req_txt_not_found(self, tmp_path):
        f = _req_txt(tmp_path, "flask>=3.0\n")
        old, err = _edit_requirements_txt(f, "requests", "2.32.0")
        assert err is not None
        assert old is None

    def test_req_txt_only_target_changed(self, tmp_path):
        f = _req_txt(tmp_path, "requests==2.28.0\nflask>=3.0\nnumpy==1.24.0\n")
        _edit_requirements_txt(f, "requests", "2.32.0")
        lines = f.read_text().splitlines()
        assert any("flask>=3.0" in l for l in lines)
        assert any("numpy==1.24.0" in l for l in lines)

    def test_package_json_dep_updated(self, tmp_path):
        f = _pkg_json(tmp_path, {"dependencies": {"lodash": "4.17.19"}})
        old, err = _edit_package_json(f, "lodash", "4.17.21")
        assert err is None
        data = json.loads(f.read_text())
        assert "4.17.21" in data["dependencies"]["lodash"]

    def test_package_json_not_found(self, tmp_path):
        f = _pkg_json(tmp_path, {"dependencies": {"express": "4.0.0"}})
        old, err = _edit_package_json(f, "lodash", "4.17.21")
        assert err is not None

    def test_pom_artifact_only_updated(self, tmp_path):
        pom = """<project><dependencies>
  <dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.12</version></dependency>
  <dependency><groupId>log4j</groupId><artifactId>log4j</artifactId><version>1.2.17</version></dependency>
</dependencies></project>"""
        f = _pom(tmp_path, pom)
        old, err = _edit_pom_xml(f, "junit:junit", "4.13")
        assert err is None
        content = f.read_text()
        assert "<version>4.13</version>" in content
        assert "<version>1.2.17</version>" in content

    def test_pom_not_found(self, tmp_path):
        pom = """<project><dependencies>
  <dependency><artifactId>other</artifactId><version>1.0</version></dependency>
</dependencies></project>"""
        f = _pom(tmp_path, pom)
        old, err = _edit_pom_xml(f, "missing:missing", "2.0")
        assert err is not None

    def test_gradle_dep_updated(self, tmp_path):
        content = "dependencies {\n    implementation 'com.google.guava:guava:30.0.0-jre'\n}\n"
        f = _gradle(tmp_path, content)
        old, err = _edit_gradle(f, "com.google.guava:guava", "32.0.0-jre")
        assert err is None
        assert "32.0.0-jre" in f.read_text()
        assert old == "30.0.0-jre"

    def test_gradle_not_found(self, tmp_path):
        content = "dependencies {\n    implementation 'other:lib:1.0'\n}\n"
        f = _gradle(tmp_path, content)
        old, err = _edit_gradle(f, "missing:missing", "2.0")
        assert err is not None


# ══════════════════════════════════════════════════════════════════════════════
# H. @tool registration and agent
# ══════════════════════════════════════════════════════════════════════════════

class TestToolRegistration:

    @patch("upgradepilot.agent.BedrockModel")
    def test_agent_has_execute_upgrade_tool(self, mock_bedrock):
        mock_bedrock.return_value = MagicMock()
        from upgradepilot.agent import create_agent
        from upgradepilot.config import UpgradePilotConfig
        assert "execute_upgrade" in create_agent(UpgradePilotConfig()).tool_names

    @patch("upgradepilot.agent.BedrockModel")
    def test_agent_has_all_six_tools(self, mock_bedrock):
        mock_bedrock.return_value = MagicMock()
        from upgradepilot.agent import create_agent
        from upgradepilot.config import UpgradePilotConfig
        names = create_agent(UpgradePilotConfig()).tool_names
        for t in ("inspect_repository","fetch_changelog","check_security_advisories",
                  "run_risk_assessment","run_safety_gate","execute_upgrade"):
            assert t in names

    def test_execute_upgrade_is_strands_tool(self):
        from strands.tools.decorator import DecoratedFunctionTool
        from upgradepilot.tools.upgrade import execute_upgrade as eu
        assert isinstance(eu, DecoratedFunctionTool)

    def test_tool_spec_name(self):
        from upgradepilot.tools.upgrade import execute_upgrade as eu
        assert eu.tool_spec["name"] == "execute_upgrade"

    def test_tool_returns_dict(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        from upgradepilot.tools.upgrade import execute_upgrade as eu
        result = eu(
            repository_path=str(tmp_path),
            dependency_name="requests",
            current_version="2.28.0",
            target_version="2.32.0",
            ecosystem="python",
            safety_decision=_allow(),
        )
        assert isinstance(result, dict)
        assert result["status"] == "success"


# ══════════════════════════════════════════════════════════════════════════════
# I. Read-only guarantee when gate not ALLOW_UPGRADE
# ══════════════════════════════════════════════════════════════════════════════

class TestReadOnlyWhenBlocked:

    def test_no_new_files_created_on_block(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        before = {p.name for p in tmp_path.iterdir()}
        _run(tmp_path, decision=_block())
        after = {p.name for p in tmp_path.iterdir()}
        assert before == after

    def test_no_new_files_created_on_review(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        before = {p.name for p in tmp_path.iterdir()}
        _run(tmp_path, decision=_review())
        after = {p.name for p in tmp_path.iterdir()}
        assert before == after

    def test_evaluate_is_pure_no_side_effects(self, tmp_path):
        _req_txt(tmp_path, "requests==2.28.0\n")
        content = (tmp_path / "requirements.txt").read_text()
        _run(tmp_path, decision=_block())
        _run(tmp_path, decision=_review())
        assert (tmp_path / "requirements.txt").read_text() == content
