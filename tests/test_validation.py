"""
Phase 10 - Post-upgrade validation and failure investigation tests.
All subprocess calls are mocked. No real test runners required.
No AWS credentials needed.
"""
from __future__ import annotations
import json, sys, subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch, call
import pytest

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from upgradepilot.validator import (
    run_validation, ValidationResult, CommandResult, ValidationSummary,
    _parse_pytest_summary, _parse_jest_summary, _parse_maven_summary,
    _extract_failure_evidence, _run_command,
)
from upgradepilot.failure_investigator import (
    investigate_failure, InvestigationResult,
    _validate_investigation, _extract_json, _build_investigation_prompt,
)

# ── Subprocess mock helpers ───────────────────────────────────────────────────

def _proc(returncode=0, stdout="", stderr=""):
    m = MagicMock()
    m.returncode = returncode
    m.stdout = stdout
    m.stderr = stderr
    return m

# Typical pytest PASSED output
PYTEST_PASS = "5 passed in 0.12s\n"
PYTEST_FAIL = "FAILED tests/test_foo.py::test_bar - AssertionError\n2 failed, 3 passed in 0.45s\n"
PYTEST_ERROR = "ERROR tests/test_foo.py::test_baz - ImportError: cannot import name 'X'\n1 error in 0.03s\n"

# Typical jest output
JEST_PASS  = "Tests: 8 passed, 8 total\n"
JEST_FAIL  = "Tests: 2 failed, 6 passed, 8 total\n"

# Typical maven output
MAVEN_PASS = "Tests run: 10, Failures: 0, Errors: 0, Skipped: 0\nBUILD SUCCESS\n"
MAVEN_FAIL = "Tests run: 10, Failures: 2, Errors: 1, Skipped: 0\nBUILD FAILURE\n"

def _nova_response(data: dict) -> dict:
    return {
        "output": {
            "message": {
                "role": "assistant",
                "content": [{"text": json.dumps(data)}],
            }
        }
    }

def _good_investigation(recommendation="ROLLBACK"):
    return {
        "recommendation": recommendation,
        "likely_cause": "Import error due to removed API in new version.",
        "upgrade_related": True,
        "confidence": 0.85,
        "affected_tests": ["tests/test_foo.py::test_bar"],
        "affected_files": ["src/module.py"],
        "suggested_actions": ["Roll back the upgrade and check migration guide."],
        "requires_human": True,
        "reasoning": "The ImportError directly references the upgraded package API.",
    }


# ══════════════════════════════════════════════════════════════════════════════
# A. Output structure
# ══════════════════════════════════════════════════════════════════════════════

class TestOutputStructure:
    def _val(self, tmp_path, stdout=PYTEST_PASS, rc=0):
        with patch("shutil.which", return_value="/usr/bin/pytest"), \
             patch("subprocess.run", return_value=_proc(rc, stdout)):
            return run_validation(str(tmp_path), "python", run_lint=False)

    def test_returns_validation_result(self, tmp_path):
        assert isinstance(self._val(tmp_path), ValidationResult)

    def test_to_dict_has_required_keys(self, tmp_path):
        d = self._val(tmp_path).to_dict()
        for k in ("status","ecosystem","repository_path","commands_run",
                  "test_summary","lint_passed","type_check_passed",
                  "failure_evidence","warnings"):
            assert k in d, f"Missing: {k}"

    def test_status_passed(self, tmp_path):
        assert self._val(tmp_path).status == "PASSED"

    def test_status_failed(self, tmp_path):
        assert self._val(tmp_path, PYTEST_FAIL, 1).status == "FAILED"

    def test_commands_run_non_empty(self, tmp_path):
        assert len(self._val(tmp_path).commands_run) > 0

    def test_to_dict_json_serialisable(self, tmp_path):
        json.dumps(self._val(tmp_path).to_dict())

    def test_ecosystem_preserved(self, tmp_path):
        assert self._val(tmp_path).ecosystem == "python"


# ══════════════════════════════════════════════════════════════════════════════
# B. Tests passing scenario
# ══════════════════════════════════════════════════════════════════════════════

class TestAllTestsPassing:
    def _run(self, tmp_path, stdout=PYTEST_PASS, eco="python"):
        with patch("shutil.which", return_value="/usr/bin/pytest"), \
             patch("subprocess.run", return_value=_proc(0, stdout)):
            return run_validation(str(tmp_path), eco, run_lint=False)

    def test_status_is_passed(self, tmp_path):
        assert self._run(tmp_path).status == "PASSED"

    def test_passed_property_true(self, tmp_path):
        assert self._run(tmp_path).passed is True

    def test_failure_evidence_empty_on_pass(self, tmp_path):
        assert self._run(tmp_path).failure_evidence == []

    def test_test_summary_populated(self, tmp_path):
        s = self._run(tmp_path).test_summary
        assert s.passed == 5

    def test_nodejs_passes(self, tmp_path):
        with patch("shutil.which", return_value="/usr/bin/jest"), \
             patch("subprocess.run", return_value=_proc(0, JEST_PASS)):
            r = run_validation(str(tmp_path), "nodejs", run_lint=False)
        assert r.status == "PASSED"

    def test_java_passes(self, tmp_path):
        with patch("shutil.which", return_value="/usr/bin/mvn"), \
             patch("subprocess.run", return_value=_proc(0, MAVEN_PASS)):
            r = run_validation(str(tmp_path), "java", run_lint=False)
        assert r.status == "PASSED"


# ══════════════════════════════════════════════════════════════════════════════
# C. Tests failing scenario
# ══════════════════════════════════════════════════════════════════════════════

class TestTestsFailing:
    def _fail(self, tmp_path, stdout=PYTEST_FAIL, stderr=""):
        with patch("shutil.which", return_value="/usr/bin/pytest"), \
             patch("subprocess.run", return_value=_proc(1, stdout, stderr)):
            return run_validation(str(tmp_path), "python", run_lint=False)

    def test_status_is_failed(self, tmp_path):
        assert self._fail(tmp_path).status == "FAILED"

    def test_passed_property_false(self, tmp_path):
        assert self._fail(tmp_path).passed is False

    def test_failure_evidence_extracted(self, tmp_path):
        r = self._fail(tmp_path, stderr="AssertionError: expected 1 got 2")
        assert len(r.failure_evidence) > 0

    def test_test_summary_failed_count(self, tmp_path):
        s = self._fail(tmp_path).test_summary
        assert s.failed == 2

    def test_commands_run_has_exit_code_1(self, tmp_path):
        r = self._fail(tmp_path)
        assert any(c.exit_code == 1 for c in r.commands_run)

    def test_import_error_in_evidence(self, tmp_path):
        r = self._fail(tmp_path, stderr="ImportError: cannot import name 'old_api'")
        assert any("ImportError" in e for e in r.failure_evidence)


# ══════════════════════════════════════════════════════════════════════════════
# D. Timeout scenario
# ══════════════════════════════════════════════════════════════════════════════

class TestTimeout:
    def _timeout(self, tmp_path):
        with patch("shutil.which", return_value="/usr/bin/pytest"), \
             patch("subprocess.run",
                   side_effect=subprocess.TimeoutExpired(["pytest"], 300)):
            return run_validation(str(tmp_path), "python", run_lint=False)

    def test_status_failed_on_timeout(self, tmp_path):
        assert self._timeout(tmp_path).status == "FAILED"

    def test_timed_out_flag_set(self, tmp_path):
        r = self._timeout(tmp_path)
        assert any(c.timed_out for c in r.commands_run)

    def test_timeout_warning_added(self, tmp_path):
        r = self._timeout(tmp_path)
        assert any("timed out" in w.lower() for w in r.warnings)

    def test_timeout_exit_code_negative(self, tmp_path):
        r = self._timeout(tmp_path)
        assert any(c.exit_code < 0 for c in r.commands_run)


# ══════════════════════════════════════════════════════════════════════════════
# E. Inconclusive (no test runner found)
# ══════════════════════════════════════════════════════════════════════════════

class TestInconclusive:
    def test_inconclusive_when_no_runner(self, tmp_path):
        with patch("shutil.which", return_value=None):
            r = run_validation(str(tmp_path), "python", run_lint=False)
        assert r.status == "INCONCLUSIVE"

    def test_inconclusive_bad_ecosystem(self, tmp_path):
        r = run_validation(str(tmp_path), "ruby")
        assert r.status == "INCONCLUSIVE"

    def test_inconclusive_nonexistent_repo(self):
        r = run_validation("/nonexistent/xyz", "python")
        assert r.status == "INCONCLUSIVE"

    def test_inconclusive_no_failure_evidence(self, tmp_path):
        with patch("shutil.which", return_value=None):
            r = run_validation(str(tmp_path), "python", run_lint=False)
        assert r.failure_evidence == []


# ══════════════════════════════════════════════════════════════════════════════
# F. Test-output parsers
# ══════════════════════════════════════════════════════════════════════════════

class TestParsers:
    def test_pytest_pass_summary(self):
        s = _parse_pytest_summary("5 passed in 0.12s\n")
        assert s.passed == 5 and s.failed == 0

    def test_pytest_fail_summary(self):
        s = _parse_pytest_summary("2 failed, 3 passed in 0.45s\n")
        assert s.failed == 2 and s.passed == 3

    def test_pytest_error_summary(self):
        s = _parse_pytest_summary("1 error in 0.03s\n")
        assert s.errors == 1

    def test_pytest_skipped_summary(self):
        s = _parse_pytest_summary("4 passed, 1 skipped in 0.20s\n")
        assert s.skipped == 1

    def test_pytest_empty_output(self):
        s = _parse_pytest_summary("")
        assert s.total is None

    def test_jest_pass_summary(self):
        s = _parse_jest_summary("Tests: 8 passed, 8 total\n")
        assert s.passed == 8 and s.failed == 0

    def test_jest_fail_summary(self):
        s = _parse_jest_summary("Tests: 2 failed, 6 passed, 8 total\n")
        assert s.failed == 2 and s.passed == 6

    def test_maven_pass_summary(self):
        s = _parse_maven_summary("Tests run: 10, Failures: 0, Errors: 0, Skipped: 0\n")
        assert s.total == 10 and s.failed == 0

    def test_maven_fail_summary(self):
        s = _parse_maven_summary("Tests run: 10, Failures: 2, Errors: 1, Skipped: 0\n")
        assert s.failed == 2 and s.errors == 1

    def test_failure_evidence_extraction(self):
        results = [
            CommandResult("pytest", 1, "FAILED test_foo - AssertionError\n2 failed in 0.5s", "", 0.5),
        ]
        ev = _extract_failure_evidence(results)
        assert len(ev) > 0
        assert any("AssertionError" in e or "failed" in e.lower() for e in ev)

    def test_passing_command_no_evidence(self):
        results = [CommandResult("pytest", 0, "5 passed in 0.12s", "", 0.12)]
        ev = _extract_failure_evidence(results)
        assert ev == []


# ══════════════════════════════════════════════════════════════════════════════
# G. Nova investigation — ROLLBACK / REVIEW / CONTINUE
# ══════════════════════════════════════════════════════════════════════════════

def _failed_val_dict():
    return {
        "status": "FAILED", "ecosystem": "python",
        "repository_path": "/repo",
        "commands_run": [{"command": "pytest", "exit_code": 1, "stdout": PYTEST_FAIL,
                          "stderr": "ImportError: cannot import name 'old_api'",
                          "duration_s": 0.5, "timed_out": False, "passed": False, "error": None}],
        "test_summary": {"total": 5, "passed": 3, "failed": 2, "errors": 0, "skipped": 0, "raw_line": ""},
        "lint_passed": None, "type_check_passed": None,
        "failure_evidence": ["[pytest] ImportError: cannot import name 'old_api'"],
        "warnings": [],
    }

class TestNovaInvestigation:
    def _investigate(self, nova_data, dep="requests", old="2.28.0", new="2.32.0"):
        mock_client = MagicMock()
        mock_client.converse.return_value = _nova_response(nova_data)
        with patch("boto3.client", return_value=mock_client):
            return investigate_failure(dep, old, new, "python",
                                       _failed_val_dict(),
                                       "us.amazon.nova-2-lite-v1:0", "us-east-1")

    def test_rollback_when_upgrade_related(self):
        r = self._investigate(_good_investigation("ROLLBACK"))
        assert r.recommendation == "ROLLBACK"

    def test_review_when_uncertain(self):
        r = self._investigate(_good_investigation("REVIEW"))
        assert r.recommendation == "REVIEW"

    def test_continue_when_unrelated(self):
        data = {**_good_investigation("CONTINUE"), "upgrade_related": False,
                "confidence": 0.9, "requires_human": False}
        r = self._investigate(data)
        assert r.recommendation == "CONTINUE"

    def test_requires_human_true_for_rollback(self):
        r = self._investigate(_good_investigation("ROLLBACK"))
        assert r.requires_human is True

    def test_requires_human_true_for_review(self):
        r = self._investigate(_good_investigation("REVIEW"))
        assert r.requires_human is True

    def test_confidence_preserved(self):
        r = self._investigate(_good_investigation())
        assert 0.0 <= r.confidence <= 1.0

    def test_likely_cause_populated(self):
        r = self._investigate(_good_investigation())
        assert len(r.likely_cause) > 0

    def test_affected_tests_populated(self):
        r = self._investigate(_good_investigation())
        assert len(r.affected_tests) > 0

    def test_to_dict_serialisable(self):
        r = self._investigate(_good_investigation())
        json.dumps(r.to_dict())

    def test_model_id_stored(self):
        r = self._investigate(_good_investigation())
        assert "nova" in r.model_id.lower() or r.model_id != ""


# ══════════════════════════════════════════════════════════════════════════════
# H. Malformed model output
# ══════════════════════════════════════════════════════════════════════════════

class TestMalformedModelOutput:
    def _investigate_raw(self, text):
        mock_client = MagicMock()
        mock_client.converse.return_value = {
            "output": {"message": {"role": "assistant",
                                    "content": [{"text": text}]}}}
        with patch("boto3.client", return_value=mock_client):
            return investigate_failure("requests", "2.28.0", "2.32.0", "python",
                                       _failed_val_dict(),
                                       "us.amazon.nova-2-lite-v1:0", "us-east-1")

    def test_invalid_json_falls_back_to_rollback(self):
        r = self._investigate_raw("This is not JSON at all.")
        assert r.recommendation == "ROLLBACK"
        assert r.requires_human is True

    def test_empty_response_falls_back(self):
        r = self._investigate_raw("")
        assert r.recommendation == "ROLLBACK"

    def test_invalid_recommendation_corrected(self):
        bad = json.dumps({**_good_investigation(), "recommendation": "YOLO"})
        r = self._investigate_raw(bad)
        assert r.recommendation == "REVIEW"
        assert any("Invalid recommendation" in w for w in r.parse_warnings)

    def test_invalid_confidence_clipped(self):
        bad = json.dumps({**_good_investigation(), "confidence": 2.5})
        r = self._investigate_raw(bad)
        assert r.confidence <= 1.0

    def test_json_in_markdown_fences_parsed(self):
        fenced = "```json\n" + json.dumps(_good_investigation("REVIEW")) + "\n```"
        r = self._investigate_raw(fenced)
        assert r.recommendation == "REVIEW"

    def test_boto3_exception_falls_back(self):
        mock_client = MagicMock()
        mock_client.converse.side_effect = Exception("Simulated Bedrock error")
        with patch("boto3.client", return_value=mock_client):
            r = investigate_failure("requests", "2.28.0", "2.32.0", "python",
                                    _failed_val_dict(),
                                    "us.amazon.nova-2-lite-v1:0", "us-east-1")
        assert r.recommendation == "ROLLBACK"
        assert r.requires_human is True

    def test_rollback_requires_human_enforced(self):
        """Even if model says requires_human=false with ROLLBACK, we correct it."""
        bad = json.dumps({**_good_investigation("ROLLBACK"), "requires_human": False})
        r = self._investigate_raw(bad)
        assert r.requires_human is True
        assert any("requires_human" in w for w in r.parse_warnings)


# ══════════════════════════════════════════════════════════════════════════════
# I. Unrelated test failure scenario
# ══════════════════════════════════════════════════════════════════════════════

class TestUnrelatedFailure:
    def test_continue_when_nova_says_unrelated(self):
        unrelated = {
            "recommendation": "CONTINUE",
            "likely_cause": "Pre-existing flaky test unrelated to upgrade.",
            "upgrade_related": False, "confidence": 0.9,
            "affected_tests": ["tests/test_flaky.py::test_network"],
            "affected_files": [], "suggested_actions": ["Mark test as xfail."],
            "requires_human": False, "reasoning": "Network test fails intermittently.",
        }
        mock_client = MagicMock()
        mock_client.converse.return_value = _nova_response(unrelated)
        with patch("boto3.client", return_value=mock_client):
            r = investigate_failure("requests", "2.28.0", "2.32.0", "python",
                                    _failed_val_dict(), "us.amazon.nova-2-lite-v1:0", "us-east-1")
        assert r.recommendation == "CONTINUE"
        assert r.upgrade_related is False

    def test_continue_low_confidence_gets_human_flag(self):
        """CONTINUE with confidence < 0.8 should still require human."""
        unrelated = {
            "recommendation": "CONTINUE",
            "likely_cause": "Maybe unrelated.", "upgrade_related": False,
            "confidence": 0.5, "affected_tests": [], "affected_files": [],
            "suggested_actions": [], "requires_human": False,
            "reasoning": "Not sure.",
        }
        mock_client = MagicMock()
        mock_client.converse.return_value = _nova_response(unrelated)
        with patch("boto3.client", return_value=mock_client):
            r = investigate_failure("requests", "2.28.0", "2.32.0", "python",
                                    _failed_val_dict(), "us.amazon.nova-2-lite-v1:0", "us-east-1")
        # CONTINUE with low confidence → validator corrects requires_human
        assert r.requires_human is True


# ══════════════════════════════════════════════════════════════════════════════
# J. Full tool integration (run_post_upgrade_validation @tool)
# ══════════════════════════════════════════════════════════════════════════════

class TestToolIntegration:
    def test_returns_dict(self, tmp_path):
        with patch("shutil.which", return_value="/usr/bin/pytest"), \
             patch("subprocess.run", return_value=_proc(0, PYTEST_PASS)):
            from upgradepilot.tools.validation import run_post_upgrade_validation as rpuv
            result = rpuv(str(tmp_path), "python", "requests", "2.28.0", "2.32.0",
                          run_lint=False, run_type_check=False)
        assert isinstance(result, dict)

    def test_passed_returns_continue(self, tmp_path):
        with patch("shutil.which", return_value="/usr/bin/pytest"), \
             patch("subprocess.run", return_value=_proc(0, PYTEST_PASS)):
            from upgradepilot.tools.validation import run_post_upgrade_validation as rpuv
            result = rpuv(str(tmp_path), "python", "requests", "2.28.0", "2.32.0",
                          run_lint=False, run_type_check=False)
        assert result["status"] == "PASSED"
        assert result["recommendation"] == "CONTINUE"

    def test_failed_triggers_investigation(self, tmp_path):
        mock_client = MagicMock()
        mock_client.converse.return_value = _nova_response(_good_investigation("ROLLBACK"))
        with patch("shutil.which", return_value="/usr/bin/pytest"), \
             patch("subprocess.run", return_value=_proc(1, PYTEST_FAIL, "ImportError")), \
             patch("boto3.client", return_value=mock_client):
            from upgradepilot.tools.validation import run_post_upgrade_validation as rpuv
            result = rpuv(str(tmp_path), "python", "requests", "2.28.0", "2.32.0",
                          run_lint=False, run_type_check=False)
        assert result["status"] == "FAILED"
        assert result["failure_analysis"] is not None
        assert result["recommendation"] in ("ROLLBACK", "REVIEW", "CONTINUE")

    def test_inconclusive_returns_review(self, tmp_path):
        with patch("shutil.which", return_value=None):
            from upgradepilot.tools.validation import run_post_upgrade_validation as rpuv
            result = rpuv(str(tmp_path), "python", "requests", "2.28.0", "2.32.0",
                          run_lint=False, run_type_check=False)
        assert result["status"] == "INCONCLUSIVE"
        assert result["recommendation"] == "REVIEW"

    def test_tool_is_strands_decorated(self):
        from strands.tools.decorator import DecoratedFunctionTool
        from upgradepilot.tools.validation import run_post_upgrade_validation as rpuv
        assert isinstance(rpuv, DecoratedFunctionTool)

    def test_tool_spec_name(self):
        from upgradepilot.tools.validation import run_post_upgrade_validation as rpuv
        assert rpuv.tool_spec["name"] == "run_post_upgrade_validation"

    @patch("upgradepilot.agent.BedrockModel")
    def test_agent_has_validation_tool(self, mock_bedrock):
        mock_bedrock.return_value = MagicMock()
        from upgradepilot.agent import create_agent
        from upgradepilot.config import UpgradePilotConfig
        assert "run_post_upgrade_validation" in create_agent(UpgradePilotConfig()).tool_names

    @patch("upgradepilot.agent.BedrockModel")
    def test_agent_has_all_seven_tools(self, mock_bedrock):
        mock_bedrock.return_value = MagicMock()
        from upgradepilot.agent import create_agent
        from upgradepilot.config import UpgradePilotConfig
        names = create_agent(UpgradePilotConfig()).tool_names
        for t in ("inspect_repository","fetch_changelog","check_security_advisories",
                  "run_risk_assessment","run_safety_gate","execute_upgrade",
                  "run_post_upgrade_validation"):
            assert t in names


# ══════════════════════════════════════════════════════════════════════════════
# K. Prompt and JSON extractor
# ══════════════════════════════════════════════════════════════════════════════

class TestPromptAndExtractor:
    def test_prompt_contains_dep_name(self):
        p = _build_investigation_prompt("requests","2.28.0","2.32.0","python",{})
        assert "requests" in p

    def test_prompt_contains_versions(self):
        p = _build_investigation_prompt("requests","2.28.0","2.32.0","python",{})
        assert "2.28.0" in p and "2.32.0" in p

    def test_prompt_instructs_no_file_modification(self):
        p = _build_investigation_prompt("requests","2.28.0","2.32.0","python",{})
        assert "NOT modify" in p or "not modify" in p.lower()

    def test_extract_json_plain(self):
        assert _extract_json('{"a":1}') == '{"a":1}'

    def test_extract_json_fenced(self):
        r = _extract_json("```json\n{\"a\":1}\n```")
        assert "{" in r

    def test_extract_json_from_prose(self):
        r = _extract_json('Sure! {"recommendation":"ROLLBACK"}')
        assert '"recommendation"' in r


# ══════════════════════════════════════════════════════════════════════════════
# L. Read-only guarantee
# ══════════════════════════════════════════════════════════════════════════════

class TestReadOnly:
    def test_no_files_created_on_pass(self, tmp_path):
        before = set(tmp_path.iterdir())
        with patch("shutil.which", return_value="/usr/bin/pytest"), \
             patch("subprocess.run", return_value=_proc(0, PYTEST_PASS)):
            run_validation(str(tmp_path), "python", run_lint=False)
        assert set(tmp_path.iterdir()) == before

    def test_no_files_created_on_fail(self, tmp_path):
        before = set(tmp_path.iterdir())
        with patch("shutil.which", return_value="/usr/bin/pytest"), \
             patch("subprocess.run", return_value=_proc(1, PYTEST_FAIL)):
            run_validation(str(tmp_path), "python", run_lint=False)
        assert set(tmp_path.iterdir()) == before

    def test_investigate_no_files_created(self, tmp_path):
        before = set(tmp_path.iterdir())
        mock_client = MagicMock()
        mock_client.converse.return_value = _nova_response(_good_investigation())
        with patch("boto3.client", return_value=mock_client):
            investigate_failure("requests","2.28.0","2.32.0","python",
                                _failed_val_dict(),"us.amazon.nova-2-lite-v1:0","us-east-1")
        assert set(tmp_path.iterdir()) == before

