"""
Phase 11 - GitHub PR automation tests.
All GitHub API calls are mocked. No real tokens or network needed.
"""
from __future__ import annotations
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch, PropertyMock
import pytest

_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from upgradepilot.github_pr import (
    create_pull_request, PRResult,
    _branch_name, _normalise, _check_preconditions, _build_pr_body,
)
from upgradepilot.safety import ALLOW_UPGRADE, REQUIRE_REVIEW, BLOCK

# ── Fixture helpers ────────────────────────────────────────────────────────────

def _allow():
    return {"decision": ALLOW_UPGRADE, "reason": "All checks passed.",
            "risk_level": "LOW", "confidence": 0.9,
            "policy_checks": [], "requires_human": False,
            "auto_merge_allowed": False,
            "dependency": "requests", "ecosystem": "python",
            "current_version": "2.28.0", "target_version": "2.32.0"}

def _block():
    return {"decision": BLOCK, "reason": "CRITICAL risk.",
            "risk_level": "CRITICAL", "confidence": 0.95,
            "policy_checks": [], "requires_human": True,
            "auto_merge_allowed": False}

def _review():
    return {"decision": REQUIRE_REVIEW, "reason": "HIGH risk.",
            "risk_level": "HIGH", "confidence": 0.8,
            "policy_checks": [], "requires_human": True,
            "auto_merge_allowed": False}

def _upgrade_success(tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.32.0\n", encoding="utf-8")
    return {"status": "success", "dependency": "requests",
            "old_version": "2.28.0", "new_version": "2.32.0",
            "ecosystem": "python", "repository_path": str(tmp_path),
            "changed_files": ["requirements.txt"],
            "commands": [], "command_output": [], "warnings": [],
            "error": None, "safety_decision": ALLOW_UPGRADE}

def _upgrade_fail():
    return {"status": "error", "dependency": "requests",
            "old_version": "2.28.0", "new_version": "2.32.0",
            "ecosystem": "python", "repository_path": "/repo",
            "changed_files": [], "commands": [], "command_output": [],
            "warnings": [], "error": "manifest not found",
            "safety_decision": ALLOW_UPGRADE}

def _val_passed():
    return {"status": "PASSED", "tests": {"test_summary": {"total": 10, "passed": 10,
            "failed": 0, "errors": 0, "skipped": 0, "raw_line": "10 passed"}},
            "failure_analysis": None, "recommendation": "CONTINUE"}

def _val_failed():
    return {"status": "FAILED", "tests": {"test_summary": {"total": 10, "passed": 8,
            "failed": 2, "errors": 0, "skipped": 0, "raw_line": "2 failed, 8 passed"}},
            "failure_analysis": {"recommendation": "ROLLBACK"},
            "recommendation": "ROLLBACK"}

def _mock_gh(tmp_path, pr_url="https://github.com/owner/repo/pull/1",
             pr_number=1, branch_exists=False, open_prs=None):
    """Build a fully mocked PyGithub Github object."""
    from github import GithubException as _GHE

    mock_pr = MagicMock()
    mock_pr.html_url = pr_url
    mock_pr.number   = pr_number

    mock_main_branch = MagicMock()
    mock_main_branch.commit.sha = "abc123"

    mock_up_branch = MagicMock()
    mock_up_branch.commit.sha = "def456"

    mock_contents = MagicMock()
    mock_contents.sha = "def456"

    def _get_branch(name):
        if name == "main":
            return mock_main_branch
        # upgradepilot branch
        if branch_exists:
            return mock_up_branch
        raise _GHE(404, "Branch not found", None)

    mock_repo = MagicMock()
    mock_repo.get_branch.side_effect = _get_branch
    mock_repo.get_pulls.return_value = iter(open_prs or [])
    mock_repo.create_git_ref.return_value = MagicMock()
    mock_repo.get_contents.return_value = mock_contents
    mock_repo.update_file.return_value = MagicMock()
    mock_repo.create_file.return_value = MagicMock()
    mock_repo.create_pull.return_value = mock_pr

    mock_gh = MagicMock()
    mock_gh.get_repo.return_value = mock_repo
    mock_gh.close.return_value = None
    return mock_gh, mock_repo, mock_pr

def _run(tmp_path, gate=None, upgrade=None, validation=None,
         token="ghp_fake_token", repo="owner/repo",
         branch_exists=False, open_prs=None, pr_url="https://github.com/owner/repo/pull/42",
         pr_number=42):
    mock_gh, mock_repo, mock_pr = _mock_gh(
        tmp_path, pr_url=pr_url, pr_number=pr_number,
        branch_exists=branch_exists, open_prs=open_prs)
    mock_pr.html_url = pr_url
    mock_pr.number   = pr_number

    if upgrade is None:
        upgrade = _upgrade_success(tmp_path)

    with patch("upgradepilot.github_pr.Github", return_value=mock_gh), \
         patch("upgradepilot.github_pr.Auth") as mock_auth:
        mock_auth.Token.return_value = MagicMock()
        return create_pull_request(
            repository_path=str(tmp_path),
            github_repo=repo,
            github_token=token,
            dependency_name="requests",
            old_version="2.28.0",
            new_version="2.32.0",
            ecosystem="python",
            safety_decision=gate if gate is not None else _allow(),
            upgrade_result=upgrade,
            validation_result=validation if validation is not None else _val_passed(),
        ), mock_repo


class TestOutputStructure:
    def test_returns_pr_result(self, tmp_path):
        r, _ = _run(tmp_path)
        assert isinstance(r, PRResult)

    def test_to_dict_has_all_keys(self, tmp_path):
        d, _ = _run(tmp_path)
        d = d.to_dict()
        for k in ("status","pr_url","pr_number","branch_name","repository","reason","warnings"):
            assert k in d, f"Missing: {k}"

    def test_status_created(self, tmp_path):
        r, _ = _run(tmp_path)
        assert r.status == "created"

    def test_pr_url_populated(self, tmp_path):
        r, _ = _run(tmp_path)
        assert r.pr_url is not None
        assert "github.com" in r.pr_url

    def test_pr_number_populated(self, tmp_path):
        r, _ = _run(tmp_path)
        assert r.pr_number == 42

    def test_branch_name_set(self, tmp_path):
        r, _ = _run(tmp_path)
        assert r.branch_name is not None
        assert "upgradepilot" in r.branch_name

    def test_to_dict_json_serialisable(self, tmp_path):
        import json
        r, _ = _run(tmp_path)
        json.dumps(r.to_dict())


class TestSuccessfulPR:
    def test_branch_name_contains_dep_and_version(self, tmp_path):
        r, _ = _run(tmp_path)
        assert "requests" in r.branch_name
        assert "2.32.0" in r.branch_name

    def test_branch_created(self, tmp_path):
        _, repo = _run(tmp_path)
        repo.create_git_ref.assert_called_once()

    def test_file_committed(self, tmp_path):
        _, repo = _run(tmp_path)
        assert repo.update_file.called or repo.create_file.called

    def test_pr_created_on_repo(self, tmp_path):
        _, repo = _run(tmp_path)
        repo.create_pull.assert_called_once()

    def test_pr_title_contains_dep_and_versions(self, tmp_path):
        _, repo = _run(tmp_path)
        call_kwargs = repo.create_pull.call_args
        title = call_kwargs[1].get("title") or call_kwargs[0][0]
        assert "requests" in title
        assert "2.28.0" in title or "2.32.0" in title

    def test_pr_not_auto_merged(self, tmp_path):
        _, repo = _run(tmp_path)
        # No merge method should be called
        repo.merge.assert_not_called()

    def test_only_changed_files_committed(self, tmp_path):
        _, repo = _run(tmp_path)
        # update_file/create_file called exactly once (one changed file)
        total_file_ops = (repo.update_file.call_count + repo.create_file.call_count)
        assert total_file_ops == 1


class TestBlockedPR:
    def test_block_returns_skipped(self, tmp_path):
        r, _ = _run(tmp_path, gate=_block())
        assert r.status == "skipped"

    def test_block_no_branch_created(self, tmp_path):
        _, repo = _run(tmp_path, gate=_block())
        repo.create_git_ref.assert_not_called()

    def test_block_no_pr_created(self, tmp_path):
        _, repo = _run(tmp_path, gate=_block())
        repo.create_pull.assert_not_called()

    def test_block_reason_mentions_block(self, tmp_path):
        r, _ = _run(tmp_path, gate=_block())
        assert "BLOCK" in r.reason or "ALLOW_UPGRADE" in r.reason


class TestRequireReviewPR:
    def test_review_returns_skipped(self, tmp_path):
        r, _ = _run(tmp_path, gate=_review())
        assert r.status == "skipped"

    def test_review_no_pr_created(self, tmp_path):
        _, repo = _run(tmp_path, gate=_review())
        repo.create_pull.assert_not_called()

    def test_review_reason_mentions_require_review(self, tmp_path):
        r, _ = _run(tmp_path, gate=_review())
        assert "REQUIRE_REVIEW" in r.reason or "ALLOW_UPGRADE" in r.reason


class TestFailedTestsPR:
    def test_failed_validation_returns_skipped(self, tmp_path):
        r, _ = _run(tmp_path, validation=_val_failed())
        assert r.status == "skipped"

    def test_failed_validation_no_pr(self, tmp_path):
        _, repo = _run(tmp_path, validation=_val_failed())
        repo.create_pull.assert_not_called()

    def test_failed_upgrade_returns_skipped(self, tmp_path):
        r, _ = _run(tmp_path, upgrade=_upgrade_fail())
        assert r.status == "skipped"

    def test_failed_upgrade_no_pr(self, tmp_path):
        _, repo = _run(tmp_path, upgrade=_upgrade_fail())
        repo.create_pull.assert_not_called()


class TestAuthFailure:
    def test_missing_token_returns_auth_error(self, tmp_path):
        r = create_pull_request(
            repository_path=str(tmp_path),
            github_repo="owner/repo",
            github_token="",
            dependency_name="requests",
            old_version="2.28.0",
            new_version="2.32.0",
            ecosystem="python",
            safety_decision=_allow(),
            upgrade_result=_upgrade_success(tmp_path),
            validation_result=_val_passed(),
        )
        assert r.status == "auth_error"

    def test_401_returns_auth_error(self, tmp_path):
        from github import GithubException
        mock_gh = MagicMock()
        mock_gh.get_repo.side_effect = GithubException(401, "Bad credentials", None)
        with patch("upgradepilot.github_pr.Github", return_value=mock_gh), \
             patch("upgradepilot.github_pr.Auth"):
            r = create_pull_request(
                repository_path=str(tmp_path),
                github_repo="owner/repo",
                github_token="bad_token",
                dependency_name="requests",
                old_version="2.28.0",
                new_version="2.32.0",
                ecosystem="python",
                safety_decision=_allow(),
                upgrade_result=_upgrade_success(tmp_path),
                validation_result=_val_passed(),
            )
        assert r.status == "auth_error"

    def test_403_returns_auth_error(self, tmp_path):
        from github import GithubException
        mock_gh = MagicMock()
        mock_gh.get_repo.side_effect = GithubException(403, "Forbidden", None)
        with patch("upgradepilot.github_pr.Github", return_value=mock_gh), \
             patch("upgradepilot.github_pr.Auth"):
            r = create_pull_request(
                repository_path=str(tmp_path),
                github_repo="owner/repo",
                github_token="bad_token",
                dependency_name="requests",
                old_version="2.28.0",
                new_version="2.32.0",
                ecosystem="python",
                safety_decision=_allow(),
                upgrade_result=_upgrade_success(tmp_path),
                validation_result=_val_passed(),
            )
        assert r.status == "auth_error"


class TestIdempotency:
    def test_existing_pr_returns_already_exists(self, tmp_path):
        existing_pr = MagicMock()
        existing_pr.html_url = "https://github.com/owner/repo/pull/5"
        existing_pr.number   = 5
        r, _ = _run(tmp_path, branch_exists=True, open_prs=[existing_pr])
        assert r.status == "already_exists"

    def test_already_exists_returns_existing_url(self, tmp_path):
        existing_pr = MagicMock()
        existing_pr.html_url = "https://github.com/owner/repo/pull/5"
        existing_pr.number   = 5
        r, _ = _run(tmp_path, branch_exists=True, open_prs=[existing_pr])
        assert r.pr_url == "https://github.com/owner/repo/pull/5"

    def test_existing_pr_no_duplicate_created(self, tmp_path):
        existing_pr = MagicMock()
        existing_pr.html_url = "https://github.com/owner/repo/pull/5"
        existing_pr.number   = 5
        _, repo = _run(tmp_path, branch_exists=True, open_prs=[existing_pr])
        repo.create_pull.assert_not_called()


class TestPreconditions:
    def test_check_preconditions_all_met(self):
        assert _check_preconditions(_allow(), {"status": "success"}, {"status": "PASSED"}) is None

    def test_check_preconditions_block(self):
        r = _check_preconditions(_block(), {"status": "success"}, {"status": "PASSED"})
        assert r is not None and "ALLOW_UPGRADE" in r

    def test_check_preconditions_failed_upgrade(self):
        r = _check_preconditions(_allow(), {"status": "error"}, {"status": "PASSED"})
        assert r is not None and "success" in r

    def test_check_preconditions_failed_validation(self):
        r = _check_preconditions(_allow(), {"status": "success"}, {"status": "FAILED"})
        assert r is not None and "PASSED" in r

    def test_check_preconditions_missing_ra(self):
        r = _check_preconditions({}, {"status": "success"}, {"status": "PASSED"})
        assert r is not None

    def test_invalid_repo_format_returns_error(self, tmp_path):
        r = create_pull_request(
            repository_path=str(tmp_path),
            github_repo="not-valid-format",
            github_token="ghp_token",
            dependency_name="requests",
            old_version="2.28.0",
            new_version="2.32.0",
            ecosystem="python",
            safety_decision=_allow(),
            upgrade_result=_upgrade_success(tmp_path),
        )
        assert r.status == "error"


class TestBranchNaming:
    def test_branch_contains_prefix(self):
        assert _branch_name("requests", "2.32.0").startswith("upgradepilot/")

    def test_branch_normalised(self):
        b = _branch_name("@scope/pkg", "1.2.3")
        assert "/" in b  # upgradepilot/ prefix
        # Should not start with invalid chars
        parts = b.split("/")
        assert all(p for p in parts)

    def test_java_colon_normalised(self):
        b = _branch_name("org.springframework:spring-core", "6.0.0")
        assert ":" not in b.split("upgradepilot/")[1]

    def test_version_dots_preserved(self):
        b = _branch_name("requests", "2.32.0")
        assert "2.32.0" in b or "2-32-0" in b


class TestPRDescription:
    def test_body_contains_dependency(self):
        body = _build_pr_body("requests","2.28.0","2.32.0","python",
                              _allow(), {"changed_files":["requirements.txt"]},
                              _val_passed(), None, None)
        assert "requests" in body

    def test_body_contains_versions(self):
        body = _build_pr_body("requests","2.28.0","2.32.0","python",
                              _allow(), {"changed_files":["requirements.txt"]},
                              _val_passed(), None, None)
        assert "2.28.0" in body and "2.32.0" in body

    def test_body_contains_risk_level(self):
        body = _build_pr_body("requests","2.28.0","2.32.0","python",
                              _allow(), {"changed_files":[]}, _val_passed(), None, None)
        assert "LOW" in body

    def test_body_mentions_allow_upgrade(self):
        body = _build_pr_body("requests","2.28.0","2.32.0","python",
                              _allow(), {"changed_files":[]}, _val_passed(), None, None)
        assert "ALLOW_UPGRADE" in body

    def test_body_no_merge_claim(self):
        body = _build_pr_body("requests","2.28.0","2.32.0","python",
                              _allow(), {"changed_files":[]}, _val_passed(), None, None)
        # Should not claim it will merge
        assert "auto-merged" not in body.lower()
        assert "automatically merged" not in body.lower()

    def test_body_within_github_limit(self):
        body = _build_pr_body("requests","2.28.0","2.32.0","python",
                              _allow(), {"changed_files":["requirements.txt"]},
                              _val_passed(), None, None)
        assert len(body) <= 65_536


class TestToolRegistration:
    @patch("upgradepilot.agent.BedrockModel")
    def test_agent_has_create_github_pr(self, mock_bedrock):
        mock_bedrock.return_value = MagicMock()
        from upgradepilot.agent import create_agent
        from upgradepilot.config import UpgradePilotConfig
        assert "create_github_pr" in create_agent(UpgradePilotConfig()).tool_names

    @patch("upgradepilot.agent.BedrockModel")
    def test_agent_has_all_eight_tools(self, mock_bedrock):
        mock_bedrock.return_value = MagicMock()
        from upgradepilot.agent import create_agent
        from upgradepilot.config import UpgradePilotConfig
        names = create_agent(UpgradePilotConfig()).tool_names
        for t in ("inspect_repository","fetch_changelog","check_security_advisories",
                  "run_risk_assessment","run_safety_gate","execute_upgrade",
                  "run_post_upgrade_validation","create_github_pr"):
            assert t in names

    def test_tool_is_strands_decorated(self):
        from strands.tools.decorator import DecoratedFunctionTool
        from upgradepilot.tools.pull_request import create_github_pr as cgpr
        assert isinstance(cgpr, DecoratedFunctionTool)

    def test_tool_spec_name(self):
        from upgradepilot.tools.pull_request import create_github_pr as cgpr
        assert cgpr.tool_spec["name"] == "create_github_pr"
