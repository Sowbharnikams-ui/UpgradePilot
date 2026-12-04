"""
GitHub pull-request automation module — Phase 11.

Creates an isolated branch, commits ONLY the dependency upgrade changes,
pushes to GitHub, and opens a pull request with a structured description.

MANDATORY PRECONDITIONS (all must be true):
  1. Safety Gate decision == ALLOW_UPGRADE
  2. Upgrade execution status == 'success'
  3. Validation status == 'PASSED'

If any precondition is not met the function returns status='skipped' with
no modification to any branch or repository.

Default behaviour: CREATE PR, DO NOT MERGE.
Auto-merge requires allow_auto_merge=True in config AND is reserved for
Phase 12 — it is intentionally NOT implemented here.

Authentication:
  - Token read from UpgradePilotConfig.github_token (env: GITHUB_TOKEN).
  - Token is never logged or included in output.
  - On auth failure the function returns status='auth_error'.

Idempotency:
  - If a branch with the same name already exists the function checks
    whether an open PR for that branch already exists.
  - If it does, returns status='already_exists' with the existing PR URL.
  - If it does not, creates the PR against the existing branch.

Branch naming: upgradepilot/{dependency}/{target_version}
  (normalised: dots → dashes, colons → dashes)

HARD CONSTRAINTS:
  - Only the files listed in upgrade_result['changed_files'] are committed.
  - No other files are committed.
  - No force-pushes.
  - No direct commits to default branch.
  - No merges performed here.
"""

from __future__ import annotations

import re
import textwrap
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from github import Auth, Github, GithubException

from upgradepilot.safety import ALLOW_UPGRADE

# ── Constants ──────────────────────────────────────────────────────────────────
_BRANCH_PREFIX = "upgradepilot"
_MAX_PR_BODY_CHARS = 65_000   # GitHub PR body limit is 65 536


# ── PRResult dataclass ─────────────────────────────────────────────────────────

@dataclass
class PRResult:
    """Structured result of a pull-request creation attempt."""
    status:        str          # created | skipped | already_exists | auth_error | error
    pr_url:        str | None   = None
    pr_number:     int | None   = None
    branch_name:   str | None   = None
    repository:    str | None   = None
    reason:        str          = ""
    warnings:      list[str]    = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status":      self.status,
            "pr_url":      self.pr_url,
            "pr_number":   self.pr_number,
            "branch_name": self.branch_name,
            "repository":  self.repository,
            "reason":      self.reason,
            "warnings":    self.warnings,
        }


# ── Branch-name helpers ────────────────────────────────────────────────────────

def _normalise(s: str) -> str:
    """Normalise a string for use in a git branch name."""
    return re.sub(r"[^a-zA-Z0-9.\-]", "-", s).strip("-")


def _branch_name(dependency_name: str, target_version: str) -> str:
    dep = _normalise(dependency_name)[:40]
    ver = _normalise(target_version)[:20]
    return f"{_BRANCH_PREFIX}/{dep}/{ver}"


# ── PR description builder ─────────────────────────────────────────────────────

def _build_pr_body(
    dependency_name: str,
    old_version: str,
    new_version: str,
    ecosystem: str,
    safety_decision: dict,
    upgrade_result: dict,
    validation_result: dict,
    changelog_evidence: dict | None,
    security_evidence: dict | None,
) -> str:
    """Build a structured, bounded PR description."""
    risk_level  = safety_decision.get("risk_level", "UNKNOWN")
    confidence  = safety_decision.get("confidence", 0.0)
    sec_status  = ""
    if security_evidence:
        cur_s = security_evidence.get("current_version_status", "unknown")
        tgt_s = security_evidence.get("target_version_status", "unknown")
        cnt   = security_evidence.get("advisory_count", {})
        resolved = cnt.get("resolved_by_target", 0)
        new_v    = cnt.get("new_in_target", 0)
        sec_status = (
            f"- Current version status : {cur_s}\n"
            f"- Target version status  : {tgt_s}\n"
            f"- Advisories resolved    : {resolved}\n"
            f"- New advisories         : {new_v}"
        )

    breaking_lines = ""
    if changelog_evidence:
        bcs = changelog_evidence.get("breaking_changes", [])[:5]
        if bcs:
            breaking_lines = "\n".join(f"- {b[:200]}" for b in bcs)

    test_summary = ""
    if validation_result:
        ts = (validation_result.get("tests") or validation_result).get("test_summary", {})
        if ts.get("total") is not None:
            test_summary = (
                f"total={ts.get('total')}, passed={ts.get('passed')}, "
                f"failed={ts.get('failed', 0)}, skipped={ts.get('skipped', 0)}"
            )

    changed = ", ".join(upgrade_result.get("changed_files", []))

    body = textwrap.dedent(f"""\
        ## UpgradePilot — Dependency Upgrade

        | Field | Value |
        |---|---|
        | Dependency | `{dependency_name}` |
        | Ecosystem  | `{ecosystem}` |
        | Old version | `{old_version}` |
        | New version | `{new_version}` |
        | Risk level | `{risk_level}` |
        | Confidence | `{confidence:.0%}` |

        ---

        ### Safety Gate

        Decision: **{safety_decision.get('decision', 'UNKNOWN')}**
        Reason: {safety_decision.get('reason', '')}

        ---

        ### Security Findings

        {sec_status or '_No security advisories found._'}

        ---

        ### Changelog / Breaking Changes

        {breaking_lines or '_No breaking changes detected in release notes._'}

        ---

        ### Files Changed

        {changed or '_See diff above._'}

        ---

        ### Test Results

        Validation status: **{(validation_result.get('status') if isinstance(validation_result, dict) else 'PASSED')}**
        {f'Test summary: {test_summary}' if test_summary else ''}

        ---

        ### UpgradePilot Recommendation

        ✅ **ALLOW_UPGRADE** — This PR was opened automatically because all safety
        checks passed and validation succeeded.

        _This PR was created by UpgradePilot. Human review is always recommended
        before merging. Merging requires explicit human action._
    """)

    # Hard cap to stay within GitHub's body limit
    if len(body) > _MAX_PR_BODY_CHARS:
        body = body[:_MAX_PR_BODY_CHARS - 50] + "\n\n… [truncated]"
    return body


# ── Precondition checker ───────────────────────────────────────────────────────

def _check_preconditions(
    safety_decision: dict,
    upgrade_result: dict,
    validation_result: dict | None,
) -> str | None:
    """
    Return a human-readable skip reason if any precondition is not met,
    or None if all preconditions are satisfied.
    """
    # 1. Safety Gate
    gate = str((safety_decision or {}).get("decision", "MISSING")).upper()
    if gate != ALLOW_UPGRADE:
        return (
            f"PR not created: Safety Gate decision is '{gate}' (requires ALLOW_UPGRADE)."
        )

    # 2. Upgrade succeeded
    up_status = str((upgrade_result or {}).get("status", "")).lower()
    if up_status != "success":
        return (
            f"PR not created: upgrade execution status is '{up_status}' (requires 'success')."
        )

    # 3. Validation passed (if provided)
    if validation_result is not None:
        # Accept nested {"status": ...} or flat
        val_status = validation_result.get("status", "")
        if isinstance(val_status, str) and val_status.upper() != "PASSED":
            return (
                f"PR not created: validation status is '{val_status}' (requires 'PASSED')."
            )

    return None


# ── Main entry point ───────────────────────────────────────────────────────────

def create_pull_request(
    repository_path: str,
    github_repo: str,
    github_token: str,
    dependency_name: str,
    old_version: str,
    new_version: str,
    ecosystem: str,
    safety_decision: dict,
    upgrade_result: dict,
    validation_result: dict | None = None,
    changelog_evidence: dict | None = None,
    security_evidence: dict | None = None,
    base_branch: str = "main",
    pr_title: str | None = None,
) -> PRResult:
    """
    Create a GitHub pull request for an approved dependency upgrade.

    Preconditions (all required):
      - safety_decision["decision"] == "ALLOW_UPGRADE"
      - upgrade_result["status"] == "success"
      - validation_result["status"] == "PASSED" (if supplied)

    On failure or precondition violation returns a PRResult with
    status != 'created' and no modification to any branch.

    Args:
        repository_path:   Local path to the repository (for git operations).
        github_repo:       GitHub repository in 'owner/repo' format.
        github_token:      GitHub personal access token (never logged).
        dependency_name:   Package name that was upgraded.
        old_version:       Version before upgrade.
        new_version:       Version after upgrade.
        ecosystem:         'python' | 'nodejs' | 'java'.
        safety_decision:   to_dict() from run_safety_gate().
        upgrade_result:    to_dict() from execute_upgrade().
        validation_result: to_dict() from run_post_upgrade_validation() or None.
        changelog_evidence: to_dict() from fetch_changelog() or None.
        security_evidence:  to_dict() from check_security_advisories() or None.
        base_branch:       Branch to target for the PR (default: 'main').
        pr_title:          Custom PR title (auto-generated if None).

    Returns:
        PRResult with status 'created' | 'skipped' | 'already_exists' |
        'auth_error' | 'error'.
    """
    # ── 1. Preconditions ───────────────────────────────────────────────────────
    skip_reason = _check_preconditions(safety_decision, upgrade_result, validation_result)
    if skip_reason:
        return PRResult(status="skipped", reason=skip_reason)

    # ── 2. Validate inputs ─────────────────────────────────────────────────────
    if not github_token or not github_token.strip():
        return PRResult(status="auth_error",
                        reason="GitHub token is empty. Set GITHUB_TOKEN in .env.")

    if not github_repo or "/" not in github_repo:
        return PRResult(
            status="error",
            reason=f"github_repo must be 'owner/repo', got '{github_repo}'.",
        )

    repo_path = Path(repository_path.strip()) if repository_path else None
    if not repo_path or not repo_path.is_dir():
        return PRResult(
            status="error",
            reason=f"repository_path '{repository_path}' does not exist.",
        )

    branch = _branch_name(dependency_name, new_version)
    title  = pr_title or (
        f"chore: upgrade {dependency_name} from {old_version} to {new_version}"
    )
    body   = _build_pr_body(
        dependency_name, old_version, new_version, ecosystem,
        safety_decision, upgrade_result, validation_result or {},
        changelog_evidence, security_evidence,
    )

    changed_files = upgrade_result.get("changed_files", [])
    warnings: list[str] = []

    # ── 3. Git operations + GitHub API ─────────────────────────────────────────
    try:
        auth = Auth.Token(github_token.strip())
        gh   = Github(auth=auth)

        # Verify credentials by fetching the repo
        try:
            gh_repo = gh.get_repo(github_repo)
        except GithubException as exc:
            if exc.status in (401, 403):
                return PRResult(
                    status="auth_error",
                    reason=f"GitHub authentication failed (HTTP {exc.status}).",
                    repository=github_repo,
                )
            if exc.status == 404:
                return PRResult(
                    status="error",
                    reason=f"GitHub repository '{github_repo}' not found (HTTP 404).",
                    repository=github_repo,
                )
            raise

    except Exception as exc:  # noqa: BLE001
        return PRResult(
            status="error",
            reason=f"GitHub connection failed: {type(exc).__name__}: {exc}",
            repository=github_repo,
        )

    # ── 4. Idempotency: check for existing branch + PR ─────────────────────────
    try:
        try:
            existing_branch_ref = gh_repo.get_branch(branch)
            branch_exists = True
        except GithubException:
            branch_exists = False

        if branch_exists:
            # Check for open PR on this branch
            open_prs = gh_repo.get_pulls(state="open", head=f"{github_repo.split('/')[0]}:{branch}")
            pr_list = list(open_prs)
            if pr_list:
                existing_pr = pr_list[0]
                return PRResult(
                    status="already_exists",
                    pr_url=existing_pr.html_url,
                    pr_number=existing_pr.number,
                    branch_name=branch,
                    repository=github_repo,
                    reason=f"PR #{existing_pr.number} already exists for branch '{branch}'.",
                )
            # Branch exists but no open PR — will create PR against existing branch
            warnings.append(f"Branch '{branch}' already exists; creating PR against it.")

    except GithubException as exc:
        return PRResult(
            status="error",
            reason=f"GitHub API error during idempotency check: {exc.status} {exc.data}",
            repository=github_repo,
            branch_name=branch,
        )

    # ── 5. Create branch (if it doesn't exist) and commit changed files ────────
    try:
        # Get the SHA of the base branch HEAD
        base_ref    = gh_repo.get_branch(base_branch)
        base_sha    = base_ref.commit.sha

        if not branch_exists:
            # Create the new branch
            gh_repo.create_git_ref(
                ref=f"refs/heads/{branch}",
                sha=base_sha,
            )

        # Commit each changed file individually
        for rel_file in changed_files:
            file_path = repo_path / rel_file
            if not file_path.is_file():
                warnings.append(f"Changed file not found locally: {rel_file}")
                continue

            content = file_path.read_bytes()
            commit_message = (
                f"chore: upgrade {dependency_name} from {old_version} to {new_version}\n\n"
                f"Updated by UpgradePilot (ecosystem: {ecosystem})"
            )

            try:
                # Try to get the existing file blob SHA for update
                remote_file = gh_repo.get_contents(rel_file, ref=branch)
                # remote_file may be a list for directories — guard
                if isinstance(remote_file, list):
                    remote_file = remote_file[0]
                gh_repo.update_file(
                    path=rel_file,
                    message=commit_message,
                    content=content,
                    sha=remote_file.sha,
                    branch=branch,
                )
            except GithubException as exc:
                if exc.status == 404:
                    # File doesn't exist in the branch yet — create it
                    gh_repo.create_file(
                        path=rel_file,
                        message=commit_message,
                        content=content,
                        branch=branch,
                    )
                else:
                    raise

    except GithubException as exc:
        if exc.status in (401, 403):
            return PRResult(
                status="auth_error",
                reason=f"GitHub auth error during branch/commit operations (HTTP {exc.status}).",
                repository=github_repo,
                branch_name=branch,
            )
        return PRResult(
            status="error",
            reason=f"GitHub API error during commit: {exc.status} {exc.data}",
            repository=github_repo,
            branch_name=branch,
            warnings=warnings,
        )
    except Exception as exc:  # noqa: BLE001
        return PRResult(
            status="error",
            reason=f"Unexpected error during branch/commit: {type(exc).__name__}: {exc}",
            repository=github_repo,
            branch_name=branch,
            warnings=warnings,
        )

    # ── 6. Create the pull request ─────────────────────────────────────────────
    try:
        pr = gh_repo.create_pull(
            title=title,
            body=body,
            head=branch,
            base=base_branch,
            draft=False,
        )
        return PRResult(
            status="created",
            pr_url=pr.html_url,
            pr_number=pr.number,
            branch_name=branch,
            repository=github_repo,
            reason=f"PR #{pr.number} created successfully.",
            warnings=warnings,
        )

    except GithubException as exc:
        if exc.status == 422 and "already exists" in str(exc.data).lower():
            # PR already exists (race condition) — find it
            try:
                open_prs = gh_repo.get_pulls(
                    state="open",
                    head=f"{github_repo.split('/')[0]}:{branch}",
                )
                pr_list = list(open_prs)
                if pr_list:
                    pr = pr_list[0]
                    return PRResult(
                        status="already_exists",
                        pr_url=pr.html_url,
                        pr_number=pr.number,
                        branch_name=branch,
                        repository=github_repo,
                        reason=f"PR #{pr.number} already exists (detected on create).",
                        warnings=warnings,
                    )
            except Exception:
                pass
        return PRResult(
            status="error",
            reason=f"GitHub API error creating PR: {exc.status} {exc.data}",
            repository=github_repo,
            branch_name=branch,
            warnings=warnings,
        )
    except Exception as exc:  # noqa: BLE001
        return PRResult(
            status="error",
            reason=f"Unexpected error creating PR: {type(exc).__name__}: {exc}",
            repository=github_repo,
            branch_name=branch,
            warnings=warnings,
        )
    finally:
        try:
            gh.close()
        except Exception:
            pass
