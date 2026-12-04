"""
Post-upgrade validation Strands tool — Phase 10.

Wraps validator.run_validation() and failure_investigator.investigate_failure()
as a single Strands @tool.

The agent calls this tool AFTER execute_upgrade() succeeds.
If validation FAILS, Nova 2 Lite is automatically invoked to investigate the
failure evidence and produce a recommendation.

Safe default: any failure produces recommendation=ROLLBACK unless Nova
can confidently show the failure is unrelated to the upgrade.
"""

from __future__ import annotations

from strands import tool

from upgradepilot.config import load_config
from upgradepilot.validator import run_validation
from upgradepilot.failure_investigator import investigate_failure


@tool
def run_post_upgrade_validation(
    repository_path: str,
    ecosystem: str,
    dependency_name: str,
    old_version: str,
    new_version: str,
    run_lint: bool = True,
    run_type_check: bool = False,
) -> dict:
    """
    Run post-upgrade validation and investigate any failures with Nova 2 Lite.

    Call this tool AFTER execute_upgrade() returns status='success'.

    This tool:
      1. Runs the project's test suite using a strict command allowlist.
      2. Optionally runs lint and type-checking (Python only).
      3. If tests PASS  → returns status=PASSED, recommendation=CONTINUE.
      4. If tests FAIL  → calls Nova 2 Lite to investigate the failure evidence.
      5. If INCONCLUSIVE → returns recommendation=REVIEW.

    Nova investigates failure evidence but does NOT modify files.
    The safe default for any failure is recommendation=ROLLBACK unless Nova
    can confidently show the failure is unrelated to the upgrade.

    Args:
        repository_path: Absolute path to the upgraded repository.
        ecosystem:       'python' | 'nodejs' | 'java'.
        dependency_name: Package name that was upgraded.
        old_version:     Version before the upgrade.
        new_version:     Version after the upgrade.
        run_lint:        Run lint if available (default True, Python only).
        run_type_check:  Run type-check if available (default False, Python only).

    Returns:
        A dict containing:
          status          : PASSED | FAILED | INCONCLUSIVE
          tests           : test summary and command results
          failure_analysis: Nova's investigation (if validation failed)
          recommendation  : CONTINUE | REVIEW | ROLLBACK
    """
    config = load_config()

    # ── 1. Run validation ──────────────────────────────────────────────────────
    val_result = run_validation(
        repository_path=repository_path,
        ecosystem=ecosystem,
        run_lint=run_lint,
        run_type_check=run_type_check,
    )
    val_dict = val_result.to_dict()

    # ── 2. If PASSED → done ────────────────────────────────────────────────────
    if val_result.status == "PASSED":
        return {
            "status":           "PASSED",
            "tests":            val_dict,
            "failure_analysis": None,
            "recommendation":   "CONTINUE",
        }

    # ── 3. If FAILED → investigate with Nova ──────────────────────────────────
    if val_result.status == "FAILED":
        investigation = investigate_failure(
            dependency_name=dependency_name,
            old_version=old_version,
            new_version=new_version,
            ecosystem=ecosystem,
            validation_result=val_dict,
            model_id=config.bedrock_model_id,
            region_name=config.aws_region,
        )
        return {
            "status":           "FAILED",
            "tests":            val_dict,
            "failure_analysis": investigation.to_dict(),
            "recommendation":   investigation.recommendation,
        }

    # ── 4. INCONCLUSIVE → require human review ─────────────────────────────────
    return {
        "status":           "INCONCLUSIVE",
        "tests":            val_dict,
        "failure_analysis": None,
        "recommendation":   "REVIEW",
    }
