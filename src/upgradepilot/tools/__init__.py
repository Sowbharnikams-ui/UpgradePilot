"""
UpgradePilot tools package.

Phase 12: + SQLite audit logger.
"""

from upgradepilot.tools.repository import inspect_repository
from upgradepilot.tools.changelog import fetch_changelog
from upgradepilot.tools.security import check_security_advisories
from upgradepilot.tools.risk_assessment import run_risk_assessment
from upgradepilot.tools.safety_gate import run_safety_gate
from upgradepilot.tools.upgrade import execute_upgrade
from upgradepilot.tools.validation import run_post_upgrade_validation
from upgradepilot.tools.pull_request import create_github_pr
from upgradepilot.tools.audit_logger import log_upgrade_run

__all__ = [
    "inspect_repository",
    "fetch_changelog",
    "check_security_advisories",
    "run_risk_assessment",
    "run_safety_gate",
    "execute_upgrade",
    "run_post_upgrade_validation",
    "create_github_pr",
    "log_upgrade_run",
]
