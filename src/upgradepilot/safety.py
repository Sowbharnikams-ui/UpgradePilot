"""
Deterministic Safety Gate — Phase 8.

Sits between the Nova 2 Lite risk assessment (advisory) and any future upgrade
action. Applies a configurable, code-enforced policy to produce a final
deterministic decision that cannot be overridden by model output alone.

Architecture:
    Nova 2 Lite (advisory)
        ↓
    RiskAssessment
        ↓
    Deterministic Safety Gate   ← THIS MODULE
        ↓
    ALLOW_UPGRADE | REQUIRE_REVIEW | BLOCK

Design principles:
    1. Every check is deterministic: same inputs always produce same output.
    2. The model's recommendation is a hint, not a command.
    3. Security evidence from Phase 6 tools overrides model opinion.
    4. When in doubt, fail safe (REQUIRE_REVIEW or BLOCK).
    5. Every policy check is logged in policy_checks for auditability.
    6. No network calls, no file I/O, no side effects.

Configurable thresholds (SafetyPolicy):
    min_confidence_for_upgrade    default 0.7   — below this → REQUIRE_REVIEW
    max_risk_for_auto_upgrade     default LOW   — above this → REQUIRE_REVIEW
    block_on_critical             default True  — CRITICAL always → BLOCK
    block_on_target_vulnerable    default True  — OSV says target is still vuln → BLOCK
    block_on_new_vulnerabilities  default True  — upgrade introduces new CVEs → BLOCK
    block_on_parse_errors         default True  — model output had parse errors → BLOCK
    require_review_on_breaking    default True  — documented breaking changes → REVIEW
    require_review_on_unknown     default True  — UNKNOWN risk → REQUIRE_REVIEW
    require_review_on_missing_evidence default True — all 3 evidences missing → REVIEW
    allow_auto_merge              default False  — must be explicitly enabled

All defaults are conservative.  To loosen, explicitly construct a SafetyPolicy.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

# ── Decision constants ─────────────────────────────────────────────────────────
ALLOW_UPGRADE   = "ALLOW_UPGRADE"
REQUIRE_REVIEW  = "REQUIRE_REVIEW"
BLOCK           = "BLOCK"

_VALID_DECISIONS = frozenset({ALLOW_UPGRADE, REQUIRE_REVIEW, BLOCK})

# Risk level ordering (higher index = higher risk)
_RISK_ORDER: dict[str, int] = {
    "LOW":      1,
    "MEDIUM":   2,
    "HIGH":     3,
    "CRITICAL": 4,
    "UNKNOWN":  0,   # Unknown is treated as "can't assess" → safe side
}


# ── Policy configuration ───────────────────────────────────────────────────────

@dataclass
class SafetyPolicy:
    """
    Configurable thresholds for the deterministic safety gate.

    All defaults are conservative.  Each field is documented with its effect.
    """

    # ── Confidence threshold ──────────────────────────────────────────────────
    # Nova's assessed confidence must be >= this to allow ALLOW_UPGRADE.
    # Below this threshold the gate issues REQUIRE_REVIEW regardless of risk_level.
    min_confidence_for_upgrade: float = 0.7

    # ── Risk level threshold ──────────────────────────────────────────────────
    # Only risk_levels at or below this value are eligible for ALLOW_UPGRADE.
    # Valid values: "LOW", "MEDIUM", "HIGH", "CRITICAL"
    # Default "LOW" means only LOW risk + sufficient confidence can auto-upgrade.
    max_risk_for_auto_upgrade: str = "LOW"

    # ── Hard block triggers ───────────────────────────────────────────────────
    # CRITICAL risk always results in BLOCK (cannot be relaxed to ALLOW_UPGRADE).
    block_on_critical: bool = True

    # Target version is still flagged as vulnerable by OSV → BLOCK.
    # This overrides Nova's UPGRADE recommendation.
    block_on_target_vulnerable: bool = True

    # Upgrade introduces new CVEs not present in the current version → BLOCK.
    block_on_new_vulnerabilities: bool = True

    # Nova's output had parse errors / corrections → BLOCK (output integrity concern).
    block_on_parse_errors: bool = True

    # ── Review triggers ───────────────────────────────────────────────────────
    # Documented breaking changes in changelog → REQUIRE_REVIEW.
    require_review_on_breaking: bool = True

    # UNKNOWN risk level → REQUIRE_REVIEW (cannot have confidence in unknown).
    require_review_on_unknown: bool = True

    # All three evidence sources failed / missing → REQUIRE_REVIEW.
    require_review_on_missing_evidence: bool = True

    # HIGH risk level → REQUIRE_REVIEW (not auto-blocked, but human must review).
    require_review_on_high: bool = True

    # MEDIUM risk level → REQUIRE_REVIEW.
    require_review_on_medium: bool = True

    # ── Auto-merge control ────────────────────────────────────────────────────
    # Even if the gate says ALLOW_UPGRADE, auto-merge requires this to be True.
    # Must be explicitly enabled — never True by default.
    allow_auto_merge: bool = False

    def __post_init__(self) -> None:
        # Validate
        if not (0.0 <= self.min_confidence_for_upgrade <= 1.0):
            raise ValueError(
                f"min_confidence_for_upgrade must be in [0, 1]; "
                f"got {self.min_confidence_for_upgrade}"
            )
        valid_risk_levels = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
        if self.max_risk_for_auto_upgrade.upper() not in valid_risk_levels:
            raise ValueError(
                f"max_risk_for_auto_upgrade must be one of {valid_risk_levels}; "
                f"got '{self.max_risk_for_auto_upgrade}'"
            )
        self.max_risk_for_auto_upgrade = self.max_risk_for_auto_upgrade.upper()


# ── Safety Decision ────────────────────────────────────────────────────────────

@dataclass
class SafetyDecision:
    """
    Final deterministic safety decision for a dependency upgrade.

    Produced by evaluate() — this is the authoritative output.
    Phase 9+ (upgrade execution) must check decision == ALLOW_UPGRADE
    before proceeding.
    """
    decision:        str             # ALLOW_UPGRADE | REQUIRE_REVIEW | BLOCK
    reason:          str             # Human-readable primary reason
    risk_level:      str             # From RiskAssessment
    confidence:      float           # From RiskAssessment
    policy_checks:   list[str]       # Ordered log of every check performed
    requires_human:  bool            # True for REQUIRE_REVIEW and BLOCK
    auto_merge_allowed: bool         # True only when decision==ALLOW_UPGRADE and policy allows
    dependency:      str             = ""
    ecosystem:       str             = ""
    current_version: str             = ""
    target_version:  str             = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision":          self.decision,
            "reason":            self.reason,
            "risk_level":        self.risk_level,
            "confidence":        self.confidence,
            "policy_checks":     self.policy_checks,
            "requires_human":    self.requires_human,
            "auto_merge_allowed": self.auto_merge_allowed,
            "dependency":        self.dependency,
            "ecosystem":         self.ecosystem,
            "current_version":   self.current_version,
            "target_version":    self.target_version,
        }


# ── Internal helpers ───────────────────────────────────────────────────────────

def _risk_exceeds(risk_level: str, threshold: str) -> bool:
    """Return True if risk_level is strictly higher than threshold."""
    return _RISK_ORDER.get(risk_level, 0) > _RISK_ORDER.get(threshold, 0)


def _extract_security_flags(security_evidence: dict | None) -> dict[str, Any]:
    """
    Pull the security signals the gate cares about from the Phase 6 output.
    Returns a dict of flags; defaults to safe values when data is missing.
    """
    if not security_evidence or not isinstance(security_evidence, dict):
        return {
            "available":            False,
            "target_vulnerable":    False,
            "new_vulns_in_target":  False,
            "affecting_target":     0,
            "new_in_target":        0,
            "severity_levels":      [],
        }

    cnt = security_evidence.get("advisory_count") or {}
    tgt_status = (security_evidence.get("target_version_status") or "").lower()

    target_vulnerable = tgt_status in (
        "vulnerable", "introduces_issues"
    )
    new_in_target = int(cnt.get("new_in_target", 0))

    return {
        "available":           security_evidence.get("status") == "success",
        "target_vulnerable":   target_vulnerable,
        "new_vulns_in_target": new_in_target > 0,
        "affecting_target":    int(cnt.get("affecting_target", 0)),
        "new_in_target":       new_in_target,
        "severity_levels":     list(security_evidence.get("severity_summary", []) or []),
    }


def _all_evidence_missing(
    repo_evidence: dict | None,
    changelog_evidence: dict | None,
    security_evidence: dict | None,
) -> bool:
    """Return True when all three evidence sources are absent or failed."""
    def _failed(ev: dict | None) -> bool:
        if not ev or not isinstance(ev, dict):
            return True
        return ev.get("status") != "success"

    return _failed(repo_evidence) and _failed(changelog_evidence) and _failed(security_evidence)


# ── Main evaluation function ───────────────────────────────────────────────────

def evaluate(
    risk_assessment: dict,
    security_evidence: dict | None = None,
    repo_evidence: dict | None = None,
    changelog_evidence: dict | None = None,
    policy: SafetyPolicy | None = None,
) -> SafetyDecision:
    """
    Apply the deterministic safety policy to a Phase 7 risk assessment.

    This function is the sole arbiter of whether an upgrade may proceed.
    It evaluates every policy check in a defined order and stops at the
    first BLOCK decision (fail-fast). REQUIRE_REVIEW checks accumulate
    so the caller sees all reasons why review is needed.

    The function is pure: no I/O, no network, no side effects.

    Args:
        risk_assessment:  to_dict() output from Phase 7 RiskAssessment.
                          May be an empty dict; gate handles missing data safely.
        security_evidence: to_dict() output from Phase 6 check_security_advisories.
                          May be None.
        repo_evidence:    to_dict() output from Phase 4 inspect_repository.
                          Used only to detect missing evidence. May be None.
        changelog_evidence: to_dict() output from Phase 5 fetch_changelog.
                          May be None.
        policy:           SafetyPolicy instance. Defaults to conservative policy.

    Returns:
        SafetyDecision with a deterministic decision and full policy_checks log.
    """
    if policy is None:
        policy = SafetyPolicy()

    checks: list[str] = []   # ordered audit log of every check
    review_reasons: list[str] = []  # accumulated REQUIRE_REVIEW reasons

    # ── Extract fields from risk_assessment ───────────────────────────────────
    if not risk_assessment or not isinstance(risk_assessment, dict):
        checks.append("CHECK: risk_assessment is missing or not a dict → BLOCK")
        return SafetyDecision(
            decision=BLOCK,
            reason="Risk assessment input is missing or malformed.",
            risk_level="UNKNOWN",
            confidence=0.0,
            policy_checks=checks,
            requires_human=True,
            auto_merge_allowed=False,
        )

    risk_level    = str(risk_assessment.get("risk_level", "UNKNOWN")).upper().strip()
    confidence    = float(risk_assessment.get("confidence", 0.0))
    recommendation = str(risk_assessment.get("recommendation", "REVIEW")).upper().strip()
    breaking_changes = risk_assessment.get("breaking_changes") or []
    parse_warnings   = risk_assessment.get("parse_warnings") or []
    dependency       = str(risk_assessment.get("dependency", ""))
    ecosystem        = str(risk_assessment.get("ecosystem", ""))
    current_version  = str(risk_assessment.get("current_version", ""))
    target_version   = str(risk_assessment.get("target_version", ""))

    checks.append(
        f"INPUT: risk_level={risk_level}, confidence={confidence:.2f}, "
        f"recommendation={recommendation}, "
        f"breaking_changes={len(breaking_changes)}, "
        f"parse_warnings={len(parse_warnings)}"
    )

    # ── Validate risk_level ───────────────────────────────────────────────────
    if risk_level not in _RISK_ORDER:
        checks.append(f"CHECK: unrecognised risk_level '{risk_level}' → BLOCK")
        return SafetyDecision(
            decision=BLOCK,
            reason=f"Unrecognised risk_level value: '{risk_level}'.",
            risk_level=risk_level,
            confidence=confidence,
            policy_checks=checks,
            requires_human=True,
            auto_merge_allowed=False,
            dependency=dependency, ecosystem=ecosystem,
            current_version=current_version, target_version=target_version,
        )

    # ── Security evidence flags ───────────────────────────────────────────────
    sec_flags = _extract_security_flags(security_evidence)
    checks.append(
        f"SECURITY: available={sec_flags['available']}, "
        f"target_vulnerable={sec_flags['target_vulnerable']}, "
        f"new_in_target={sec_flags['new_in_target']}, "
        f"severity={sec_flags['severity_levels']}"
    )

    # ══════════════════════════════════════════════════════════════════════════
    # BLOCK CHECKS — evaluated first; first hit returns immediately
    # ══════════════════════════════════════════════════════════════════════════

    # B1: Parse errors in model output → cannot trust the assessment
    if policy.block_on_parse_errors and parse_warnings:
        checks.append(
            f"CHECK B1: model output had {len(parse_warnings)} parse warning(s) "
            f"and block_on_parse_errors=True → BLOCK"
        )
        return SafetyDecision(
            decision=BLOCK,
            reason=(
                f"Model output contained {len(parse_warnings)} parse error(s); "
                "integrity of assessment cannot be guaranteed."
            ),
            risk_level=risk_level,
            confidence=confidence,
            policy_checks=checks,
            requires_human=True,
            auto_merge_allowed=False,
            dependency=dependency, ecosystem=ecosystem,
            current_version=current_version, target_version=target_version,
        )
    checks.append(
        f"CHECK B1: parse_warnings={len(parse_warnings)}, "
        f"block_on_parse_errors={policy.block_on_parse_errors} → PASS"
    )

    # B2: Target version is still vulnerable (deterministic OSV data)
    if policy.block_on_target_vulnerable and sec_flags["target_vulnerable"]:
        checks.append(
            "CHECK B2: target_version_status indicates vulnerability and "
            "block_on_target_vulnerable=True → BLOCK"
        )
        return SafetyDecision(
            decision=BLOCK,
            reason=(
                "Security evidence indicates the target version is still vulnerable. "
                "Upgrading would not resolve the security issue. Human review required."
            ),
            risk_level=risk_level,
            confidence=confidence,
            policy_checks=checks,
            requires_human=True,
            auto_merge_allowed=False,
            dependency=dependency, ecosystem=ecosystem,
            current_version=current_version, target_version=target_version,
        )
    checks.append(
        f"CHECK B2: target_vulnerable={sec_flags['target_vulnerable']}, "
        f"block_on_target_vulnerable={policy.block_on_target_vulnerable} → PASS"
    )

    # B3: Upgrade introduces new CVEs not present in current version
    if policy.block_on_new_vulnerabilities and sec_flags["new_vulns_in_target"]:
        checks.append(
            f"CHECK B3: upgrade introduces {sec_flags['new_in_target']} new "
            f"vulnerability(ies) and block_on_new_vulnerabilities=True → BLOCK"
        )
        return SafetyDecision(
            decision=BLOCK,
            reason=(
                f"The target version introduces {sec_flags['new_in_target']} new "
                "security vulnerability(ies) not present in the current version."
            ),
            risk_level=risk_level,
            confidence=confidence,
            policy_checks=checks,
            requires_human=True,
            auto_merge_allowed=False,
            dependency=dependency, ecosystem=ecosystem,
            current_version=current_version, target_version=target_version,
        )
    checks.append(
        f"CHECK B3: new_vulns={sec_flags['new_vulns_in_target']}, "
        f"block_on_new_vulnerabilities={policy.block_on_new_vulnerabilities} → PASS"
    )

    # B4: CRITICAL risk level
    if policy.block_on_critical and risk_level == "CRITICAL":
        checks.append(
            "CHECK B4: risk_level=CRITICAL and block_on_critical=True → BLOCK"
        )
        return SafetyDecision(
            decision=BLOCK,
            reason="Risk level is CRITICAL. Upgrade blocked pending human review.",
            risk_level=risk_level,
            confidence=confidence,
            policy_checks=checks,
            requires_human=True,
            auto_merge_allowed=False,
            dependency=dependency, ecosystem=ecosystem,
            current_version=current_version, target_version=target_version,
        )
    checks.append(
        f"CHECK B4: risk_level={risk_level}, "
        f"block_on_critical={policy.block_on_critical} → PASS"
    )

    # ══════════════════════════════════════════════════════════════════════════
    # REQUIRE_REVIEW CHECKS — accumulate all reasons
    # ══════════════════════════════════════════════════════════════════════════

    # R1: UNKNOWN risk level
    if policy.require_review_on_unknown and risk_level == "UNKNOWN":
        msg = "CHECK R1: risk_level=UNKNOWN → REQUIRE_REVIEW"
        checks.append(msg)
        review_reasons.append("Risk level is UNKNOWN; assessment is inconclusive.")
    else:
        checks.append(
            f"CHECK R1: risk_level={risk_level}, "
            f"require_review_on_unknown={policy.require_review_on_unknown} → PASS"
        )

    # R2: All evidence missing
    if policy.require_review_on_missing_evidence and _all_evidence_missing(
        repo_evidence, changelog_evidence, security_evidence
    ):
        msg = "CHECK R2: all three evidence sources missing or failed → REQUIRE_REVIEW"
        checks.append(msg)
        review_reasons.append(
            "All evidence sources (repository, changelog, security) are missing "
            "or failed; cannot make an informed decision."
        )
    else:
        checks.append("CHECK R2: at least one evidence source available → PASS")

    # R3: Documented breaking changes
    if policy.require_review_on_breaking and breaking_changes:
        msg = (
            f"CHECK R3: {len(breaking_changes)} breaking change(s) documented "
            f"and require_review_on_breaking=True → REQUIRE_REVIEW"
        )
        checks.append(msg)
        review_reasons.append(
            f"{len(breaking_changes)} breaking change(s) detected; "
            "manual review of impact required."
        )
    else:
        checks.append(
            f"CHECK R3: breaking_changes={len(breaking_changes)}, "
            f"require_review_on_breaking={policy.require_review_on_breaking} → PASS"
        )

    # R4: HIGH risk level
    if policy.require_review_on_high and risk_level == "HIGH":
        msg = "CHECK R4: risk_level=HIGH → REQUIRE_REVIEW"
        checks.append(msg)
        review_reasons.append("Risk level is HIGH; human review required.")
    else:
        checks.append(
            f"CHECK R4: risk_level={risk_level}, "
            f"require_review_on_high={policy.require_review_on_high} → PASS"
        )

    # R5: MEDIUM risk level
    if policy.require_review_on_medium and risk_level == "MEDIUM":
        msg = "CHECK R5: risk_level=MEDIUM → REQUIRE_REVIEW"
        checks.append(msg)
        review_reasons.append("Risk level is MEDIUM; human review required.")
    else:
        checks.append(
            f"CHECK R5: risk_level={risk_level}, "
            f"require_review_on_medium={policy.require_review_on_medium} → PASS"
        )

    # R6: Risk level exceeds the configured max for auto-upgrade
    if _risk_exceeds(risk_level, policy.max_risk_for_auto_upgrade):
        msg = (
            f"CHECK R6: risk_level={risk_level} exceeds "
            f"max_risk_for_auto_upgrade={policy.max_risk_for_auto_upgrade} → REQUIRE_REVIEW"
        )
        checks.append(msg)
        review_reasons.append(
            f"Risk level {risk_level} exceeds the configured auto-upgrade "
            f"threshold of {policy.max_risk_for_auto_upgrade}."
        )
    else:
        checks.append(
            f"CHECK R6: risk_level={risk_level} within threshold "
            f"{policy.max_risk_for_auto_upgrade} → PASS"
        )

    # R7: Confidence below threshold
    if confidence < policy.min_confidence_for_upgrade:
        msg = (
            f"CHECK R7: confidence={confidence:.2f} < "
            f"min_confidence_for_upgrade={policy.min_confidence_for_upgrade} → REQUIRE_REVIEW"
        )
        checks.append(msg)
        review_reasons.append(
            f"Model confidence {confidence:.2f} is below the required threshold "
            f"{policy.min_confidence_for_upgrade}."
        )
    else:
        checks.append(
            f"CHECK R7: confidence={confidence:.2f} >= "
            f"{policy.min_confidence_for_upgrade} → PASS"
        )

    # R8: Model itself recommended REVIEW, BLOCK, or INSUFFICIENT_EVIDENCE
    # (advisory, but contributes to review queue if not already blocked)
    if recommendation in ("REVIEW", "BLOCK", "INSUFFICIENT_EVIDENCE"):
        msg = (
            f"CHECK R8: model recommendation={recommendation} "
            f"(not UPGRADE) → REQUIRE_REVIEW"
        )
        checks.append(msg)
        review_reasons.append(
            f"Nova 2 Lite recommended {recommendation} (not UPGRADE); "
            "advisory signal added to review queue."
        )
    else:
        checks.append(
            f"CHECK R8: model recommendation={recommendation} → PASS"
        )

    # ══════════════════════════════════════════════════════════════════════════
    # FINAL DECISION
    # ══════════════════════════════════════════════════════════════════════════

    if review_reasons:
        # At least one REQUIRE_REVIEW trigger fired
        primary_reason = review_reasons[0]
        checks.append(
            f"DECISION: {len(review_reasons)} review trigger(s) fired → REQUIRE_REVIEW"
        )
        return SafetyDecision(
            decision=REQUIRE_REVIEW,
            reason=primary_reason,
            risk_level=risk_level,
            confidence=confidence,
            policy_checks=checks,
            requires_human=True,
            auto_merge_allowed=False,
            dependency=dependency, ecosystem=ecosystem,
            current_version=current_version, target_version=target_version,
        )

    # All checks passed → ALLOW_UPGRADE
    checks.append(
        "DECISION: all policy checks passed → ALLOW_UPGRADE"
    )
    auto_merge = policy.allow_auto_merge
    checks.append(
        f"AUTO_MERGE: allow_auto_merge={auto_merge}"
    )
    return SafetyDecision(
        decision=ALLOW_UPGRADE,
        reason=(
            f"All safety checks passed. risk_level={risk_level}, "
            f"confidence={confidence:.2f}, no security issues, "
            f"no breaking changes."
        ),
        risk_level=risk_level,
        confidence=confidence,
        policy_checks=checks,
        requires_human=False,
        auto_merge_allowed=auto_merge,
        dependency=dependency, ecosystem=ecosystem,
        current_version=current_version, target_version=target_version,
    )
