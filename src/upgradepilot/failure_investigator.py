"""
Failure investigation module — Phase 10.

When post-upgrade validation fails, Nova 2 Lite is given the failure
evidence and asked to investigate:
  - likely cause of the failure
  - whether it is related to the dependency upgrade
  - affected tests / files
  - confidence in its assessment
  - suggested remediation
  - whether human review is required

HARD CONSTRAINTS:
  - Nova may NOT modify any file during investigation.
  - Nova may NOT execute commands.
  - Nova may NOT approve upgrades or merges.
  - All factual claims must be grounded in the supplied evidence.
  - Output is bounded: _MAX_INVESTIGATION_CHARS.
  - On model failure the fallback is ROLLBACK with requires_human=True.
"""

from __future__ import annotations

import json
import re
import textwrap
from dataclasses import dataclass, field
from typing import Any

# ── Constants ──────────────────────────────────────────────────────────────────
_MAX_INVESTIGATION_CHARS: int = 3_000
_REQUEST_TIMEOUT_SECONDS: int = 30
_VALID_RECOMMENDATIONS    = frozenset({"CONTINUE", "REVIEW", "ROLLBACK"})


# ── InvestigationResult dataclass ─────────────────────────────────────────────

@dataclass
class InvestigationResult:
    """
    Nova 2 Lite's investigation of a post-upgrade validation failure.

    recommendation values:
      CONTINUE — failure appears unrelated to the upgrade; may continue
      REVIEW   — uncertain; human review needed before any action
      ROLLBACK — failure appears directly caused by the upgrade
    """
    recommendation:    str              # CONTINUE | REVIEW | ROLLBACK
    likely_cause:      str
    upgrade_related:   bool | None      # None = uncertain
    confidence:        float            # 0.0–1.0
    affected_tests:    list[str]        = field(default_factory=list)
    affected_files:    list[str]        = field(default_factory=list)
    suggested_actions: list[str]        = field(default_factory=list)
    requires_human:    bool             = True
    reasoning:         str              = ""
    model_id:          str              = ""
    parse_warnings:    list[str]        = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "recommendation":    self.recommendation,
            "likely_cause":      self.likely_cause,
            "upgrade_related":   self.upgrade_related,
            "confidence":        self.confidence,
            "affected_tests":    self.affected_tests,
            "affected_files":    self.affected_files,
            "suggested_actions": self.suggested_actions,
            "requires_human":    self.requires_human,
            "reasoning":         self.reasoning,
            "model_id":          self.model_id,
            "parse_warnings":    self.parse_warnings,
        }


# ── Prompt builder ─────────────────────────────────────────────────────────────

def _build_investigation_prompt(
    dependency_name: str,
    old_version: str,
    new_version: str,
    ecosystem: str,
    validation_result: dict,
) -> str:
    """Build a structured investigation prompt for Nova 2 Lite."""
    status    = validation_result.get("status", "UNKNOWN")
    eco_str   = ecosystem
    evidence  = validation_result.get("failure_evidence", [])
    summary   = validation_result.get("test_summary", {})
    cmds_run  = validation_result.get("commands_run", [])

    # Summarise commands
    cmd_lines: list[str] = []
    for cr in cmds_run[:5]:
        exit_c = cr.get("exit_code", "?")
        timed  = " [TIMED OUT]" if cr.get("timed_out") else ""
        cmd_lines.append(f"  {cr.get('command','?')}  →  exit {exit_c}{timed}")

    cmd_block = "\n".join(cmd_lines) if cmd_lines else "  (none)"

    # Test summary
    ts_parts = []
    if summary.get("total") is not None:
        ts_parts.append(f"total={summary['total']}")
    if summary.get("failed"):
        ts_parts.append(f"failed={summary['failed']}")
    if summary.get("errors"):
        ts_parts.append(f"errors={summary['errors']}")
    if summary.get("passed") is not None:
        ts_parts.append(f"passed={summary['passed']}")
    ts_str = ", ".join(ts_parts) if ts_parts else "unavailable"

    # Evidence block (capped)
    ev_lines = "\n".join(f"  {e}" for e in evidence[:20]) or "  (no evidence captured)"

    return textwrap.dedent(f"""\
        You are UpgradePilot, an AI dependency release engineer.

        A dependency upgrade was applied and post-upgrade validation FAILED.
        Investigate the failure using ONLY the evidence provided below.
        Do NOT invent file names, test names, or error messages not present
        in the evidence. Do NOT modify any file.

        ## Upgrade Context
        Dependency : {dependency_name}
        Old version: {old_version}
        New version: {new_version}
        Ecosystem  : {eco_str}
        Validation : {status}

        ## Commands Executed
{cmd_block}

        ## Test Summary
        {ts_str}

        ## Failure Evidence (captured output lines)
{ev_lines}

        ## Instructions
        Analyse the evidence and produce a JSON object with EXACTLY these keys
        (no markdown fences, no prose before or after):

        {{
          "recommendation":    "<CONTINUE|REVIEW|ROLLBACK>",
          "likely_cause":      "<one concise sentence>",
          "upgrade_related":   <true|false|null>,
          "confidence":        <0.0 to 1.0>,
          "affected_tests":    ["<test name or file>", ...],
          "affected_files":    ["<file path>", ...],
          "suggested_actions": ["<action>", ...],
          "requires_human":    <true|false>,
          "reasoning":         "<max 3 sentences>"
        }}

        Rules:
        1. recommendation must be CONTINUE, REVIEW, or ROLLBACK.
        2. ROLLBACK if failure is clearly caused by the upgrade.
        3. CONTINUE only if failure is clearly unrelated (e.g. pre-existing flaky test).
        4. REVIEW when uncertain.
        5. confidence is 0.0–1.0.
        6. upgrade_related: true/false/null (null if cannot determine).
        7. requires_human must be true for ROLLBACK and REVIEW.
        8. requires_human may be false only for CONTINUE with confidence >= 0.8.
        9. Do NOT modify any file. Output ONLY the JSON object.
        10. If evidence is insufficient, set recommendation=REVIEW, confidence<=0.3.
    """)


# ── JSON extractor ─────────────────────────────────────────────────────────────

def _extract_json(text: str) -> str:
    text = re.sub(r"```(?:json)?", "", text, flags=re.IGNORECASE).strip()
    start = text.find("{")
    if start == -1:
        return text
    depth = 0
    for i, ch in enumerate(text[start:], start):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start: i + 1]
    return text[start:]


# ── Validator ─────────────────────────────────────────────────────────────────

def _validate_investigation(
    raw: dict,
    model_id: str,
) -> InvestigationResult:
    warnings: list[str] = []

    recommendation = str(raw.get("recommendation", "REVIEW")).upper().strip()
    if recommendation not in _VALID_RECOMMENDATIONS:
        warnings.append(f"Invalid recommendation '{recommendation}'; defaulting to REVIEW.")
        recommendation = "REVIEW"

    try:
        confidence = float(raw.get("confidence", 0.0))
        confidence = max(0.0, min(1.0, confidence))
    except (TypeError, ValueError):
        warnings.append("Invalid confidence; defaulting to 0.0.")
        confidence = 0.0

    upgrade_related_raw = raw.get("upgrade_related")
    if upgrade_related_raw is None:
        upgrade_related: bool | None = None
    else:
        upgrade_related = bool(upgrade_related_raw)

    requires_human_raw = raw.get("requires_human", True)
    requires_human = bool(requires_human_raw)

    # Safety: ROLLBACK/REVIEW must always require human
    if recommendation in ("ROLLBACK", "REVIEW") and not requires_human:
        warnings.append(f"recommendation={recommendation} requires requires_human=true; correcting.")
        requires_human = True

    # Safety: CONTINUE with low confidence should require human
    if recommendation == "CONTINUE" and confidence < 0.8 and not requires_human:
        warnings.append("CONTINUE with confidence<0.8; setting requires_human=true.")
        requires_human = True

    def _safe_list(key: str, maxn: int = 10) -> list[str]:
        val = raw.get(key, [])
        if not isinstance(val, list):
            warnings.append(f"Field '{key}' not a list; using empty list.")
            return []
        return [str(x)[:300] for x in val[:maxn]]

    reasoning = str(raw.get("reasoning", ""))
    if len(reasoning) > _MAX_INVESTIGATION_CHARS:
        reasoning = reasoning[:_MAX_INVESTIGATION_CHARS] + " … [truncated]"

    return InvestigationResult(
        recommendation=recommendation,
        likely_cause=str(raw.get("likely_cause", ""))[:500],
        upgrade_related=upgrade_related,
        confidence=confidence,
        affected_tests=_safe_list("affected_tests"),
        affected_files=_safe_list("affected_files"),
        suggested_actions=_safe_list("suggested_actions"),
        requires_human=requires_human,
        reasoning=reasoning,
        model_id=model_id,
        parse_warnings=warnings,
    )


# ── Fallback result ────────────────────────────────────────────────────────────

def _fallback_investigation(model_id: str, error: str) -> InvestigationResult:
    return InvestigationResult(
        recommendation="ROLLBACK",
        likely_cause="Investigation unavailable; defaulting to safe ROLLBACK.",
        upgrade_related=None,
        confidence=0.0,
        affected_tests=[],
        affected_files=[],
        suggested_actions=["Manually review the failing tests before proceeding."],
        requires_human=True,
        reasoning=f"Investigation failed: {error[:300]}",
        model_id=model_id,
        parse_warnings=[f"Investigation error: {error}"],
    )


# ── Bedrock call ───────────────────────────────────────────────────────────────

def _call_nova(prompt: str, model_id: str, region_name: str) -> tuple[str, str | None]:
    """Call Nova 2 Lite via boto3 converse (non-streaming). Returns (text, error)."""
    try:
        import boto3
        from botocore.config import Config as BotocoreConfig

        client = boto3.client(
            "bedrock-runtime",
            region_name=region_name,
            config=BotocoreConfig(
                connect_timeout=_REQUEST_TIMEOUT_SECONDS,
                read_timeout=_REQUEST_TIMEOUT_SECONDS,
            ),
        )
        response = client.converse(
            modelId=model_id,
            messages=[{"role": "user", "content": [{"text": prompt}]}],
            inferenceConfig={"maxTokens": 1024, "temperature": 0.1},
        )
        content = response.get("output", {}).get("message", {}).get("content", [])
        text = "\n".join(b["text"] for b in content if isinstance(b, dict) and "text" in b)
        return text, None
    except Exception as exc:  # noqa: BLE001
        return "", f"{type(exc).__name__}: {exc}"


# ── Public entry point ─────────────────────────────────────────────────────────

def investigate_failure(
    dependency_name: str,
    old_version: str,
    new_version: str,
    ecosystem: str,
    validation_result: dict,
    model_id: str,
    region_name: str,
) -> InvestigationResult:
    """
    Use Nova 2 Lite to investigate a post-upgrade validation failure.

    Builds a structured prompt from the validation failure evidence,
    calls Nova, parses and validates the JSON response.

    Nova may NOT modify files or execute commands. Its output is advisory;
    the recommendation feeds into the final ValidationReport.

    Args:
        dependency_name:   Package name.
        old_version:       Version before the upgrade.
        new_version:       Version after the upgrade.
        ecosystem:         'python' | 'nodejs' | 'java'.
        validation_result: to_dict() output from ValidationResult.
        model_id:          Bedrock model ID.
        region_name:       AWS region.

    Returns:
        InvestigationResult. On model/parse failure returns safe ROLLBACK fallback.
    """
    if not dependency_name or not dependency_name.strip():
        return _fallback_investigation(model_id or "", "dependency_name is empty.")

    prompt = _build_investigation_prompt(
        dependency_name, old_version, new_version, ecosystem, validation_result
    )
    raw_text, err = _call_nova(prompt, model_id, region_name)

    if err:
        return _fallback_investigation(model_id, err)
    if not raw_text or not raw_text.strip():
        return _fallback_investigation(model_id, "Model returned empty response.")

    json_str = _extract_json(raw_text)
    try:
        parsed = json.loads(json_str)
    except json.JSONDecodeError as exc:
        return _fallback_investigation(
            model_id, f"JSON parse error: {exc}. Raw (first 300): {raw_text[:300]}"
        )
    if not isinstance(parsed, dict):
        return _fallback_investigation(model_id, "Model returned non-object JSON.")

    return _validate_investigation(parsed, model_id)
