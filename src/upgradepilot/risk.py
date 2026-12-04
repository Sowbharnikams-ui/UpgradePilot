"""
Risk assessment module — Phase 7.

Calls Amazon Nova 2 Lite through Amazon Bedrock (boto3 converse API) to
produce a project-specific structured risk assessment for a dependency upgrade,
grounded in evidence supplied by the caller.

Evidence must come from the Phase 4–6 tools:
  - inspect_repository   → repository context
  - fetch_changelog      → release / breaking-change evidence
  - check_security_advisories → CVE / advisory evidence

HARD CONSTRAINTS enforced here and in the agent system prompt:
  - Nova cannot modify repository files.
  - Nova cannot create commits, branches, or pull requests.
  - Nova cannot approve or apply its own risk decision.
  - Nova cannot invent evidence; all factual claims must be grounded
    in the evidence provided in the prompt.
  - The deterministic safety gate (Phase 8) will act on the output;
    Nova's recommendation is advisory only.

Output is bounded:
  - reasoning_summary capped at _MAX_REASONING_CHARS.
  - breaking_changes / affected_project_areas / affected_apis / evidence /
    uncertainties lists capped at _MAX_LIST_ITEMS each.
  - Network / inference timeout: _REQUEST_TIMEOUT_SECONDS.
"""

from __future__ import annotations

import json
import re
import textwrap
from dataclasses import dataclass, field
from typing import Any

# ── Constants ──────────────────────────────────────────────────────────────────
_MAX_REASONING_CHARS: int   = 2_000
_MAX_LIST_ITEMS: int        = 20
_REQUEST_TIMEOUT_SECONDS: int = 30

_VALID_RISK_LEVELS = frozenset({"LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"})
_VALID_RECOMMENDATIONS = frozenset({"UPGRADE", "REVIEW", "BLOCK", "INSUFFICIENT_EVIDENCE"})

_USER_AGENT = "UpgradePilot/0.7 risk-assessment (read-only)"


# ── RiskAssessment dataclass ───────────────────────────────────────────────────

@dataclass
class RiskAssessment:
    """
    Structured, validated risk assessment for a dependency upgrade.

    Produced by Nova 2 Lite reasoning over supplied evidence.
    This is an advisory output only; the deterministic safety gate
    (Phase 8) takes the final action decision.
    """
    dependency:             str
    ecosystem:              str
    current_version:        str
    target_version:         str
    risk_level:             str            # LOW | MEDIUM | HIGH | CRITICAL | UNKNOWN
    confidence:             float          # 0.0 – 1.0
    recommendation:         str            # UPGRADE | REVIEW | BLOCK | INSUFFICIENT_EVIDENCE
    security_impact:        str
    breaking_changes:       list[str]      = field(default_factory=list)
    affected_project_areas: list[str]      = field(default_factory=list)
    affected_apis:          list[str]      = field(default_factory=list)
    evidence:               list[str]      = field(default_factory=list)
    reasoning_summary:      str            = ""
    uncertainties:          list[str]      = field(default_factory=list)
    model_id:               str            = ""
    parse_warnings:         list[str]      = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "dependency":             self.dependency,
            "ecosystem":              self.ecosystem,
            "current_version":        self.current_version,
            "target_version":         self.target_version,
            "risk_level":             self.risk_level,
            "confidence":             self.confidence,
            "recommendation":         self.recommendation,
            "security_impact":        self.security_impact,
            "breaking_changes":       self.breaking_changes,
            "affected_project_areas": self.affected_project_areas,
            "affected_apis":          self.affected_apis,
            "evidence":               self.evidence,
            "reasoning_summary":      self.reasoning_summary,
            "uncertainties":          self.uncertainties,
            "model_id":               self.model_id,
            "parse_warnings":         self.parse_warnings,
        }


# ── Prompt builder ─────────────────────────────────────────────────────────────

def _cap_list(items: list, n: int = _MAX_LIST_ITEMS) -> list:
    return items[:n] if isinstance(items, list) else []


def _safe_str(v: Any, maxlen: int = 500) -> str:
    s = str(v) if v is not None else ""
    return s[:maxlen]


def _format_repo_evidence(repo: dict | None) -> str:
    if not repo or repo.get("status") != "success":
        return "  Repository inspection: not available or failed."

    r = repo.get("repository", {}) or {}
    lines = [
        f"  Path: {r.get('path', 'unknown')}",
        f"  Project types: {', '.join(r.get('project_types', []) or ['unknown'])}",
    ]

    manifests = r.get("manifests", {}) or {}
    if manifests:
        lines.append(f"  Manifest files ({len(manifests)}):")
        for mpath, deps in list(manifests.items())[:5]:
            dep_names = ", ".join(deps[:8]) if deps else "(none parsed)"
            lines.append(f"    {mpath}: {dep_names}")

    return "\n".join(lines)


def _format_changelog_evidence(cl: dict | None, dep_name: str) -> str:
    if not cl or cl.get("status") != "success":
        return "  Changelog evidence: not available or failed."

    lines = [
        f"  Ecosystem: {cl.get('ecosystem', '?')}",
        f"  Versions between {cl.get('current_version')} → {cl.get('target_version')}: "
        f"{len(cl.get('releases', []))} release(s) found",
    ]

    breaking = _cap_list(cl.get("breaking_changes", []), 5)
    if breaking:
        lines.append(f"  Breaking changes ({len(breaking)}):")
        for b in breaking:
            lines.append(f"    - {b[:200]}")
    else:
        lines.append("  Breaking changes: none detected in release notes")

    deprecations = _cap_list(cl.get("deprecations", []), 5)
    if deprecations:
        lines.append(f"  Deprecations ({len(deprecations)}):")
        for d in deprecations:
            lines.append(f"    - {d[:200]}")

    migration = _cap_list(cl.get("migration_notes", []), 3)
    if migration:
        lines.append(f"  Migration notes ({len(migration)}):")
        for m in migration:
            lines.append(f"    - {m[:200]}")

    if cl.get("changelog_url"):
        lines.append(f"  Changelog URL: {cl['changelog_url']}")

    return "\n".join(lines)


def _format_security_evidence(sec: dict | None) -> str:
    if not sec or sec.get("status") != "success":
        return "  Security advisories: not available or failed."

    advisories = sec.get("advisories", []) or []
    cur_status = sec.get("current_version_status", "unknown")
    tgt_status = sec.get("target_version_status", "unknown")
    cnt = sec.get("advisory_count", {}) or {}

    lines = [
        f"  Current version status: {cur_status}",
        f"  Target version status:  {tgt_status}",
        f"  Advisories affecting current: {cnt.get('affecting_current', 0)}",
        f"  Advisories affecting target:  {cnt.get('affecting_target', 0)}",
        f"  Resolved by upgrade:         {cnt.get('resolved_by_target', 0)}",
        f"  New issues introduced:        {cnt.get('new_in_target', 0)}",
        f"  Severity levels found: {', '.join(sec.get('severity_summary', [])) or 'none'}",
    ]

    for adv in advisories[:5]:
        lines.append(
            f"  Advisory {adv.get('id', '?')}: {adv.get('severity','?')} — "
            f"{adv.get('summary','')[:150]} "
            f"[status: {adv.get('version_status','?')}]"
        )

    fixed = sec.get("fixed_versions", [])
    if fixed:
        lines.append(f"  Fixed in versions: {', '.join(fixed[:5])}")

    return "\n".join(lines)


def _build_prompt(
    dependency_name: str,
    ecosystem: str,
    current_version: str,
    target_version: str,
    repo_evidence: dict | None,
    changelog_evidence: dict | None,
    security_evidence: dict | None,
) -> str:
    """
    Build the structured prompt sent to Nova 2 Lite.

    The prompt is deterministic: every factual claim it asks Nova to make
    must be traceable to one of the three evidence blocks. Nova is explicitly
    instructed not to invent evidence.
    """
    repo_block  = _format_repo_evidence(repo_evidence)
    cl_block    = _format_changelog_evidence(changelog_evidence, dependency_name)
    sec_block   = _format_security_evidence(security_evidence)

    # Determine version distance heuristic for the prompt
    def _vt(v: str) -> list[int]:
        parts = re.split(r"[.\-]", v or "")
        result = []
        for p in parts:
            try:
                result.append(int(p))
            except ValueError:
                result.append(0)
        return result

    cur_t = _vt(current_version)
    tgt_t = _vt(target_version)
    if len(cur_t) >= 1 and len(tgt_t) >= 1 and tgt_t[0] > cur_t[0]:
        version_distance = "major version bump"
    elif len(cur_t) >= 2 and len(tgt_t) >= 2 and tgt_t[:1] == cur_t[:1] and tgt_t[1] > cur_t[1]:
        version_distance = "minor version bump"
    else:
        version_distance = "patch version bump"

    prompt = textwrap.dedent(f"""\
        You are UpgradePilot, a dependency upgrade risk assessment AI.

        You must produce a structured risk assessment for upgrading the dependency
        described below. Your assessment must be grounded ONLY in the evidence
        provided. Do NOT invent CVEs, breaking changes, or repository details
        that are not present in the evidence below.

        ## Upgrade Request
        Dependency : {dependency_name}
        Ecosystem  : {ecosystem}
        Current    : {current_version}
        Target     : {target_version}
        Distance   : {version_distance}

        ## Repository Evidence
{repo_block}

        ## Changelog / Release-Note Evidence
{cl_block}

        ## Security Advisory Evidence
{sec_block}

        ## Instructions
        Analyse the evidence above and produce a JSON object with EXACTLY these
        keys (no extra keys, no markdown fences, no prose before or after):

        {{
          "risk_level": "<LOW|MEDIUM|HIGH|CRITICAL|UNKNOWN>",
          "confidence": <0.0 to 1.0>,
          "recommendation": "<UPGRADE|REVIEW|BLOCK|INSUFFICIENT_EVIDENCE>",
          "security_impact": "<one concise sentence>",
          "breaking_changes": ["<item>", ...],
          "affected_project_areas": ["<item>", ...],
          "affected_apis": ["<item>", ...],
          "evidence": ["<traceable fact from evidence above>", ...],
          "reasoning_summary": "<max 3 sentences>",
          "uncertainties": ["<item>", ...]
        }}

        Rules:
        1. risk_level must be one of: LOW, MEDIUM, HIGH, CRITICAL, UNKNOWN.
        2. confidence must be a float between 0.0 and 1.0.
        3. recommendation must be one of: UPGRADE, REVIEW, BLOCK, INSUFFICIENT_EVIDENCE.
        4. breaking_changes: only list items with evidence; empty list if none found.
        5. affected_project_areas: derive from repository manifest files and dependency usage.
        6. evidence: cite specific facts from the evidence blocks above.
        7. If evidence is insufficient to assess risk, set risk_level=UNKNOWN and
           recommendation=INSUFFICIENT_EVIDENCE with confidence <= 0.3.
        8. Do NOT modify any file. Do NOT approve or apply any upgrade.
        9. Output ONLY the JSON object. Nothing else.
    """)
    return prompt


# ── Output parser & validator ──────────────────────────────────────────────────

def _extract_json(text: str) -> str:
    """
    Extract the first JSON object from model output text.
    Handles cases where the model wraps output in markdown fences or prose.
    """
    # Strip markdown fences
    text = re.sub(r"```(?:json)?", "", text, flags=re.IGNORECASE).strip()

    # Find the outermost {...}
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
                return text[start : i + 1]

    return text[start:]


def _validate_and_build(
    raw: dict,
    dependency: str,
    ecosystem: str,
    current_version: str,
    target_version: str,
    model_id: str,
) -> RiskAssessment:
    """
    Validate model output and produce a RiskAssessment.
    Non-fatal issues go into parse_warnings; hard violations are corrected.
    """
    warnings: list[str] = []

    # risk_level
    risk_level = str(raw.get("risk_level", "UNKNOWN")).upper().strip()
    if risk_level not in _VALID_RISK_LEVELS:
        warnings.append(f"Invalid risk_level '{risk_level}'; defaulting to UNKNOWN.")
        risk_level = "UNKNOWN"

    # confidence
    try:
        confidence = float(raw.get("confidence", 0.0))
        confidence = max(0.0, min(1.0, confidence))
    except (TypeError, ValueError):
        warnings.append("Invalid confidence value; defaulting to 0.0.")
        confidence = 0.0

    # recommendation
    recommendation = str(raw.get("recommendation", "REVIEW")).upper().strip()
    if recommendation not in _VALID_RECOMMENDATIONS:
        warnings.append(
            f"Invalid recommendation '{recommendation}'; defaulting to REVIEW."
        )
        recommendation = "REVIEW"

    # Consistency check: UNKNOWN risk → force INSUFFICIENT_EVIDENCE or REVIEW
    if risk_level == "UNKNOWN" and recommendation not in (
        "INSUFFICIENT_EVIDENCE", "REVIEW"
    ):
        warnings.append(
            "risk_level=UNKNOWN but recommendation is not REVIEW or "
            "INSUFFICIENT_EVIDENCE; correcting to REVIEW."
        )
        recommendation = "REVIEW"

    # Consistency check: CRITICAL risk → recommendation should be BLOCK or REVIEW
    if risk_level == "CRITICAL" and recommendation == "UPGRADE":
        warnings.append(
            "risk_level=CRITICAL but recommendation=UPGRADE; correcting to BLOCK."
        )
        recommendation = "BLOCK"

    def _safe_list(key: str) -> list[str]:
        val = raw.get(key, [])
        if not isinstance(val, list):
            warnings.append(f"Field '{key}' is not a list; using empty list.")
            return []
        return [str(item)[:500] for item in val[:_MAX_LIST_ITEMS]]

    reasoning = str(raw.get("reasoning_summary", ""))
    if len(reasoning) > _MAX_REASONING_CHARS:
        reasoning = reasoning[:_MAX_REASONING_CHARS] + " … [truncated]"
        warnings.append("reasoning_summary truncated to max length.")

    return RiskAssessment(
        dependency=dependency,
        ecosystem=ecosystem,
        current_version=current_version,
        target_version=target_version,
        risk_level=risk_level,
        confidence=confidence,
        recommendation=recommendation,
        security_impact=str(raw.get("security_impact", ""))[:500],
        breaking_changes=_safe_list("breaking_changes"),
        affected_project_areas=_safe_list("affected_project_areas"),
        affected_apis=_safe_list("affected_apis"),
        evidence=_safe_list("evidence"),
        reasoning_summary=reasoning,
        uncertainties=_safe_list("uncertainties"),
        model_id=model_id,
        parse_warnings=warnings,
    )


def _fallback_assessment(
    dependency: str,
    ecosystem: str,
    current_version: str,
    target_version: str,
    model_id: str,
    error: str,
) -> RiskAssessment:
    """Return a safe UNKNOWN assessment when the model call or parse fails."""
    return RiskAssessment(
        dependency=dependency,
        ecosystem=ecosystem,
        current_version=current_version,
        target_version=target_version,
        risk_level="UNKNOWN",
        confidence=0.0,
        recommendation="REVIEW",
        security_impact="Assessment unavailable; manual review required.",
        breaking_changes=[],
        affected_project_areas=[],
        affected_apis=[],
        evidence=[],
        reasoning_summary=(
            f"Risk assessment could not be completed. Error: {error[:300]}"
        ),
        uncertainties=["Model call or response parsing failed."],
        model_id=model_id,
        parse_warnings=[f"Assessment failed: {error}"],
    )


# ── Bedrock converse call ──────────────────────────────────────────────────────

def _call_nova(
    prompt: str,
    model_id: str,
    region_name: str,
) -> tuple[str, str | None]:
    """
    Call Nova 2 Lite via boto3 converse (non-streaming).

    Returns (response_text, error_string_or_None).
    Never raises.
    """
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
            messages=[
                {
                    "role": "user",
                    "content": [{"text": prompt}],
                }
            ],
            inferenceConfig={
                "maxTokens": 1024,
                "temperature": 0.1,   # low temperature for deterministic structured output
            },
        )

        # Extract text from response
        output_message = response.get("output", {}).get("message", {})
        content = output_message.get("content", [])
        text_parts = [
            block["text"]
            for block in content
            if isinstance(block, dict) and "text" in block
        ]
        return "\n".join(text_parts), None

    except Exception as exc:  # noqa: BLE001
        return "", f"{type(exc).__name__}: {exc}"


# ── Public entry point ─────────────────────────────────────────────────────────

def assess_upgrade_risk(
    dependency_name: str,
    ecosystem: str,
    current_version: str,
    target_version: str,
    repo_evidence: dict | None,
    changelog_evidence: dict | None,
    security_evidence: dict | None,
    model_id: str,
    region_name: str,
) -> RiskAssessment:
    """
    Produce a project-specific risk assessment for a dependency upgrade.

    Builds a structured prompt from supplied evidence, calls Nova 2 Lite
    via Amazon Bedrock, parses and validates the JSON response, and returns
    a RiskAssessment dataclass.

    This function is read-only. It never modifies files, installs packages,
    creates commits, or approves upgrades. The returned assessment is advisory;
    the deterministic safety gate (Phase 8) takes the final action decision.

    Args:
        dependency_name:    Package name (Java: groupId:artifactId).
        ecosystem:          'python' | 'nodejs' | 'java'.
        current_version:    Version currently in use.
        target_version:     Candidate upgrade version.
        repo_evidence:      Output of inspect_repository() or None.
        changelog_evidence: Output of fetch_changelog() or None.
        security_evidence:  Output of check_security_advisories() or None.
        model_id:           Bedrock model ID (e.g. us.amazon.nova-2-lite-v1:0).
        region_name:        AWS region string.

    Returns:
        RiskAssessment dataclass with validated, bounded fields.
        On model/parse failure, returns a safe UNKNOWN assessment.
    """
    # ── Input validation ───────────────────────────────────────────────────────
    for name, val in [
        ("dependency_name", dependency_name),
        ("current_version",  current_version),
        ("target_version",   target_version),
        ("ecosystem",        ecosystem),
    ]:
        if not val or not str(val).strip():
            return _fallback_assessment(
                dependency_name or "", ecosystem or "",
                current_version or "", target_version or "",
                model_id or "",
                f"Required parameter '{name}' is empty.",
            )

    # ── Build prompt ───────────────────────────────────────────────────────────
    prompt = _build_prompt(
        dependency_name, ecosystem, current_version, target_version,
        repo_evidence, changelog_evidence, security_evidence,
    )

    # ── Call Nova 2 Lite ───────────────────────────────────────────────────────
    raw_text, call_error = _call_nova(prompt, model_id, region_name)

    if call_error:
        return _fallback_assessment(
            dependency_name, ecosystem, current_version, target_version,
            model_id, call_error,
        )

    if not raw_text or not raw_text.strip():
        return _fallback_assessment(
            dependency_name, ecosystem, current_version, target_version,
            model_id, "Model returned an empty response.",
        )

    # ── Parse JSON ─────────────────────────────────────────────────────────────
    json_str = _extract_json(raw_text)
    try:
        parsed = json.loads(json_str)
    except json.JSONDecodeError as exc:
        return _fallback_assessment(
            dependency_name, ecosystem, current_version, target_version,
            model_id,
            f"JSON parse error: {exc}. Raw response (first 300): {raw_text[:300]}",
        )

    if not isinstance(parsed, dict):
        return _fallback_assessment(
            dependency_name, ecosystem, current_version, target_version,
            model_id, "Model returned non-object JSON.",
        )

    # ── Validate and return ────────────────────────────────────────────────────
    return _validate_and_build(
        parsed, dependency_name, ecosystem,
        current_version, target_version, model_id,
    )
