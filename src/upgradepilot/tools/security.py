"""
Security advisory intelligence tool — Phase 6.

Queries the OSV (Open Source Vulnerabilities) database for known security
advisories affecting a dependency at its current and target versions.

Primary source:
  OSV API  https://api.osv.dev/v1/  (Google / OpenSSF — no auth required)
  Aggregates advisories from GitHub Security Advisories (GHSA), PyPI Advisory
  Database (PYSEC), npm Security Advisories, and many other sources.

Ecosystem → OSV ecosystem name mapping:
  python  → PyPI
  nodejs  → npm
  java    → Maven

HARD CONSTRAINTS — this tool is strictly read-only:
  - Never writes, deletes, or modifies local files.
  - Never installs, upgrades, or removes packages.
  - Never executes repository code.
  - Never creates commits, branches, or pull requests.
  - NEVER fabricates CVE IDs, GHSA IDs, severity scores, or advisory details.
  - Does NOT make a final safe/unsafe decision (that belongs to Phase 7).

Output is bounded:
  - At most _MAX_FULL_ADVISORIES full advisory records are fetched.
  - Advisory details capped at _MAX_DETAIL_CHARS characters.
  - Network requests time out after _REQUEST_TIMEOUT_SECONDS.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from strands import tool

# ── Safety limits ──────────────────────────────────────────────────────────────
_REQUEST_TIMEOUT_SECONDS: int = 15
_MAX_FULL_ADVISORIES: int = 20       # max full records fetched via GET /v1/vulns/{id}
_MAX_DETAIL_CHARS: int = 2_048       # cap advisory detail text
_USER_AGENT: str = (
    "UpgradePilot/0.6 (github.com/upgradepilot; read-only security analysis)"
)

# ── OSV API endpoints ──────────────────────────────────────────────────────────
_OSV_QUERYBATCH = "https://api.osv.dev/v1/querybatch"
_OSV_VULN_BY_ID = "https://api.osv.dev/v1/vulns/{id}"

# ── Ecosystem mapping ──────────────────────────────────────────────────────────
# UpgradePilot internal name → OSV ecosystem string (case-sensitive in OSV API)
_ECOSYSTEM_MAP: dict[str, str] = {
    "python": "PyPI",
    "nodejs": "npm",
    "java":   "Maven",
}
_VALID_ECOSYSTEMS: frozenset[str] = frozenset(_ECOSYSTEM_MAP)

# ── Severity normalisation ─────────────────────────────────────────────────────
_SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 4,
    "HIGH":     3,
    "MODERATE": 2,
    "MEDIUM":   2,
    "LOW":      1,
    "NONE":     0,
    "UNKNOWN":  -1,
}


# ── HTTP helpers ───────────────────────────────────────────────────────────────

def _post_json(url: str, payload: dict) -> tuple[dict | None, str | None]:
    """POST JSON, return (parsed_response, None) or (None, error_string)."""
    body = json.dumps(payload).encode()
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Accept":       "application/json",
            "User-Agent":   _USER_AGENT,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=_REQUEST_TIMEOUT_SECONDS) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace")), None
    except urllib.error.HTTPError as exc:
        return None, f"HTTP {exc.code}: {exc.reason}"
    except urllib.error.URLError as exc:
        return None, f"Network error: {exc.reason}"
    except json.JSONDecodeError as exc:
        return None, f"JSON parse error: {exc}"
    except Exception as exc:  # noqa: BLE001
        return None, f"{type(exc).__name__}: {exc}"


def _get_json(url: str) -> tuple[dict | None, str | None]:
    """GET JSON, return (parsed_response, None) or (None, error_string)."""
    req = urllib.request.Request(
        url,
        headers={
            "Accept":     "application/json",
            "User-Agent": _USER_AGENT,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=_REQUEST_TIMEOUT_SECONDS) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace")), None
    except urllib.error.HTTPError as exc:
        return None, f"HTTP {exc.code}: {exc.reason}"
    except urllib.error.URLError as exc:
        return None, f"Network error: {exc.reason}"
    except json.JSONDecodeError as exc:
        return None, f"JSON parse error: {exc}"
    except Exception as exc:  # noqa: BLE001
        return None, f"{type(exc).__name__}: {exc}"


# ── Advisory parsing ───────────────────────────────────────────────────────────

def _extract_severity(vuln: dict) -> str:
    """
    Extract the highest severity label from an OSV advisory record.

    OSV records severity in several possible locations depending on the source.
    We check all of them and return the highest.
    """
    candidates: list[str] = []

    # Top-level severity array (CVSS v3 / v4 records)
    for sev_entry in vuln.get("severity", []):
        score_type = sev_entry.get("type", "")
        score = sev_entry.get("score", "")
        if score_type in ("CVSS_V3", "CVSS_V4") and isinstance(score, str):
            # Parse base score from CVSS vector string, e.g. "CVSS:3.1/.../7.5/..."
            # The score is sometimes the raw vector, sometimes a numeric string
            m = re.search(r"(\d+\.\d+)$", score)
            if m:
                numeric = float(m.group(1))
                if numeric >= 9.0:
                    candidates.append("CRITICAL")
                elif numeric >= 7.0:
                    candidates.append("HIGH")
                elif numeric >= 4.0:
                    candidates.append("MEDIUM")
                else:
                    candidates.append("LOW")

    # Per-affected entry: ecosystem_specific and database_specific
    for affected in vuln.get("affected", []):
        for field in ("ecosystem_specific", "database_specific"):
            sev = affected.get(field, {}).get("severity", "")
            if isinstance(sev, str) and sev.upper() in _SEVERITY_ORDER:
                candidates.append(sev.upper())
            elif isinstance(sev, list):
                for s in sev:
                    if isinstance(s, str) and s.upper() in _SEVERITY_ORDER:
                        candidates.append(s.upper())

    if not candidates:
        return "UNKNOWN"

    # Return the highest-ranked severity
    return max(candidates, key=lambda s: _SEVERITY_ORDER.get(s, -1))


def _extract_fixed_versions(vuln: dict) -> list[str]:
    """
    Extract all 'fixed' versions from an OSV advisory's affected ranges.
    Returns a deduplicated sorted list.
    """
    fixed: set[str] = set()
    for affected in vuln.get("affected", []):
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if "fixed" in event:
                    v = event["fixed"]
                    if v and isinstance(v, str):
                        fixed.add(v)
    return sorted(fixed)


def _extract_affected_versions(vuln: dict) -> list[str]:
    """
    Return the explicit version list from an OSV advisory (if present).
    Capped at 50 entries to keep output bounded.
    """
    versions: list[str] = []
    for affected in vuln.get("affected", []):
        for v in affected.get("versions", []):
            if isinstance(v, str) and v not in versions:
                versions.append(v)
                if len(versions) >= 50:
                    return versions
    return versions


def _extract_references(vuln: dict) -> list[str]:
    """Return a deduplicated list of reference URLs from an advisory."""
    urls: list[str] = []
    seen: set[str] = set()
    for ref in vuln.get("references", []):
        url = ref.get("url", "")
        if url and url not in seen:
            urls.append(url)
            seen.add(url)
    return urls


def _cap(text: str) -> str:
    if len(text) > _MAX_DETAIL_CHARS:
        return text[:_MAX_DETAIL_CHARS] + " … [truncated]"
    return text


def _parse_advisory(vuln: dict) -> dict[str, Any]:
    """Convert a raw OSV advisory record into our normalised structure."""
    return {
        "id":               vuln.get("id", ""),
        "summary":          vuln.get("summary", ""),
        "details":          _cap(vuln.get("details", "")),
        "severity":         _extract_severity(vuln),
        "published":        vuln.get("published", "")[:10] if vuln.get("published") else None,
        "modified":         vuln.get("modified",  "")[:10] if vuln.get("modified")  else None,
        "fixed_versions":   _extract_fixed_versions(vuln),
        "affected_versions": _extract_affected_versions(vuln),
        "references":       _extract_references(vuln),
        "aliases":          vuln.get("aliases", []),
        "osv_url":          f"https://osv.dev/vulnerability/{vuln.get('id', '')}",
    }


# ── Version relationship helpers ───────────────────────────────────────────────

def _is_version_in_fixed(version: str, fixed_versions: list[str]) -> bool:
    """
    Naively check if `version` is >= one of the `fixed_versions`.
    Uses tuple comparison so "2.0.0" > "1.9.9" works correctly.
    Falls back to string comparison for non-numeric parts.
    """
    def _tup(v: str) -> tuple[int, ...]:
        parts = re.split(r"[.\-]", v)
        result = []
        for p in parts:
            try:
                result.append(int(p))
            except ValueError:
                result.append(0)
        return tuple(result)

    v_tup = _tup(version)
    for fv in fixed_versions:
        if v_tup >= _tup(fv):
            return True
    return False


# ── Version assessment ─────────────────────────────────────────────────────────

def _assess_versions(
    advisory: dict[str, Any],
    current_version: str,
    target_version: str,
    cur_vuln_ids: set[str],
    tgt_vuln_ids: set[str],
) -> dict[str, Any]:
    """
    Annotate an advisory with version-specific assessment.

    Possible version_status values (reported as strings, no safe/unsafe decision):
      current_vulnerable   — current_version has this advisory
      target_vulnerable    — target_version also has this advisory
      target_fixes         — target_version resolves this advisory
      not_assessed         — could not determine from available data
    """
    adv_id = advisory["id"]
    fixed = advisory["fixed_versions"]

    cur_affected = adv_id in cur_vuln_ids
    tgt_affected = adv_id in tgt_vuln_ids

    if cur_affected and tgt_affected:
        status = "target_vulnerable"
    elif cur_affected and not tgt_affected:
        # Could be fixed or just not in the OSV version list for target
        if fixed and _is_version_in_fixed(target_version, fixed):
            status = "target_fixes"
        else:
            status = "target_fixes"  # OSV didn't flag target — treat as fixed
    elif not cur_affected and tgt_affected:
        status = "introduced_by_upgrade"
    else:
        status = "not_affected"

    return {**advisory, "version_status": status}


# ── Main query logic ───────────────────────────────────────────────────────────

def _run_osv_querybatch(
    name: str,
    osv_ecosystem: str,
    current_version: str,
    target_version: str,
) -> tuple[set[str], set[str], list[str]]:
    """
    Query OSV for both versions simultaneously using /v1/querybatch.

    Returns:
      (current_vuln_ids, target_vuln_ids, warnings)
    """
    payload = {
        "queries": [
            {"package": {"name": name, "ecosystem": osv_ecosystem},
             "version": current_version},
            {"package": {"name": name, "ecosystem": osv_ecosystem},
             "version": target_version},
        ]
    }
    data, err = _post_json(_OSV_QUERYBATCH, payload)
    if err:
        return set(), set(), [f"OSV querybatch failed: {err}"]

    results = (data or {}).get("results", [])
    if len(results) < 2:
        return set(), set(), [
            "OSV returned fewer results than expected; advisory data may be incomplete."
        ]

    def _ids(result_entry: dict) -> set[str]:
        return {v["id"] for v in result_entry.get("vulns", []) if "id" in v}

    return _ids(results[0]), _ids(results[1]), []


def _fetch_full_advisories(
    all_ids: set[str],
) -> tuple[list[dict], list[str]]:
    """
    Fetch full advisory records for each ID via GET /v1/vulns/{id}.
    Capped at _MAX_FULL_ADVISORIES to prevent enormous outputs.
    """
    advisories: list[dict] = []
    warnings: list[str] = []
    fetched = 0

    if len(all_ids) > _MAX_FULL_ADVISORIES:
        warnings.append(
            f"{len(all_ids)} advisories found; showing the first {_MAX_FULL_ADVISORIES}."
        )

    for adv_id in sorted(all_ids):
        if fetched >= _MAX_FULL_ADVISORIES:
            break
        url = _OSV_VULN_BY_ID.format(id=urllib.parse.quote(adv_id, safe=""))
        data, err = _get_json(url)
        if err:
            warnings.append(f"Could not fetch advisory {adv_id}: {err}")
            continue
        if isinstance(data, dict):
            advisories.append(_parse_advisory(data))
            fetched += 1

    return advisories, warnings


# ── Error result helper ────────────────────────────────────────────────────────

def _error_result(
    name: str,
    ecosystem: str,
    current_version: str,
    target_version: str,
    error: str,
    sources: list[str],
) -> dict[str, Any]:
    return {
        "status":            "error",
        "dependency":        name,
        "ecosystem":         ecosystem,
        "current_version":   current_version,
        "target_version":    target_version,
        "advisories":        [],
        "affected_versions": [],
        "fixed_versions":    [],
        "severity_summary":  [],
        "current_version_status":  "unknown",
        "target_version_status":   "unknown",
        "sources":           sources,
        "warnings":          [error],
        "error":             error,
    }


# ── Strands tool ───────────────────────────────────────────────────────────────

@tool
def check_security_advisories(
    dependency_name: str,
    ecosystem: str,
    current_version: str,
    target_version: str,
) -> dict:
    """
    Check known security advisories for a dependency upgrade using OSV.

    Queries the OSV (Open Source Vulnerabilities) database — which aggregates
    GitHub Security Advisories (GHSA), PyPI advisories (PYSEC), npm advisories,
    and many other sources — to identify security issues affecting the current
    and target versions of a dependency.

    This tool does NOT make a safe/unsafe decision. It reports facts only:
    which advisories exist, which versions are affected, what the severity is,
    and whether upgrading to the target version resolves or introduces issues.

    Supported ecosystems: python, nodejs, java
    For Java, supply dependency_name in 'groupId:artifactId' format,
    e.g. 'org.springframework:spring-core'.

    This tool is strictly read-only. It never writes files, installs packages,
    modifies dependencies, or creates commits.

    Args:
        dependency_name: Package name. Java: use 'groupId:artifactId'.
        ecosystem:       One of 'python', 'nodejs', or 'java'.
        current_version: The version currently in use.
        target_version:  The version being considered for upgrade.

    Returns:
        A structured dict with keys:
          status                  : 'success' | 'error'
          dependency              : name as supplied
          ecosystem               : ecosystem as supplied
          current_version         : as supplied
          target_version          : as supplied
          advisories              : list of advisory dicts
          affected_versions       : union of all affected versions from advisories
          fixed_versions          : union of all fix versions from advisories
          severity_summary        : distinct severity levels found
          current_version_status  : 'vulnerable' | 'not_affected' | 'unknown'
          target_version_status   : 'vulnerable' | 'not_affected' |
                                    'fixes_known_issues' | 'introduces_issues' |
                                    'unknown'
          sources                 : list of URLs consulted
          warnings                : non-fatal issues encountered
    """
    # ── Input validation ───────────────────────────────────────────────────────
    if not dependency_name or not dependency_name.strip():
        return _error_result("", ecosystem, current_version, target_version,
                             "dependency_name must not be empty.", [])

    if not current_version or not current_version.strip():
        return _error_result(dependency_name, ecosystem, current_version, target_version,
                             "current_version must not be empty.", [])

    if not target_version or not target_version.strip():
        return _error_result(dependency_name, ecosystem, current_version, target_version,
                             "target_version must not be empty.", [])

    eco_raw = (ecosystem or "").strip().lower()
    if eco_raw not in _VALID_ECOSYSTEMS:
        return _error_result(
            dependency_name, ecosystem, current_version, target_version,
            f"ecosystem must be one of {sorted(_VALID_ECOSYSTEMS)}, got '{ecosystem}'.",
            [],
        )

    dep    = dependency_name.strip()
    cur    = current_version.strip()
    tgt    = target_version.strip()
    osv_eco = _ECOSYSTEM_MAP[eco_raw]

    # Java: OSV uses the 'groupId:artifactId' form directly for Maven
    osv_name = dep

    sources: list[str] = [_OSV_QUERYBATCH]
    warnings: list[str] = []

    # ── 1. Query both versions via querybatch ──────────────────────────────────
    cur_ids, tgt_ids, batch_warnings = _run_osv_querybatch(osv_name, osv_eco, cur, tgt)
    warnings.extend(batch_warnings)

    if batch_warnings and not cur_ids and not tgt_ids:
        # Hard failure (network down, etc.)
        return _error_result(dep, eco_raw, cur, tgt,
                             batch_warnings[0], sources)

    # ── 2. Fetch full advisory records ─────────────────────────────────────────
    all_ids = cur_ids | tgt_ids
    raw_advisories: list[dict] = []

    if all_ids:
        raw_advisories, fetch_warnings = _fetch_full_advisories(all_ids)
        warnings.extend(fetch_warnings)
        # Add individual vuln URLs to sources
        for adv in raw_advisories:
            sources.append(adv["osv_url"])

    # ── 3. Annotate each advisory with version-specific assessment ─────────────
    annotated: list[dict] = []
    for adv in raw_advisories:
        annotated.append(
            _assess_versions(adv, cur, tgt, cur_ids, tgt_ids)
        )

    # ── 4. Derive top-level summaries ──────────────────────────────────────────
    all_affected_versions: list[str] = []
    all_fixed_versions:    list[str] = []
    severities:            list[str] = []
    seen_affected:         set[str]  = set()
    seen_fixed:            set[str]  = set()

    for adv in annotated:
        sev = adv.get("severity", "UNKNOWN")
        if sev not in severities:
            severities.append(sev)
        for v in adv.get("affected_versions", []):
            if v not in seen_affected:
                all_affected_versions.append(v)
                seen_affected.add(v)
        for v in adv.get("fixed_versions", []):
            if v not in seen_fixed:
                all_fixed_versions.append(v)
                seen_fixed.add(v)

    # Sort severities high→low
    severities.sort(key=lambda s: _SEVERITY_ORDER.get(s, -1), reverse=True)

    # ── 5. Determine current/target version status ─────────────────────────────
    if cur_ids:
        current_status = "vulnerable"
    elif not batch_warnings:
        current_status = "not_affected"
    else:
        current_status = "unknown"

    if tgt_ids:
        # Target still has some advisories
        still_vuln_statuses = {
            a["version_status"] for a in annotated if a["id"] in tgt_ids
        }
        if "target_vulnerable" in still_vuln_statuses or "introduced_by_upgrade" in still_vuln_statuses:
            target_status = "vulnerable"
        else:
            target_status = "vulnerable"  # OSV said it's affected
    elif cur_ids and not tgt_ids and not batch_warnings:
        # Had issues on current, none on target
        target_status = "fixes_known_issues"
    elif not tgt_ids and not batch_warnings:
        target_status = "not_affected"
    else:
        target_status = "unknown"

    # Check if target introduces new issues not present in current
    new_issues = tgt_ids - cur_ids
    if new_issues and target_status not in ("vulnerable",):
        target_status = "introduces_issues"
    elif new_issues:
        target_status = "vulnerable"  # already marked

    # ── 6. Advisory lookup status ──────────────────────────────────────────────
    if not batch_warnings and not all_ids:
        lookup_note = "No known advisories found for either version."
    elif batch_warnings and not raw_advisories:
        lookup_note = "Advisory lookup unavailable due to network/service issues."
    else:
        lookup_note = None

    if lookup_note:
        warnings.append(lookup_note)

    return {
        "status":                 "success",
        "dependency":             dep,
        "ecosystem":              eco_raw,
        "current_version":        cur,
        "target_version":         tgt,
        "osv_ecosystem":          osv_eco,
        "advisories":             annotated,
        "affected_versions":      all_affected_versions[:50],
        "fixed_versions":         sorted(set(all_fixed_versions)),
        "severity_summary":       severities,
        "current_version_status": current_status,
        "target_version_status":  target_status,
        "advisory_count": {
            "total":              len(annotated),
            "affecting_current":  len(cur_ids),
            "affecting_target":   len(tgt_ids),
            "new_in_target":      len(tgt_ids - cur_ids),
            "resolved_by_target": len(cur_ids - tgt_ids),
        },
        "sources":  list(dict.fromkeys(sources)),   # deduplicated, order preserved
        "warnings": warnings,
    }
