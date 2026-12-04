"""
Changelog / release-note intelligence tool — Phase 5.

Retrieves real, publicly available upgrade evidence for a dependency update
from official package registry APIs and project repository sources.

Supported ecosystems and primary sources:
  python  → PyPI JSON API  (pypi.org/pypi/{pkg}/json)
  nodejs  → npm Registry API (registry.npmjs.org/{pkg})
  java    → Maven Central Search API (search.maven.org)
            + Maven repo metadata (repo1.maven.org)

HARD CONSTRAINTS — this tool is strictly read-only:
  - Never writes, deletes, or modifies local files.
  - Never installs, upgrades, or removes packages.
  - Never executes repository code.
  - Never creates commits, branches, or pull requests.
  - Never invents missing information.

Output is bounded:
  - Release notes/description capped at _MAX_DESCRIPTION_CHARS (8 KB).
  - At most _MAX_RELEASES intermediate releases are included.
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

# ── Safety limits ─────────────────────────────────────────────────────────────
_REQUEST_TIMEOUT_SECONDS: int = 15
_MAX_DESCRIPTION_CHARS: int = 8_192     # cap per-release notes
_MAX_RELEASES: int = 20                 # cap intermediate releases returned
_USER_AGENT: str = "UpgradePilot/0.5 (github.com/upgradepilot; read-only dependency analysis)"

# ── Keywords used to detect breaking changes / deprecations in text ───────────
_BREAKING_PATTERNS: list[str] = [
    r"\bbreaking\b", r"\bbreaking.change", r"\bincompatible\b",
    r"\bremoved?\b", r"\bdropped?\b", r"\bno longer\b",
    r"\bmigrat(e|ion|ing)\b", r"\bbc:\b",
]
_DEPRECATION_PATTERNS: list[str] = [
    r"\bdeprecated?\b", r"\bwill be removed\b", r"\bobsolete\b",
    r"\bphased? out\b",
]
_MIGRATION_PATTERNS: list[str] = [
    r"\bmigrat(e|ion|ing)\b", r"\bupgrade guide\b", r"\bmigration guide\b",
    r"\bporting\b", r"\bupgrade path\b",
]


# ── HTTP helper ───────────────────────────────────────────────────────────────

def _get_json(url: str) -> tuple[dict | list | None, str | None]:
    """
    Perform a read-only GET request and parse JSON.

    Returns (data, None) on success or (None, error_message) on failure.
    Never raises.
    """
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": _USER_AGENT,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=_REQUEST_TIMEOUT_SECONDS) as resp:
            raw = resp.read()
            return json.loads(raw.decode("utf-8", errors="replace")), None
    except urllib.error.HTTPError as exc:
        return None, f"HTTP {exc.code}: {exc.reason} — {url}"
    except urllib.error.URLError as exc:
        return None, f"Network error: {exc.reason} — {url}"
    except json.JSONDecodeError as exc:
        return None, f"JSON parse error: {exc} — {url}"
    except Exception as exc:  # noqa: BLE001
        return None, f"Unexpected error: {type(exc).__name__}: {exc} — {url}"


def _get_xml_text(url: str) -> tuple[str | None, str | None]:
    """Fetch plain text/XML. Returns (text, None) or (None, error)."""
    req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=_REQUEST_TIMEOUT_SECONDS) as resp:
            return resp.read().decode("utf-8", errors="replace"), None
    except Exception as exc:  # noqa: BLE001
        return None, f"{type(exc).__name__}: {exc}"


# ── Text analysis helpers ─────────────────────────────────────────────────────

def _cap(text: str) -> str:
    """Cap text to _MAX_DESCRIPTION_CHARS, appending a truncation note."""
    if len(text) > _MAX_DESCRIPTION_CHARS:
        return text[:_MAX_DESCRIPTION_CHARS] + "\n... [truncated for brevity]"
    return text


def _scan_text(text: str, patterns: list[str]) -> list[str]:
    """
    Extract unique lines from text that match any of the given regex patterns.
    Returns at most 20 matching lines.
    """
    text_lower = text.lower()
    matched: list[str] = []
    seen: set[str] = set()
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped in seen:
            continue
        low = stripped.lower()
        if any(re.search(p, low) for p in patterns):
            seen.add(stripped)
            matched.append(stripped)
            if len(matched) >= 20:
                break
    return matched


def _extract_signals(text: str) -> tuple[list[str], list[str], list[str]]:
    """
    Return (breaking_changes, deprecations, migration_notes) found in text.
    """
    breaking = _scan_text(text, _BREAKING_PATTERNS)
    deprecations = _scan_text(text, _DEPRECATION_PATTERNS)
    migration = _scan_text(text, _MIGRATION_PATTERNS)
    return breaking, deprecations, migration


def _version_tuple(v: str) -> tuple[int, ...]:
    """
    Convert a semver-like version string to a comparable tuple.
    Non-numeric parts are treated as 0 for ordering purposes.
    """
    parts = re.split(r"[.\-]", v)
    result: list[int] = []
    for p in parts:
        try:
            result.append(int(p))
        except ValueError:
            result.append(0)
    return tuple(result)


def _versions_between(
    all_versions: list[str],
    current: str,
    target: str,
) -> list[str]:
    """
    Return versions strictly after current and up to (and including) target,
    sorted ascending, capped at _MAX_RELEASES.
    """
    cur_t = _version_tuple(current)
    tgt_t = _version_tuple(target)

    filtered = [
        v for v in all_versions
        if cur_t < _version_tuple(v) <= tgt_t
    ]
    filtered.sort(key=_version_tuple)
    return filtered[:_MAX_RELEASES]


# ── PyPI fetcher ──────────────────────────────────────────────────────────────

def _fetch_pypi(
    name: str,
    current_version: str,
    target_version: str,
) -> dict[str, Any]:
    """Fetch upgrade evidence from the PyPI JSON API."""
    sources: list[str] = []
    warnings: list[str] = []
    releases: list[dict] = []
    all_breaking: list[str] = []
    all_deprecations: list[str] = []
    all_migration: list[str] = []

    # 1. Fetch project-level metadata (gives us all release versions)
    project_url = f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json"
    sources.append(project_url)
    project_data, err = _get_json(project_url)
    if err:
        return _error_result(name, "python", current_version, target_version, err, sources)

    if not isinstance(project_data, dict):
        return _error_result(name, "python", current_version, target_version,
                             "Unexpected response shape from PyPI", sources)

    info = project_data.get("info", {})
    all_release_keys: list[str] = list(project_data.get("releases", {}).keys())
    project_urls: dict[str, str] = info.get("project_urls") or {}

    # Collect changelog/release-note URLs from project_urls
    changelog_url: str | None = None
    for key, url in project_urls.items():
        if any(kw in key.lower() for kw in ("changelog", "release", "change log", "history")):
            changelog_url = url
            break

    # 2. Validate versions exist
    if all_release_keys and target_version not in all_release_keys:
        warnings.append(f"Target version '{target_version}' not found on PyPI for '{name}'.")
    if all_release_keys and current_version not in all_release_keys:
        warnings.append(f"Current version '{current_version}' not found on PyPI for '{name}'.")

    # 3. Determine which versions to fetch details for
    versions_to_fetch = _versions_between(all_release_keys, current_version, target_version)
    if not versions_to_fetch:
        # Fallback: just fetch target
        versions_to_fetch = [target_version]

    # 4. Fetch per-release metadata
    for ver in versions_to_fetch:
        ver_url = f"https://pypi.org/pypi/{urllib.parse.quote(name)}/{urllib.parse.quote(ver)}/json"
        sources.append(ver_url)
        ver_data, ver_err = _get_json(ver_url)
        if ver_err:
            warnings.append(f"Could not fetch release {ver}: {ver_err}")
            continue

        if not isinstance(ver_data, dict):
            continue

        ver_info = ver_data.get("info", {})
        description = ver_info.get("description") or ""
        description_capped = _cap(description)

        # Extract release date from urls array
        release_date: str | None = None
        for file_entry in ver_data.get("urls", []):
            ts = file_entry.get("upload_time_iso_8601") or file_entry.get("upload_time")
            if ts:
                release_date = ts[:10]  # YYYY-MM-DD
                break

        yanked = ver_info.get("yanked", False)
        yanked_reason = ver_info.get("yanked_reason") or ""

        breaking, deprecations, migration = _extract_signals(description)
        all_breaking.extend(b for b in breaking if b not in all_breaking)
        all_deprecations.extend(d for d in deprecations if d not in all_deprecations)
        all_migration.extend(m for m in migration if m not in all_migration)

        if yanked:
            warnings.append(f"Version {ver} is YANKED on PyPI. Reason: {yanked_reason or 'not specified'}")

        releases.append({
            "version": ver,
            "release_date": release_date,
            "summary": ver_info.get("summary") or "",
            "notes": description_capped if description_capped else None,
            "requires_python": ver_info.get("requires_python"),
            "yanked": yanked,
            "pypi_url": f"https://pypi.org/project/{urllib.parse.quote(name)}/{urllib.parse.quote(ver)}/",
        })

    # Collect known vulnerabilities for target version
    vulnerabilities: list[dict] = []
    tgt_url = f"https://pypi.org/pypi/{urllib.parse.quote(name)}/{urllib.parse.quote(target_version)}/json"
    tgt_data, _ = _get_json(tgt_url)
    if isinstance(tgt_data, dict):
        for vuln in tgt_data.get("vulnerabilities", []):
            vulnerabilities.append({
                "id": vuln.get("id"),
                "summary": vuln.get("summary") or vuln.get("details", "")[:200],
                "link": vuln.get("link"),
                "fixed_in": vuln.get("fixed_in", []),
            })

    if vulnerabilities:
        warnings.append(
            f"{len(vulnerabilities)} known vulnerability(ies) reported for {name} {target_version} on PyPI."
        )

    # Build source list (deduplicate)
    unique_sources = list(dict.fromkeys(sources))
    if changelog_url:
        unique_sources.append(changelog_url)

    return {
        "status": "success",
        "dependency": name,
        "ecosystem": "python",
        "current_version": current_version,
        "target_version": target_version,
        "releases": releases,
        "breaking_changes": all_breaking[:20],
        "deprecations": all_deprecations[:20],
        "migration_notes": all_migration[:20],
        "important_changes": [],
        "vulnerabilities": vulnerabilities,
        "sources": unique_sources,
        "warnings": warnings,
        "changelog_url": changelog_url,
    }


# ── npm fetcher ───────────────────────────────────────────────────────────────

def _fetch_npm(
    name: str,
    current_version: str,
    target_version: str,
) -> dict[str, Any]:
    """Fetch upgrade evidence from the npm Registry API."""
    sources: list[str] = []
    warnings: list[str] = []
    releases: list[dict] = []
    all_breaking: list[str] = []
    all_deprecations: list[str] = []
    all_migration: list[str] = []

    # npm scoped packages use %2F encoding in the URL path
    encoded_name = urllib.parse.quote(name, safe="@").replace("@", "%40")
    pkg_url = f"https://registry.npmjs.org/{encoded_name}"
    sources.append(pkg_url)

    pkg_data, err = _get_json(pkg_url)
    if err:
        return _error_result(name, "nodejs", current_version, target_version, err, sources)

    if not isinstance(pkg_data, dict):
        return _error_result(name, "nodejs", current_version, target_version,
                             "Unexpected response from npm registry", sources)

    all_versions: list[str] = list(pkg_data.get("versions", {}).keys())
    time_map: dict[str, str] = pkg_data.get("time", {})

    # Validate versions
    if all_versions and target_version not in all_versions:
        warnings.append(f"Target version '{target_version}' not found on npm for '{name}'.")
    if all_versions and current_version not in all_versions:
        warnings.append(f"Current version '{current_version}' not found on npm for '{name}'.")

    versions_to_include = _versions_between(all_versions, current_version, target_version)
    if not versions_to_include:
        versions_to_include = [target_version]

    for ver in versions_to_include:
        ver_meta = pkg_data.get("versions", {}).get(ver, {})
        description = ver_meta.get("description") or pkg_data.get("description") or ""
        release_date = time_map.get(ver, "")[:10] if time_map.get(ver) else None

        # changelog field is non-standard but some packages provide it
        changelog_text = ver_meta.get("changelog") or ""
        full_text = "\n".join(filter(None, [description, changelog_text]))
        full_text_capped = _cap(full_text)

        breaking, deprecations, migration = _extract_signals(full_text)
        all_breaking.extend(b for b in breaking if b not in all_breaking)
        all_deprecations.extend(d for d in deprecations if d not in all_deprecations)
        all_migration.extend(m for m in migration if m not in all_migration)

        deprecated = ver_meta.get("deprecated")
        if deprecated:
            warnings.append(f"Version {ver} is deprecated on npm: {deprecated}")
            if deprecated not in all_deprecations:
                all_deprecations.append(deprecated)

        repo = ver_meta.get("repository") or pkg_data.get("repository") or {}
        repo_url = repo.get("url", "") if isinstance(repo, dict) else str(repo)
        # Strip git+ prefix
        repo_url = re.sub(r"^git\+", "", repo_url)

        releases.append({
            "version": ver,
            "release_date": release_date,
            "description": description,
            "notes": full_text_capped if changelog_text else None,
            "deprecated": deprecated,
            "npm_url": f"https://www.npmjs.com/package/{name}/v/{ver}",
            "repository": repo_url or None,
        })

    # Collect changelog URL from repository field if available
    repo = pkg_data.get("repository") or {}
    repo_url = repo.get("url", "") if isinstance(repo, dict) else str(repo)
    repo_url = re.sub(r"^git\+", "", repo_url)

    # Source URLs
    unique_sources = list(dict.fromkeys(sources))
    if repo_url:
        unique_sources.append(repo_url)

    return {
        "status": "success",
        "dependency": name,
        "ecosystem": "nodejs",
        "current_version": current_version,
        "target_version": target_version,
        "releases": releases,
        "breaking_changes": all_breaking[:20],
        "deprecations": all_deprecations[:20],
        "migration_notes": all_migration[:20],
        "important_changes": [],
        "vulnerabilities": [],
        "sources": unique_sources,
        "warnings": warnings,
        "changelog_url": None,
    }


# ── Maven Central fetcher ─────────────────────────────────────────────────────

def _parse_maven_coords(name: str) -> tuple[str, str] | None:
    """
    Parse 'groupId:artifactId' from a Maven coordinate string.
    Returns (group_id, artifact_id) or None if the format is invalid.
    """
    parts = name.split(":")
    if len(parts) >= 2:
        return parts[0].strip(), parts[1].strip()
    return None


def _fetch_maven(
    name: str,
    current_version: str,
    target_version: str,
) -> dict[str, Any]:
    """
    Fetch upgrade evidence from Maven Central Search API.
    Expects name in 'groupId:artifactId' format.
    """
    sources: list[str] = []
    warnings: list[str] = []
    releases: list[dict] = []

    coords = _parse_maven_coords(name)
    if not coords:
        return _error_result(
            name, "java", current_version, target_version,
            (
                f"Invalid Maven coordinate format: '{name}'. "
                "Expected 'groupId:artifactId' (e.g. 'org.springframework:spring-core')."
            ),
            [],
        )

    group_id, artifact_id = coords
    group_path = group_id.replace(".", "/")

    # Maven Central Search API — fetch versions in range
    search_base = "https://search.maven.org/solrsearch/select"
    query = f"g:{group_id} AND a:{artifact_id}"
    search_url = (
        f"{search_base}?q={urllib.parse.quote(query)}"
        f"&core=gav&rows=50&wt=json"
    )
    sources.append(search_url)

    search_data, err = _get_json(search_url)
    if err:
        warnings.append(f"Maven Central Search API error: {err}")
        search_data = None

    # Also add repo1 metadata URL as a source reference
    metadata_url = (
        f"https://repo1.maven.org/maven2/{group_path}/{artifact_id}/maven-metadata.xml"
    )
    sources.append(metadata_url)

    all_versions: list[str] = []
    version_timestamps: dict[str, int] = {}

    if isinstance(search_data, dict):
        docs = search_data.get("response", {}).get("docs", [])
        for doc in docs:
            v = doc.get("v") or doc.get("version")
            ts = doc.get("timestamp")
            if v:
                all_versions.append(v)
                if ts:
                    version_timestamps[v] = ts

    # Validate
    if all_versions and target_version not in all_versions:
        warnings.append(
            f"Target version '{target_version}' not found in Maven Central for '{name}'. "
            "It may exist but not be indexed yet, or the coordinate may be incorrect."
        )
    if all_versions and current_version not in all_versions:
        warnings.append(f"Current version '{current_version}' not found in Maven Central for '{name}'.")

    versions_to_include = _versions_between(all_versions, current_version, target_version)
    if not versions_to_include:
        versions_to_include = [target_version] if target_version else []

    for ver in versions_to_include:
        # Build release date from timestamp (milliseconds)
        release_date: str | None = None
        ts = version_timestamps.get(ver)
        if ts:
            import datetime
            try:
                dt = datetime.datetime.fromtimestamp(ts / 1000, tz=datetime.timezone.utc)
                release_date = dt.strftime("%Y-%m-%d")
            except Exception:
                pass

        pom_url = (
            f"https://repo1.maven.org/maven2/{group_path}/{artifact_id}/"
            f"{ver}/{artifact_id}-{ver}.pom"
        )
        central_url = (
            f"https://central.sonatype.com/artifact/{group_id}/{artifact_id}/{ver}"
        )
        sources.append(central_url)

        releases.append({
            "version": ver,
            "release_date": release_date,
            "pom_url": pom_url,
            "central_url": central_url,
            "notes": None,  # Maven POM files don't carry changelog text
        })

    # Sonatype Central browse URL as additional source
    sonatype_url = f"https://central.sonatype.com/artifact/{group_id}/{artifact_id}"
    if sonatype_url not in sources:
        sources.append(sonatype_url)

    unique_sources = list(dict.fromkeys(sources))

    return {
        "status": "success",
        "dependency": name,
        "ecosystem": "java",
        "current_version": current_version,
        "target_version": target_version,
        "releases": releases,
        "breaking_changes": [],
        "deprecations": [],
        "migration_notes": [],
        "important_changes": [],
        "vulnerabilities": [],
        "sources": unique_sources,
        "warnings": warnings,
        "changelog_url": None,
        "note": (
            "Maven Central does not store changelog text. "
            "Check the project's repository or release notes page for detailed change information."
        ),
    }


# ── Error result helper ───────────────────────────────────────────────────────

def _error_result(
    name: str,
    ecosystem: str,
    current_version: str,
    target_version: str,
    error: str,
    sources: list[str],
) -> dict[str, Any]:
    return {
        "status": "error",
        "dependency": name,
        "ecosystem": ecosystem,
        "current_version": current_version,
        "target_version": target_version,
        "releases": [],
        "breaking_changes": [],
        "deprecations": [],
        "migration_notes": [],
        "important_changes": [],
        "vulnerabilities": [],
        "sources": sources,
        "warnings": [error],
        "changelog_url": None,
        "error": error,
    }


# ── Strands tool ──────────────────────────────────────────────────────────────

_VALID_ECOSYSTEMS = frozenset({"python", "nodejs", "java"})


@tool
def fetch_changelog(
    dependency_name: str,
    current_version: str,
    target_version: str,
    ecosystem: str,
) -> dict:
    """
    Fetch changelog and release-note evidence for a dependency upgrade.

    Retrieves publicly available release information from official package
    registry APIs to help assess what changed between two versions of a
    dependency. This tool is strictly read-only and never modifies files,
    installs packages, or creates commits.

    Sources used:
      python  → PyPI JSON API (pypi.org)
      nodejs  → npm Registry API (registry.npmjs.org)
      java    → Maven Central Search API (search.maven.org) +
                Sonatype Central (central.sonatype.com)

    For Java, supply dependency_name in 'groupId:artifactId' format,
    e.g. 'org.springframework:spring-core'.

    Args:
        dependency_name: Package/library name. For Java use groupId:artifactId.
        current_version: The version currently in use.
        target_version: The version to upgrade to.
        ecosystem: One of 'python', 'nodejs', or 'java'.

    Returns:
        A structured dict containing:
          status          : 'success' | 'error'
          dependency      : package name
          ecosystem       : ecosystem supplied
          current_version : as supplied
          target_version  : as supplied
          releases        : list of release dicts between current and target
          breaking_changes: lines in release notes indicating breaking changes
          deprecations    : lines indicating deprecations
          migration_notes : lines indicating migration requirements
          important_changes: additional flagged changes
          vulnerabilities : known vulnerabilities from the registry
          sources         : list of URLs consulted
          warnings        : non-fatal issues encountered
    """
    # ── Input validation ──────────────────────────────────────────────────────
    if not dependency_name or not dependency_name.strip():
        return _error_result("", ecosystem, current_version, target_version,
                             "dependency_name must not be empty.", [])

    if not current_version or not current_version.strip():
        return _error_result(dependency_name, ecosystem, current_version, target_version,
                             "current_version must not be empty.", [])

    if not target_version or not target_version.strip():
        return _error_result(dependency_name, ecosystem, current_version, target_version,
                             "target_version must not be empty.", [])

    if not ecosystem or ecosystem.strip().lower() not in _VALID_ECOSYSTEMS:
        return _error_result(
            dependency_name, ecosystem, current_version, target_version,
            f"ecosystem must be one of {sorted(_VALID_ECOSYSTEMS)}, got '{ecosystem}'.",
            [],
        )

    dep = dependency_name.strip()
    cur = current_version.strip()
    tgt = target_version.strip()
    eco = ecosystem.strip().lower()

    # ── Dispatch to ecosystem-specific fetcher ────────────────────────────────
    if eco == "python":
        return _fetch_pypi(dep, cur, tgt)
    if eco == "nodejs":
        return _fetch_npm(dep, cur, tgt)
    if eco == "java":
        return _fetch_maven(dep, cur, tgt)

    # Should never reach here after validation above
    return _error_result(dep, eco, cur, tgt, f"Unhandled ecosystem: {eco}", [])
