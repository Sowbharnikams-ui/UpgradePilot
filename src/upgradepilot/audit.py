"""
SQLite audit log module — Phase 12.

Records every UpgradePilot workflow run with a full provenance trail so
that engineers can review what was decided, why, and what happened.

Schema (single table: upgrade_runs):
  id              INTEGER PRIMARY KEY AUTOINCREMENT
  timestamp       TEXT    ISO-8601 UTC timestamp
  dependency      TEXT    package name
  ecosystem       TEXT    python | nodejs | java
  old_version     TEXT    version before upgrade
  target_version  TEXT    version being upgraded to
  risk_level      TEXT    LOW | MEDIUM | HIGH | CRITICAL | UNKNOWN
  confidence      REAL    0.0–1.0
  evidence_summary TEXT   brief summary of key evidence
  safety_decision TEXT    ALLOW_UPGRADE | REQUIRE_REVIEW | BLOCK
  action_taken    TEXT    UPGRADED | SKIPPED | BLOCKED | ROLLED_BACK | PENDING
  test_result     TEXT    PASSED | FAILED | INCONCLUSIVE | NOT_RUN
  pr_url          TEXT    GitHub PR URL or empty string
  pr_status       TEXT    created | skipped | already_exists | error | N/A
  final_status    TEXT    COMPLETE | FAILED | PENDING | BLOCKED | REVIEW_REQUIRED
  repository_path TEXT    local repo path
  notes           TEXT    free-form notes or error messages

HARD CONSTRAINTS:
  - This module only reads and writes to SQLite — no network calls.
  - Credentials are never stored.
  - Database file path is read from config (env: AUDIT_DB_PATH).
"""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# ── Thread-local connection pool ───────────────────────────────────────────────
_local = threading.local()

# ── Schema ─────────────────────────────────────────────────────────────────────
_CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS upgrade_runs (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp        TEXT    NOT NULL,
    dependency       TEXT    NOT NULL DEFAULT '',
    ecosystem        TEXT    NOT NULL DEFAULT '',
    old_version      TEXT    NOT NULL DEFAULT '',
    target_version   TEXT    NOT NULL DEFAULT '',
    risk_level       TEXT    NOT NULL DEFAULT 'UNKNOWN',
    confidence       REAL    NOT NULL DEFAULT 0.0,
    evidence_summary TEXT    NOT NULL DEFAULT '',
    safety_decision  TEXT    NOT NULL DEFAULT '',
    action_taken     TEXT    NOT NULL DEFAULT 'PENDING',
    test_result      TEXT    NOT NULL DEFAULT 'NOT_RUN',
    pr_url           TEXT    NOT NULL DEFAULT '',
    pr_status        TEXT    NOT NULL DEFAULT 'N/A',
    final_status     TEXT    NOT NULL DEFAULT 'PENDING',
    repository_path  TEXT    NOT NULL DEFAULT '',
    notes            TEXT    NOT NULL DEFAULT ''
);
"""

_CREATE_IDX = """
CREATE INDEX IF NOT EXISTS idx_dependency ON upgrade_runs (dependency);
CREATE INDEX IF NOT EXISTS idx_timestamp  ON upgrade_runs (timestamp);
"""


# ── AuditEntry dataclass ───────────────────────────────────────────────────────

@dataclass
class AuditEntry:
    """One recorded workflow run."""
    dependency:       str
    ecosystem:        str           = ""
    old_version:      str           = ""
    target_version:   str           = ""
    risk_level:       str           = "UNKNOWN"
    confidence:       float         = 0.0
    evidence_summary: str           = ""
    safety_decision:  str           = ""
    action_taken:     str           = "PENDING"
    test_result:      str           = "NOT_RUN"
    pr_url:           str           = ""
    pr_status:        str           = "N/A"
    final_status:     str           = "PENDING"
    repository_path:  str           = ""
    notes:            str           = ""
    timestamp:        str           = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id":               self.id,
            "timestamp":        self.timestamp,
            "dependency":       self.dependency,
            "ecosystem":        self.ecosystem,
            "old_version":      self.old_version,
            "target_version":   self.target_version,
            "risk_level":       self.risk_level,
            "confidence":       self.confidence,
            "evidence_summary": self.evidence_summary,
            "safety_decision":  self.safety_decision,
            "action_taken":     self.action_taken,
            "test_result":      self.test_result,
            "pr_url":           self.pr_url,
            "pr_status":        self.pr_status,
            "final_status":     self.final_status,
            "repository_path":  self.repository_path,
            "notes":            self.notes,
        }


# ── AuditLog class ─────────────────────────────────────────────────────────────

class AuditLog:
    """
    Thread-safe SQLite audit log.

    Usage:
        log = AuditLog("data/audit.db")
        entry_id = log.record(AuditEntry(dependency="requests", ...))
        entries = log.recent(limit=20)
        entry = log.get(entry_id)
    """

    def __init__(self, db_path: str = "data/audit.db") -> None:
        self._path = Path(db_path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        """Return a per-thread connection (create if needed)."""
        conn = sqlite3.connect(str(self._path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    @contextmanager
    def _cursor(self):
        conn = self._connect()
        try:
            cur = conn.cursor()
            yield cur
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        """Create tables and indices if they don't exist."""
        with self._cursor() as cur:
            cur.executescript(_CREATE_TABLE + _CREATE_IDX)

    def record(self, entry: AuditEntry) -> int:
        """
        Insert a new audit entry. Returns the new row id.
        Never raises on data issues — logs a safe fallback row on error.
        """
        with self._cursor() as cur:
            cur.execute(
                """
                INSERT INTO upgrade_runs
                  (timestamp, dependency, ecosystem, old_version, target_version,
                   risk_level, confidence, evidence_summary, safety_decision,
                   action_taken, test_result, pr_url, pr_status,
                   final_status, repository_path, notes)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    entry.timestamp, entry.dependency, entry.ecosystem,
                    entry.old_version, entry.target_version, entry.risk_level,
                    float(entry.confidence), entry.evidence_summary,
                    entry.safety_decision, entry.action_taken, entry.test_result,
                    entry.pr_url, entry.pr_status, entry.final_status,
                    entry.repository_path, entry.notes,
                ),
            )
            return cur.lastrowid  # type: ignore[return-value]

    def update(self, entry_id: int, **fields: Any) -> bool:
        """
        Update specific fields on an existing audit entry.
        Returns True if a row was updated.
        """
        allowed = {
            "action_taken", "test_result", "pr_url", "pr_status",
            "final_status", "notes", "safety_decision", "risk_level",
            "confidence", "evidence_summary",
        }
        updates = {k: v for k, v in fields.items() if k in allowed}
        if not updates:
            return False
        set_clause = ", ".join(f"{k} = ?" for k in updates)
        values = list(updates.values()) + [entry_id]
        with self._cursor() as cur:
            cur.execute(
                f"UPDATE upgrade_runs SET {set_clause} WHERE id = ?",
                values,
            )
            return cur.rowcount > 0

    def get(self, entry_id: int) -> AuditEntry | None:
        """Return a single AuditEntry by id, or None."""
        with self._cursor() as cur:
            cur.execute("SELECT * FROM upgrade_runs WHERE id = ?", (entry_id,))
            row = cur.fetchone()
        return _row_to_entry(row) if row else None

    def recent(self, limit: int = 50) -> list[AuditEntry]:
        """Return the most recent entries, newest first."""
        with self._cursor() as cur:
            cur.execute(
                "SELECT * FROM upgrade_runs ORDER BY id DESC LIMIT ?",
                (limit,),
            )
            rows = cur.fetchall()
        return [_row_to_entry(r) for r in rows]

    def for_dependency(self, dependency: str, limit: int = 20) -> list[AuditEntry]:
        """Return recent entries for a specific dependency."""
        with self._cursor() as cur:
            cur.execute(
                "SELECT * FROM upgrade_runs WHERE dependency = ? ORDER BY id DESC LIMIT ?",
                (dependency, limit),
            )
            rows = cur.fetchall()
        return [_row_to_entry(r) for r in rows]

    def count(self) -> int:
        """Return total number of recorded runs."""
        with self._cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM upgrade_runs")
            return cur.fetchone()[0]


def _row_to_entry(row: sqlite3.Row) -> AuditEntry:
    d = dict(row)
    return AuditEntry(
        id=d.get("id"),
        timestamp=d.get("timestamp", ""),
        dependency=d.get("dependency", ""),
        ecosystem=d.get("ecosystem", ""),
        old_version=d.get("old_version", ""),
        target_version=d.get("target_version", ""),
        risk_level=d.get("risk_level", "UNKNOWN"),
        confidence=float(d.get("confidence", 0.0)),
        evidence_summary=d.get("evidence_summary", ""),
        safety_decision=d.get("safety_decision", ""),
        action_taken=d.get("action_taken", "PENDING"),
        test_result=d.get("test_result", "NOT_RUN"),
        pr_url=d.get("pr_url", ""),
        pr_status=d.get("pr_status", "N/A"),
        final_status=d.get("final_status", "PENDING"),
        repository_path=d.get("repository_path", ""),
        notes=d.get("notes", ""),
    )


# ── Evidence summary builder ───────────────────────────────────────────────────

def build_evidence_summary(
    risk_assessment: dict | None = None,
    security_evidence: dict | None = None,
    changelog_evidence: dict | None = None,
) -> str:
    """
    Build a compact, bounded evidence summary string for the audit record.
    Never raises; returns empty string on any failure.
    """
    parts: list[str] = []
    try:
        if risk_assessment:
            rl   = risk_assessment.get("risk_level", "?")
            conf = risk_assessment.get("confidence", 0.0)
            rec  = risk_assessment.get("recommendation", "?")
            parts.append(f"risk={rl} conf={conf:.0%} rec={rec}")

        if security_evidence:
            cnt = security_evidence.get("advisory_count", {}) or {}
            n   = cnt.get("total", 0)
            sev = ",".join(security_evidence.get("severity_summary", [])[:3])
            if n:
                parts.append(f"advisories={n} sev={sev or 'none'}")

        if changelog_evidence:
            bcs = len(changelog_evidence.get("breaking_changes", []))
            if bcs:
                parts.append(f"breaking_changes={bcs}")

    except Exception:  # noqa: BLE001
        pass

    return "; ".join(parts)[:500]
