"""
UpgradePilot — Streamlit Dashboard (Phase 12)

Run locally:
    streamlit run app/dashboard.py

The dashboard reads the SQLite audit log and displays:
  - Pending / recent upgrades table
  - Per-run detail view with risk assessment, evidence, test results, PR info
  - Audit history

No secrets or credentials are displayed.
"""

from __future__ import annotations

import sys
from pathlib import Path

# Allow running from project root without installing the package
_SRC = Path(__file__).resolve().parent.parent / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

import streamlit as st

from upgradepilot.audit import AuditEntry, AuditLog
from upgradepilot.config import load_config

# ── Page config ────────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="UpgradePilot",
    page_icon="🚀",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Helpers ────────────────────────────────────────────────────────────────────

_RISK_COLOURS = {
    "LOW":      "🟢",
    "MEDIUM":   "🟡",
    "HIGH":     "🟠",
    "CRITICAL": "🔴",
    "UNKNOWN":  "⚪",
}
_FINAL_COLOURS = {
    "COMPLETE":        "✅",
    "FAILED":          "❌",
    "PENDING":         "⏳",
    "BLOCKED":         "🚫",
    "REVIEW_REQUIRED": "👁️",
}

def _risk_badge(risk: str) -> str:
    return f"{_RISK_COLOURS.get(risk, '⚪')} {risk}"

def _final_badge(status: str) -> str:
    return f"{_FINAL_COLOURS.get(status, '❓')} {status}"

def _confidence_bar(conf: float) -> str:
    pct = int(conf * 100)
    filled = pct // 10
    bar = "█" * filled + "░" * (10 - filled)
    return f"{bar} {pct}%"

def _load_log() -> AuditLog:
    config = load_config()
    return AuditLog(config.audit_db_path)

# ── Sidebar ────────────────────────────────────────────────────────────────────

with st.sidebar:
    st.title("🚀 UpgradePilot")
    st.caption("AI Dependency Release Engineer")
    st.divider()

    page = st.radio(
        "Navigation",
        ["📋 Dashboard", "🔍 Run Detail", "📜 Audit History"],
        index=0,
        label_visibility="collapsed",
    )
    st.divider()
    st.caption("⚠️ Credentials are never displayed here.")

# ── Load data ──────────────────────────────────────────────────────────────────

try:
    audit_log = _load_log()
    all_entries = audit_log.recent(limit=200)
    total_count = audit_log.count()
except Exception as exc:
    st.error(f"Could not open audit database: {exc}")
    st.stop()

# ── Dashboard page ─────────────────────────────────────────────────────────────

if page == "📋 Dashboard":
    st.title("UpgradePilot")
    st.subheader("AI Dependency Release Engineer")
    st.divider()

    # ── KPI row ──────────────────────────────────────────────────────────────
    col1, col2, col3, col4 = st.columns(4)
    complete = sum(1 for e in all_entries if e.final_status == "COMPLETE")
    failed   = sum(1 for e in all_entries if e.final_status == "FAILED")
    pending  = sum(1 for e in all_entries if e.final_status == "PENDING")
    blocked  = sum(1 for e in all_entries if e.final_status in ("BLOCKED", "REVIEW_REQUIRED"))

    col1.metric("Total Runs", total_count)
    col2.metric("Complete", complete, delta=None)
    col3.metric("Failed / Blocked", failed + blocked, delta=None)
    col4.metric("Pending", pending, delta=None)

    st.divider()

    # ── Upgrade runs table ────────────────────────────────────────────────────
    st.subheader("Upgrade Runs")

    if not all_entries:
        st.info(
            "No upgrade runs recorded yet.\n\n"
            "Run the UpgradePilot agent against a repository to get started."
        )
    else:
        # Build display rows
        rows = []
        for e in all_entries:
            rows.append({
                "ID":           e.id,
                "Timestamp":    e.timestamp[:19].replace("T", " ") if e.timestamp else "",
                "Dependency":   e.dependency,
                "Ecosystem":    e.ecosystem,
                "Current":      e.old_version,
                "Target":       e.target_version,
                "Risk":         _risk_badge(e.risk_level),
                "Confidence":   f"{int(e.confidence * 100)}%",
                "Gate":         e.safety_decision,
                "Action":       e.action_taken,
                "Tests":        e.test_result,
                "PR":           "🔗" if e.pr_url else "—",
                "Status":       _final_badge(e.final_status),
            })

        import pandas as pd
        df = pd.DataFrame(rows)
        st.dataframe(
            df,
            use_container_width=True,
            hide_index=True,
            column_config={
                "ID":         st.column_config.NumberColumn(width="small"),
                "Timestamp":  st.column_config.TextColumn(width="medium"),
                "Dependency": st.column_config.TextColumn(width="medium"),
                "PR":         st.column_config.TextColumn(width="small"),
            },
        )

        # Quick filter
        st.caption("Use '🔍 Run Detail' in the sidebar to inspect a specific run.")

# ── Run detail page ────────────────────────────────────────────────────────────

elif page == "🔍 Run Detail":
    st.title("Run Detail")
    st.divider()

    if not all_entries:
        st.info("No runs recorded yet.")
        st.stop()

    run_ids   = [e.id for e in all_entries]
    run_labels = [
        f"#{e.id} — {e.dependency} {e.old_version}→{e.target_version} "
        f"({e.timestamp[:10] if e.timestamp else '?'})"
        for e in all_entries
    ]
    selected_label = st.selectbox("Select run", run_labels, index=0)
    selected_id    = run_ids[run_labels.index(selected_label)]
    entry          = audit_log.get(selected_id)

    if entry is None:
        st.error("Could not load selected run.")
        st.stop()

    # ── Header ──────────────────────────────────────────────────────────────
    st.subheader(
        f"{entry.dependency}  {entry.old_version} → {entry.target_version}"
        f"  •  {entry.ecosystem}"
    )
    st.caption(f"Run #{entry.id} recorded at {entry.timestamp}")

    col_a, col_b, col_c, col_d = st.columns(4)
    col_a.metric("Risk",       _risk_badge(entry.risk_level))
    col_b.metric("Confidence", f"{int(entry.confidence * 100)}%")
    col_c.metric("Gate",       entry.safety_decision or "—")
    col_d.metric("Status",     _final_badge(entry.final_status))

    st.divider()

    # ── Section tabs ─────────────────────────────────────────────────────────
    tab1, tab2, tab3, tab4 = st.tabs(
        ["📊 Assessment", "🔒 Security & Evidence", "🧪 Tests", "🔀 PR & Audit"]
    )

    with tab1:
        st.subheader("Risk Assessment")
        st.write(f"**Risk level:** {_risk_badge(entry.risk_level)}")
        st.write(f"**Confidence:** {_confidence_bar(entry.confidence)}")
        st.write(f"**Safety Gate decision:** `{entry.safety_decision}`")
        st.write(f"**Recommendation / Action:** `{entry.action_taken}`")

        if entry.evidence_summary:
            st.subheader("Evidence Summary")
            st.code(entry.evidence_summary, language=None)

    with tab2:
        st.subheader("Security & Changelog Evidence")
        if entry.evidence_summary:
            # Parse key signals from the summary string
            for part in entry.evidence_summary.split(";"):
                p = part.strip()
                if p:
                    st.write(f"• {p}")
        else:
            st.info("No evidence summary recorded.")

    with tab3:
        st.subheader("Test Results")
        test_colour = {
            "PASSED":       "✅",
            "FAILED":       "❌",
            "INCONCLUSIVE": "⚠️",
            "NOT_RUN":      "—",
        }.get(entry.test_result, "?")
        st.metric("Validation", f"{test_colour} {entry.test_result}")

        if entry.notes:
            st.subheader("Notes / Errors")
            st.code(entry.notes, language=None)

    with tab4:
        st.subheader("GitHub Pull Request")
        if entry.pr_url:
            st.write(f"**PR status:** `{entry.pr_status}`")
            st.markdown(f"[Open PR ↗]({entry.pr_url})")
        else:
            st.info(f"No PR created — status: `{entry.pr_status}`")

        st.subheader("Repository")
        st.code(entry.repository_path or "(not recorded)", language=None)

        st.subheader("Final Status")
        st.write(_final_badge(entry.final_status))

# ── Audit history page ─────────────────────────────────────────────────────────

elif page == "📜 Audit History":
    st.title("Audit History")
    st.caption(f"Total records: {total_count}")
    st.divider()

    dep_filter = st.text_input("Filter by dependency name (leave blank for all)", "")

    if dep_filter.strip():
        entries = audit_log.for_dependency(dep_filter.strip(), limit=100)
    else:
        entries = all_entries

    if not entries:
        st.info(
            "No audit records found"
            + (f" for '{dep_filter}'" if dep_filter else "")
            + "."
        )
    else:
        for e in entries:
            with st.expander(
                f"#{e.id} | {e.dependency} {e.old_version}→{e.target_version} "
                f"| {_final_badge(e.final_status)} "
                f"| {e.timestamp[:19].replace('T',' ') if e.timestamp else ''}"
            ):
                c1, c2, c3 = st.columns(3)
                c1.write(f"**Ecosystem:** {e.ecosystem}")
                c1.write(f"**Risk:** {_risk_badge(e.risk_level)}")
                c1.write(f"**Confidence:** {int(e.confidence*100)}%")
                c2.write(f"**Gate:** `{e.safety_decision}`")
                c2.write(f"**Action:** `{e.action_taken}`")
                c2.write(f"**Tests:** `{e.test_result}`")
                c3.write(f"**PR status:** `{e.pr_status}`")
                if e.pr_url:
                    c3.markdown(f"[PR link ↗]({e.pr_url})")
                if e.evidence_summary:
                    st.code(e.evidence_summary, language=None)
                if e.notes:
                    st.warning(f"Notes: {e.notes}")
