"""
dashboard.py
------------
Log Detective — Streamlit Web Dashboard

Run from the project root:
    streamlit run dashboard.py

The dashboard reuses all existing analysis modules unchanged.
The original uploaded file is never modified or written to disk.
Sensitive data in log messages is never exposed beyond what the log
already contains; all message text is truncated to 120 characters in
JSON exports.
"""

import json
import traceback

import streamlit as st
import plotly.express as px
import plotly.graph_objects as go
import pandas as pd

from log_detective.dashboard_engine import (
    analyse_uploaded,
    apply_filters,
    build_analysis_json,
    build_investigation_json,
    extract_ips,
    get_suspicious_activity,
)

# ── Page configuration ────────────────────────────────────────────────────

st.set_page_config(
    page_title="Log Detective",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Severity colour map ───────────────────────────────────────────────────

LEVEL_COLORS = {
    "INFO":     "#4A90D9",
    "WARNING":  "#F5A623",
    "ERROR":    "#D0021B",
    "CRITICAL": "#7B1FA2",
}

LEVEL_BG = {
    "INFO":     "#E8F4FD",
    "WARNING":  "#FEF9E7",
    "ERROR":    "#FDEDEE",
    "CRITICAL": "#F3E5F5",
}

RISK_COLORS = {
    "HIGH":   "🔴",
    "MEDIUM": "🟡",
    "LOW":    "🟢",
}

# File size thresholds
_WARN_SIZE_BYTES  = 10 * 1024 * 1024   # 10 MB — show a warning
_MAX_SIZE_BYTES   = 100 * 1024 * 1024  # 100 MB — refuse to analyse


# ── Helpers ───────────────────────────────────────────────────────────────

def _level_badge(level: str) -> str:
    """Return an HTML-safe coloured badge for a severity level."""
    bg  = LEVEL_BG.get(level, "#F5F5F5")
    fg  = LEVEL_COLORS.get(level, "#333333")
    return (
        f'<span style="background:{bg}; color:{fg}; '
        f'border:1px solid {fg}; border-radius:4px; '
        f'padding:1px 6px; font-size:0.8em; font-weight:600;">'
        f'{level}</span>'
    )


# ── Custom CSS ────────────────────────────────────────────────────────────

st.markdown("""
<style>
/* Tighten metric cards */
[data-testid="metric-container"] {
    background: #FAFAFA;
    border: 1px solid #E0E0E0;
    border-radius: 8px;
    padding: 12px 16px;
}
/* Make expander headers slightly bolder */
.streamlit-expanderHeader {
    font-weight: 600;
}
/* File summary box */
.summary-box {
    background: #F8F9FA;
    border-left: 4px solid #4A90D9;
    padding: 12px 16px;
    border-radius: 4px;
    margin-bottom: 8px;
}
</style>
""", unsafe_allow_html=True)


# ── Sidebar ───────────────────────────────────────────────────────────────

with st.sidebar:
    st.title("🔍 Log Detective")
    st.caption("Intelligent log analysis dashboard")

    st.divider()
    uploaded_file = st.file_uploader(
        "Upload a log file",
        type=["log", "txt"],
        help=(
            "Accepts .log and .txt files in the standard format:\n"
            "YYYY-MM-DD HH:MM:SS LEVEL Message\n\n"
            f"Maximum recommended size: {_WARN_SIZE_BYTES // (1024*1024)} MB"
        ),
        key="file_uploader",
    )

    st.divider()
    st.subheader("🔎 Filters")

    def _clear_filters() -> None:
        """Callback: resets filter widgets before the next script run."""
        st.session_state["level_filter"] = []
        st.session_state["keyword_filter"] = ""

    level_filter = st.multiselect(
        "Severity levels",
        options=["INFO", "WARNING", "ERROR", "CRITICAL"],
        default=[],
        help="Leave empty to show all levels.",
        key="level_filter",
    )

    keyword_filter = st.text_input(
        "Keyword",
        value="",
        placeholder="e.g. timeout, database …",
        help="Case-insensitive substring match against message text.",
        key="keyword_filter",
    )

    # Show the Clear Filters button only when at least one filter is active.
    # The on_click callback runs before the next re-render, so it safely
    # writes to session_state before the widgets above are instantiated again.
    if level_filter or keyword_filter.strip():
        st.button(
            "✖ Clear filters",
            on_click=_clear_filters,
            use_container_width=True,
        )

    st.divider()
    st.caption("Log Detective · CLI also available\n`python main.py --help`")


# ── Analysis gate ─────────────────────────────────────────────────────────

if uploaded_file is None:
    st.markdown("## 🔍 Log Detective")
    st.info(
        "Upload a log file using the sidebar to begin analysis.\n\n"
        "**Supported format:** `YYYY-MM-DD HH:MM:SS LEVEL Message`\n\n"
        "**Supported levels:** `INFO` · `WARNING` · `ERROR` · `CRITICAL`\n\n"
        "**Supported file types:** `.log` · `.txt`"
    )
    st.markdown(
        "**What this tool analyses:**\n"
        "- Severity distribution and entry counts\n"
        "- Repeated error messages and their frequency\n"
        "- Automatic incident detection (error spikes and consecutive failures)\n"
        "- Root cause investigation with confirmed observations, correlations and hypotheses\n"
        "- Suspicious activity patterns (authentication failures, account lockouts)\n"
        "- IP address occurrences\n"
        "- Downloadable JSON reports"
    )
    st.stop()

# ── File size guard ───────────────────────────────────────────────────────

file_size = len(uploaded_file.getvalue())
filename  = uploaded_file.name

if file_size > _MAX_SIZE_BYTES:
    st.error(
        f"**{filename}** is {file_size / (1024*1024):.1f} MB, which exceeds the "
        f"{_MAX_SIZE_BYTES // (1024*1024)} MB limit. "
        "Please analyse a smaller log extract."
    )
    st.stop()

if file_size > _WARN_SIZE_BYTES:
    st.warning(
        f"**{filename}** is {file_size / (1024*1024):.1f} MB. "
        "Analysis may take a moment for large files."
    )


# ── Run analysis (cached by content) ─────────────────────────────────────

@st.cache_data(show_spinner="Analysing log file…")
def _run_analysis(raw_bytes: bytes) -> dict:
    """
    Parse and analyse the uploaded file content.
    Returns the results dict from analyse_uploaded(), or an error dict
    if something unexpected goes wrong.
    """
    try:
        text = raw_bytes.decode("utf-8-sig", errors="replace")
        return analyse_uploaded(text)
    except MemoryError:
        return {"_error": "The file is too large to hold in memory. Use a smaller extract."}
    except Exception as exc:  # noqa: BLE001
        return {"_error": f"Unexpected analysis error: {exc}"}


results = _run_analysis(uploaded_file.getvalue())

# ── Handle unexpected errors ──────────────────────────────────────────────

if "_error" in results:
    st.error(f"Analysis failed: {results['_error']}")
    st.stop()

# ── Handle empty / malformed files ────────────────────────────────────────

if results.get("empty"):
    st.warning(
        f"**{filename}** appears to be empty or contains only blank lines. "
        "Nothing to analyse."
    )
    st.stop()

if results.get("no_parseable"):
    st.error(
        f"**{filename}** contains {results.get('total_lines', 0)} line(s) but none "
        "matched the expected log format.\n\n"
        "**Expected format:** `YYYY-MM-DD HH:MM:SS LEVEL Message`  \n"
        "**Supported levels:** `INFO` · `WARNING` · `ERROR` · `CRITICAL`\n\n"
        "Make sure your log file uses this exact format on every line."
    )
    st.stop()

# ── Apply active filters ──────────────────────────────────────────────────

filtered_entries = apply_filters(
    results,
    levels=level_filter or None,
    keyword=keyword_filter.strip(),
)

# ── File info banner ──────────────────────────────────────────────────────

size_label = (
    f"{file_size / (1024*1024):.2f} MB"
    if file_size >= 1024 * 1024
    else f"{file_size / 1024:.1f} KB"
)
skipped = results.get("skipped", 0)
skip_note = f" · {skipped} malformed line(s) skipped" if skipped else ""
st.caption(
    f"📄 **{filename}** · {size_label} · "
    f"{results['total_lines']} lines · {results['total_entries']} valid entries"
    + skip_note
)

# ── Tab layout ────────────────────────────────────────────────────────────

tab_overview, tab_errors, tab_suspicious, tab_investigation, tab_export = st.tabs([
    "📊 Overview",
    "🔥 Error Analysis",
    "⚠️ Suspicious Activity",
    "🔎 Incidents & Investigation",
    "💾 Export",
])


# ═════════════════════════════════════════════════════════════════════════
# TAB 1 — OVERVIEW
# ═════════════════════════════════════════════════════════════════════════

with tab_overview:
    st.header("Dashboard Overview")

    counts = results["counts"]
    total  = results["total_entries"]

    # Metric cards
    col1, col2, col3, col4, col5 = st.columns(5)
    col1.metric("Total Entries",  total)
    col2.metric("INFO",           counts.get("INFO",     0))
    col3.metric("WARNING",        counts.get("WARNING",  0))
    col4.metric("ERROR",          counts.get("ERROR",    0))
    col5.metric("CRITICAL",       counts.get("CRITICAL", 0))

    st.divider()

    chart_col, summary_col = st.columns([2, 1])

    with chart_col:
        # Pie chart — severity distribution
        pie_data = {k: v for k, v in counts.items() if v > 0}
        if pie_data:
            fig_pie = px.pie(
                names=list(pie_data.keys()),
                values=list(pie_data.values()),
                color=list(pie_data.keys()),
                color_discrete_map=LEVEL_COLORS,
                title="Severity Distribution",
            )
            fig_pie.update_traces(textposition="inside", textinfo="percent+label")
            fig_pie.update_layout(margin=dict(t=40, b=0, l=0, r=0))
            st.plotly_chart(fig_pie, use_container_width=True)

        # Bar chart — absolute counts per level
        bar_df = pd.DataFrame({
            "Level": list(counts.keys()),
            "Count": list(counts.values()),
        })
        fig_bar = px.bar(
            bar_df,
            x="Level",
            y="Count",
            color="Level",
            color_discrete_map=LEVEL_COLORS,
            title="Entries per Severity Level",
            text="Count",
        )
        fig_bar.update_traces(textposition="outside")
        fig_bar.update_layout(showlegend=False, margin=dict(t=40, b=0))
        st.plotly_chart(fig_bar, use_container_width=True)

        # Timeline chart — entries over time (sampled for large files)
        all_entries = results.get("_all_entries", [])
        if all_entries:
            st.subheader("Entry Timeline")
            df_time = pd.DataFrame([
                {"Timestamp": e["timestamp"], "Level": e["level"]}
                for e in all_entries
            ])
            # Group by minute + level for a readable chart
            df_time["Minute"] = df_time["Timestamp"].str[:16]  # YYYY-MM-DD HH:MM
            df_grouped = (
                df_time.groupby(["Minute", "Level"])
                .size()
                .reset_index(name="Count")
            )
            if not df_grouped.empty:
                # Order levels for consistent stacking
                level_order = ["INFO", "WARNING", "ERROR", "CRITICAL"]
                df_grouped["Level"] = pd.Categorical(
                    df_grouped["Level"],
                    categories=[l for l in level_order if l in df_grouped["Level"].unique()],
                    ordered=True,
                )
                df_grouped = df_grouped.sort_values(["Minute", "Level"])
                fig_time = px.bar(
                    df_grouped,
                    x="Minute",
                    y="Count",
                    color="Level",
                    color_discrete_map=LEVEL_COLORS,
                    title="Log Activity per Minute",
                    barmode="stack",
                )
                fig_time.update_layout(
                    xaxis_title="Time",
                    yaxis_title="Entries",
                    legend_title="Level",
                    margin=dict(t=40, b=0),
                )
                fig_time.update_xaxes(tickangle=45)
                st.plotly_chart(fig_time, use_container_width=True)

    with summary_col:
        st.subheader("File Summary")
        st.markdown(
            f'<div class="summary-box">'
            f"<b>File:</b> {filename}<br>"
            f"<b>Size:</b> {size_label}<br>"
            f"<b>Lines parsed:</b> {results['total_lines']}<br>"
            f"<b>Valid entries:</b> {total}<br>"
            + (f"<b>Skipped (malformed):</b> {skipped}<br>" if skipped else "")
            + "</div>",
            unsafe_allow_html=True,
        )

        top_msg, top_count = results.get("top_error", (None, 0))
        if top_msg:
            st.divider()
            st.subheader("🔁 Most Frequent Error")
            st.error(f"**Occurred {top_count}×**\n\n{top_msg}")

        inc_count = len(results.get("incidents", []))
        if inc_count:
            st.divider()
            st.subheader("🚨 Incidents Detected")
            st.warning(
                f"**{inc_count} incident{'s' if inc_count != 1 else ''}** detected.  \n"
                "See the **Incidents & Investigation** tab for details."
            )

        suspicious = get_suspicious_activity(results)
        if suspicious:
            st.divider()
            st.subheader("⚠️ Suspicious Activity")
            high = sum(1 for s in suspicious if s["risk_level"] == "HIGH")
            med  = sum(1 for s in suspicious if s["risk_level"] == "MEDIUM")
            parts = []
            if high:
                parts.append(f"{high} HIGH")
            if med:
                parts.append(f"{med} MEDIUM")
            st.warning(
                f"{len(suspicious)} pattern(s) found ({', '.join(parts)}).  \n"
                "See the **Suspicious Activity** tab."
            )


# ═════════════════════════════════════════════════════════════════════════
# TAB 2 — ERROR ANALYSIS
# ═════════════════════════════════════════════════════════════════════════

with tab_errors:
    st.header("Error Analysis")

    # Active filter banner
    active_parts = []
    if level_filter:
        active_parts.append(f"levels: {', '.join(level_filter)}")
    if keyword_filter.strip():
        active_parts.append(f"keyword: '{keyword_filter.strip()}'")
    if active_parts:
        st.info(f"Filters active — {' | '.join(active_parts)}")

    # ── Main entry table (filtered) ───────────────────────────────
    st.subheader(f"Matching Entries ({len(filtered_entries)})")
    if not filtered_entries:
        if level_filter or keyword_filter.strip():
            st.info("No entries match the current filters. Try adjusting or clearing them.")
        else:
            st.info("No entries found.")
    else:
        df_entries = pd.DataFrame([
            {
                "Timestamp": e["timestamp"],
                "Level":     e["level"],
                "Message":   e["message"],
            }
            for e in filtered_entries
        ])
        st.dataframe(
            df_entries,
            use_container_width=True,
            hide_index=True,
            column_config={
                "Timestamp": st.column_config.TextColumn(width="medium"),
                "Level":     st.column_config.TextColumn(width="small"),
                "Message":   st.column_config.TextColumn(width="large"),
            },
        )

    st.divider()

    # ── Repeated errors ───────────────────────────────────────────
    repeated = results.get("repeated", [])
    st.subheader("Repeated Error Messages")
    if not repeated:
        st.info("No repeated error messages found.")
    else:
        df_rep = pd.DataFrame([
            {"Occurrences": count, "Message": msg}
            for msg, count in repeated
        ])
        # Frequency bar chart
        fig_rep = px.bar(
            df_rep.head(15),  # cap at 15 to avoid cramped chart
            x="Occurrences",
            y="Message",
            orientation="h",
            title=f"Top Repeated Errors ({min(len(df_rep), 15)} shown)",
            color="Occurrences",
            color_continuous_scale="Reds",
        )
        fig_rep.update_layout(
            yaxis={"categoryorder": "total ascending"},
            margin=dict(t=40, b=0, l=0, r=0),
            coloraxis_showscale=False,
        )
        st.plotly_chart(fig_rep, use_container_width=True)

        st.dataframe(
            df_rep,
            use_container_width=True,
            hide_index=True,
            column_config={
                "Occurrences": st.column_config.NumberColumn(width="small"),
                "Message":     st.column_config.TextColumn(width="large"),
            },
        )

    st.divider()

    # ── Critical events (always from full results, filters noted) ─
    crit_entries = [
        e for e in results.get("error_entries", [])
        if e["level"] == "CRITICAL"
    ]
    st.subheader(f"CRITICAL Events ({len(crit_entries)})")
    if active_parts:
        st.caption(
            "Critical events are always shown from the full log, "
            "regardless of active filters."
        )
    if not crit_entries:
        st.success("✅ No CRITICAL events found in this log file.")
    else:
        for e in crit_entries:
            st.error(f"**{e['timestamp']}**  ·  {e['message']}")


# ═════════════════════════════════════════════════════════════════════════
# TAB 3 — SUSPICIOUS ACTIVITY
# ═════════════════════════════════════════════════════════════════════════

with tab_suspicious:
    st.header("Suspicious Activity")

    suspicious = get_suspicious_activity(results)

    if not suspicious:
        st.info(
            "No suspicious activity patterns detected in this log file.\n\n"
            "This tab surfaces CRITICAL events, repeated authentication failures, "
            "and account lockout events identified by the investigation engine."
        )
    else:
        high_count = sum(1 for s in suspicious if s["risk_level"] == "HIGH")
        med_count  = sum(1 for s in suspicious if s["risk_level"] == "MEDIUM")
        low_count  = sum(1 for s in suspicious if s["risk_level"] == "LOW")

        m1, m2, m3 = st.columns(3)
        m1.metric("🔴 HIGH",   high_count)
        m2.metric("🟡 MEDIUM", med_count)
        m3.metric("🟢 LOW",    low_count)

        st.caption(
            "Risk levels reflect the severity of observed events, "
            "not a confirmed threat assessment."
        )
        st.divider()

        for item in suspicious:
            risk_icon = RISK_COLORS.get(item["risk_level"], "⚪")
            desc_short = (
                item["description"][:70] + "…"
                if len(item["description"]) > 70
                else item["description"]
            )
            with st.expander(
                f"{risk_icon} [{item['risk_level']}]  {item['type']}  —  {desc_short}",
                expanded=(item["risk_level"] == "HIGH"),
            ):
                st.markdown(f"**Description:** {item['description']}")
                if item["timestamps"]:
                    ts_sorted = sorted(set(item["timestamps"]))[:5]
                    st.markdown(f"**Timestamps:** {', '.join(ts_sorted)}")
                if item["ips"]:
                    ip_badges = "  ·  ".join(f"`{ip}`" for ip in item["ips"])
                    st.markdown(f"**IP addresses observed:** {ip_badges}")

    # ── IP address table ──────────────────────────────────────────
    st.divider()
    all_entries_for_ip = results.get("_all_entries", results.get("error_entries", []))
    ip_data = extract_ips(all_entries_for_ip)
    st.subheader(f"IP Addresses in Log ({len(ip_data)} unique)")
    if not ip_data:
        st.info("No IP addresses found in log entries.")
    else:
        df_ips = pd.DataFrame([
            {
                "IP Address":  r["ip"],
                "Occurrences": r["count"],
                "First Seen":  r["first_seen"],
                "Last Seen":   r["last_seen"],
                "Levels":      ", ".join(r["levels"]),
            }
            for r in ip_data
        ])
        st.dataframe(
            df_ips,
            use_container_width=True,
            hide_index=True,
            column_config={
                "IP Address":  st.column_config.TextColumn(width="medium"),
                "Occurrences": st.column_config.NumberColumn(width="small"),
                "First Seen":  st.column_config.TextColumn(width="medium"),
                "Last Seen":   st.column_config.TextColumn(width="medium"),
                "Levels":      st.column_config.TextColumn(width="medium"),
            },
        )


# ═════════════════════════════════════════════════════════════════════════
# TAB 4 — INCIDENTS & INVESTIGATION
# ═════════════════════════════════════════════════════════════════════════

with tab_investigation:
    st.header("Incidents & Investigation")

    # ── Incidents ────────────────────────────────────────────────
    incidents = results.get("incidents", [])
    st.subheader(f"Detected Incidents ({len(incidents)})")

    if not incidents:
        st.info(
            "No incidents detected.  \n"
            "Incidents require at least 3 errors within 60 seconds (spike) "
            "or the same error message recurring at least twice within 90 seconds "
            "(consecutive failures)."
        )
    else:
        for inc in incidents:
            kind_label = "Error Spike" if inc["kind"] == "spike" else "Consecutive Failures"
            sev_icon   = "🔴" if inc["severity"] == "CRITICAL" else "🟠"
            header = (
                f"{sev_icon}  Incident #{inc['id']} — {kind_label} "
                f"| Severity: {inc['severity']} | {inc['occurrences']} occurrence(s)"
            )
            with st.expander(header, expanded=False):
                col_a, col_b = st.columns(2)
                col_a.markdown(f"**First seen:** {inc['first_seen']}")
                col_a.markdown(f"**Last seen:**  {inc['last_seen']}")
                col_b.markdown(f"**Severity:**   {inc['severity']}")
                col_b.markdown(f"**Occurrences:** {inc['occurrences']}")
                st.markdown(f"**Representative message:**  \n{inc['message']}")
                if inc.get("entries"):
                    df_inc = pd.DataFrame([
                        {
                            "Timestamp": e["timestamp"],
                            "Level":     e["level"],
                            "Message":   e["message"],
                        }
                        for e in inc["entries"]
                    ])
                    st.dataframe(df_inc, use_container_width=True, hide_index=True)

    st.divider()

    # ── Root cause investigation ──────────────────────────────────
    investigation  = results.get("investigation", {})
    total_findings = investigation.get("total_findings", 0)

    st.subheader("Root Cause Investigation")

    if total_findings == 0:
        st.info(
            "No investigation findings.  \n"
            "The log contains no actionable error patterns. "
            "Upload a log file with ERROR or CRITICAL entries to generate an investigation."
        )
    else:
        n_obs = len(investigation.get("confirmed_observations", []))
        n_cor = len(investigation.get("possible_correlations",  []))
        n_hyp = len(investigation.get("hypotheses",             []))
        st.caption(
            f"**{n_obs}** confirmed observation(s)  ·  "
            f"**{n_cor}** possible correlation(s)  ·  "
            f"**{n_hyp}** hypothesis/es"
        )

        # Confirmed observations
        obs_list = investigation.get("confirmed_observations", [])
        if obs_list:
            st.markdown("#### ✅ Confirmed Observations")
            st.caption("Facts directly observable in the log — no inference required.")
            for f in obs_list:
                label = f["finding"][:100] + ("…" if len(f["finding"]) > 100 else "")
                with st.expander(label, expanded=False):
                    for ev in f.get("evidence", []):
                        st.success(f"{ev['timestamp']}  [{ev['level']}]  {ev['message']}")

        # Possible correlations
        cor_list = investigation.get("possible_correlations", [])
        if cor_list:
            st.markdown("#### 🔗 Possible Correlations")
            st.caption(
                "Temporal or contextual relationships between events. "
                "Plausible but not confirmed."
            )
            for f in cor_list:
                label = f["finding"][:100] + ("…" if len(f["finding"]) > 100 else "")
                with st.expander(label, expanded=False):
                    for ev in f.get("evidence", []):
                        st.info(f"{ev['timestamp']}  [{ev['level']}]  {ev['message']}")

        # Hypotheses
        hyp_list = investigation.get("hypotheses", [])
        if hyp_list:
            st.markdown("#### 🔬 Hypotheses")
            st.caption(
                "Recurring patterns that *suggest* a systemic root cause. "
                "Require further investigation to confirm."
            )
            for f in hyp_list:
                label = f["finding"][:100] + ("…" if len(f["finding"]) > 100 else "")
                with st.expander(label, expanded=False):
                    st.warning(
                        "⚠️ This is a hypothesis, not a confirmed cause. "
                        "Investigate further before acting on it."
                    )
                    for ev in f.get("evidence", []):
                        st.warning(f"{ev['timestamp']}  [{ev['level']}]  {ev['message']}")

        # Debugging steps
        steps = investigation.get("debugging_steps", [])
        if steps:
            st.divider()
            st.markdown("#### 🛠️ Suggested Debugging Steps")
            for i, step in enumerate(steps, 1):
                st.markdown(f"{i}. {step}")


# ═════════════════════════════════════════════════════════════════════════
# TAB 5 — EXPORT
# ═════════════════════════════════════════════════════════════════════════

with tab_export:
    st.header("Export Reports")

    st.info(
        "Reports are generated from the in-memory analysis.  "
        "The original uploaded file is **never** modified or stored on disk.  "
        "Message content in reports is truncated to 120 characters."
    )

    col_a, col_b = st.columns(2)

    with col_a:
        st.subheader("📋 Full Analysis Report")
        st.markdown(
            "Contains severity counts, all error entries, repeated errors, "
            "incidents and metadata."
        )
        try:
            analysis_json = build_analysis_json(results, filename)
            download_name = filename.rsplit(".", 1)[0] + "_analysis.json"
            st.download_button(
                label="⬇️  Download analysis.json",
                data=analysis_json,
                file_name=download_name,
                mime="application/json",
                key="dl_analysis",
                use_container_width=True,
            )
            with st.expander("Preview JSON (metadata + summary only)"):
                preview = json.loads(analysis_json)
                st.json({
                    "metadata": preview.get("metadata"),
                    "summary":  preview.get("summary"),
                })
        except Exception as exc:  # noqa: BLE001
            st.error(f"Could not build analysis report: {exc}")

    with col_b:
        st.subheader("🔎 Investigation Report")
        st.markdown(
            "Contains confirmed observations, possible correlations, "
            "hypotheses and debugging steps."
        )
        investigation = results.get("investigation", {})
        if investigation.get("total_findings", 0) == 0:
            st.warning(
                "No investigation findings to export.  \n"
                "Upload a log file with ERROR or CRITICAL entries "
                "to generate an investigation report."
            )
        else:
            try:
                inv_json = build_investigation_json(investigation, filename)
                inv_name = filename.rsplit(".", 1)[0] + "_investigation.json"
                st.download_button(
                    label="⬇️  Download investigation.json",
                    data=inv_json,
                    file_name=inv_name,
                    mime="application/json",
                    key="dl_investigation",
                    use_container_width=True,
                )
                with st.expander("Preview JSON (metadata + summary only)"):
                    preview_inv = json.loads(inv_json)
                    st.json({
                        "metadata": preview_inv.get("metadata"),
                        "summary":  preview_inv.get("summary"),
                    })
            except Exception as exc:  # noqa: BLE001
                st.error(f"Could not build investigation report: {exc}")

    # ── Export stats summary ──────────────────────────────────────
    st.divider()
    st.subheader("What's included in each report")
    col_c, col_d = st.columns(2)
    with col_c:
        st.markdown(
            "**analysis.json**\n"
            "- File metadata (name, export time)\n"
            "- Severity counts summary\n"
            "- All error and critical entries\n"
            "- Repeated error messages\n"
            "- Detected incidents\n"
            "- Messages truncated to 120 characters"
        )
    with col_d:
        st.markdown(
            "**investigation.json**\n"
            "- Confirmed observations with evidence\n"
            "- Possible causal correlations\n"
            "- Hypotheses (require verification)\n"
            "- Suggested debugging steps\n"
            "- Messages truncated to 120 characters"
        )
