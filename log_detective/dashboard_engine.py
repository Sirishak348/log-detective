"""
dashboard_engine.py
-------------------
Adapter between the Streamlit dashboard and the existing analysis engine.

All heavy computation is delegated to the existing modules unchanged.
This module only:
  - Accepts in-memory text from an upload widget (no file path required)
  - Builds JSON strings suitable for Streamlit download buttons
  - Extracts IPs and suspicious-activity summaries from existing results

Public API
----------
    analyse_uploaded(text: str) -> dict
    build_analysis_json(results: dict, filename: str) -> str
    build_investigation_json(report: dict, source_name: str) -> str
    extract_ips(entries: list) -> list[dict]
    get_suspicious_activity(results: dict) -> list[dict]

Nothing here modifies the original log content.  All message text passed
to callers is already truncated to 120 characters by the investigator.
"""

import json
import re
from datetime import datetime

from log_detective.analyzer import (
    parse_log_lines,
    count_by_severity,
    get_errors_and_criticals,
    find_repeated_messages,
    find_top_error,
)
from log_detective.incident_detector import detect_incidents
from log_detective.investigator import investigate
from log_detective.filters import filter_by_level, filter_by_keyword

# Reuse the same truncation width as the rest of the tool.
MAX_MSG_WIDTH = 120

# IPv4 address pattern — used only for display, never as a security decision.
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# Investigation relationship texts that indicate security events.
_SECURITY_RELATIONSHIP_TEXTS = {
    "Repeated authentication failures triggered an account or IP lockout.",
}


# ── Core analysis ─────────────────────────────────────────────────────────

def analyse_uploaded(text: str) -> dict:
    """
    Parse and analyse a log file given as a decoded string.

    Uses parse_log_lines() directly — no temp file is created and the
    original content is never modified.  Returns the same results dict
    shape produced by analyzer.analyse().

    Parameters
    ----------
    text : str — full decoded content of the uploaded file

    Returns
    -------
    dict with keys matching analyzer.analyse() output:
        empty, no_parseable, filepath, total_lines, total_entries,
        skipped, counts, error_entries, repeated, top_error,
        incidents, investigation
    """
    if not text:
        return {"empty": True, "filepath": "<uploaded>", "no_parseable": False}

    # Split preserving line endings so the line count is accurate.
    lines = text.splitlines(keepends=True)
    non_empty = [l for l in lines if l.strip()]

    if not non_empty:
        return {"empty": True, "filepath": "<uploaded>", "no_parseable": False}

    entries, skipped = parse_log_lines(lines)

    if not entries:
        return {
            "empty":        False,
            "no_parseable": True,
            "filepath":     "<uploaded>",
            "total_lines":  len(non_empty),
            "skipped":      skipped,
        }

    incidents     = detect_incidents(entries)
    investigation = investigate(entries, incidents)

    return {
        "empty":         False,
        "no_parseable":  False,
        "filepath":      "<uploaded>",
        "total_lines":   len(non_empty),
        "total_entries": len(entries),
        "skipped":       skipped,
        "counts":        count_by_severity(entries),
        "error_entries": get_errors_and_criticals(entries),
        "repeated":      find_repeated_messages(entries),
        "top_error":     find_top_error(entries),
        "incidents":     incidents,
        "investigation": investigation,
        # Keep the full entry list so the dashboard can apply filters.
        "_all_entries":  entries,
    }


def apply_filters(results: dict, levels=None, keyword: str = "") -> list:
    """
    Return the filtered entry list from an analysis results dict.

    Parameters
    ----------
    results : dict from analyse_uploaded()
    levels  : list of level strings to keep, or None / [] for all
    keyword : substring to match in message (case-insensitive), or ""

    Returns a list of entry dicts.
    """
    all_entries = results.get("_all_entries", results.get("error_entries", []))

    filtered = filter_by_level(all_entries, levels) if levels else all_entries
    filtered = filter_by_keyword(filtered, keyword) if keyword else filtered
    return filtered


# ── JSON builders (string output for download buttons) ───────────────────

def build_analysis_json(results: dict, filename: str = "") -> str:
    """
    Serialise the analysis results to a JSON string for a download button.

    Builds the same document schema as exporter.export_json() without
    requiring a file path on disk.
    """
    document = {
        "metadata": {
            "source_file": filename or results.get("filepath", "<uploaded>"),
            "exported_at": datetime.now().isoformat(timespec="seconds"),
            "tool":        "Log Detective",
        },
        "summary": {
            "total_lines":     results.get("total_lines", 0),
            "total_entries":   results.get("total_entries", 0),
            "skipped_lines":   results.get("skipped", 0),
            "severity_counts": results.get("counts", {}),
        },
        "repeated_errors": [
            {"message": msg, "count": count}
            for msg, count in results.get("repeated", [])
        ],
        "critical_issues": [
            {"timestamp": e["timestamp"], "level": e["level"],
             "message": e["message"]}
            for e in results.get("error_entries", [])
            if e["level"] == "CRITICAL"
        ],
        "all_error_entries": [
            {"timestamp": e["timestamp"], "level": e["level"],
             "message": e["message"]}
            for e in results.get("error_entries", [])
        ],
        "incidents": [
            {
                "id":          inc["id"],
                "kind":        inc["kind"],
                "severity":    inc["severity"],
                "message":     inc["message"],
                "first_seen":  inc["first_seen"],
                "last_seen":   inc["last_seen"],
                "occurrences": inc["occurrences"],
            }
            for inc in results.get("incidents", [])
        ],
    }
    return json.dumps(document, indent=2, ensure_ascii=False)


def build_investigation_json(report: dict, source_name: str = "") -> str:
    """
    Serialise the investigation report to a JSON string for a download button.

    Same schema as investigation_exporter.export_investigation_json()
    without requiring a file path.
    """
    document = {
        "metadata": {
            "source_file": source_name,
            "exported_at": datetime.now().isoformat(timespec="seconds"),
            "tool":        "Log Detective - Root Cause Investigation",
        },
        "summary": {
            "total_findings":         report.get("total_findings", 0),
            "confirmed_observations": len(report.get("confirmed_observations", [])),
            "possible_correlations":  len(report.get("possible_correlations", [])),
            "hypotheses":             len(report.get("hypotheses", [])),
        },
        "confirmed_observations": report.get("confirmed_observations", []),
        "possible_correlations":  report.get("possible_correlations",  []),
        "hypotheses":             report.get("hypotheses",             []),
        "debugging_steps":        report.get("debugging_steps",        []),
    }
    return json.dumps(document, indent=2, ensure_ascii=False)


# ── IP extraction ─────────────────────────────────────────────────────────

def extract_ips(entries: list) -> list:
    """
    Scan log entry messages for IPv4 addresses.

    Returns a list of dicts, one per unique IP found, sorted by occurrence
    count descending:
        { "ip": str, "count": int, "first_seen": str, "last_seen": str,
          "levels": list[str] }

    Only presents information already visible in the log — no inference.
    """
    from collections import defaultdict
    ip_data: dict = defaultdict(lambda: {
        "count": 0, "timestamps": [], "levels": set()
    })

    for entry in entries:
        for ip in _IP_RE.findall(entry.get("message", "")):
            ip_data[ip]["count"] += 1
            ip_data[ip]["timestamps"].append(entry["timestamp"])
            ip_data[ip]["levels"].add(entry["level"])

    result = []
    for ip, data in ip_data.items():
        ts = sorted(data["timestamps"])
        result.append({
            "ip":         ip,
            "count":      data["count"],
            "first_seen": ts[0] if ts else "",
            "last_seen":  ts[-1] if ts else "",
            "levels":     sorted(data["levels"]),
        })

    result.sort(key=lambda x: x["count"], reverse=True)
    return result


# ── Suspicious activity summary ───────────────────────────────────────────

def get_suspicious_activity(results: dict) -> list:
    """
    Extract security-relevant findings from existing analysis results.

    Sources:
      - CRITICAL entries (always high risk)
      - Investigation correlations matching known security relationship texts
      - Incidents involving authentication keywords

    Returns a list of dicts:
        { "type": str, "risk_level": str, "description": str,
          "timestamps": list[str], "ips": list[str] }

    No new analysis is performed — this only reorganises existing findings.
    """
    findings = []

    # 1. CRITICAL entries grouped by message prefix.
    from collections import defaultdict
    crit_groups: dict = defaultdict(list)
    for entry in results.get("error_entries", []):
        if entry["level"] == "CRITICAL":
            prefix = entry["message"][:40]
            crit_groups[prefix].append(entry)

    for prefix, group in crit_groups.items():
        ips = []
        for e in group:
            ips.extend(_IP_RE.findall(e.get("message", "")))
        findings.append({
            "type":        "Critical Event",
            "risk_level":  "HIGH",
            "description": _truncate(group[0]["message"]),
            "timestamps":  sorted({e["timestamp"] for e in group}),
            "ips":         sorted(set(ips)),
        })

    # 2. Security correlations from the investigation report.
    investigation = results.get("investigation", {})
    for corr in investigation.get("possible_correlations", []):
        if corr.get("finding") in _SECURITY_RELATIONSHIP_TEXTS:
            evidence = corr.get("evidence", [])
            ips = []
            for ev in evidence:
                ips.extend(_IP_RE.findall(ev.get("message", "")))
            findings.append({
                "type":        "Authentication Risk",
                "risk_level":  "MEDIUM",
                "description": corr["finding"],
                "timestamps":  [ev["timestamp"] for ev in evidence],
                "ips":         sorted(set(ips)),
            })

    # 3. Incidents whose representative message mentions auth keywords.
    _auth_kws = ["login", "auth", "credential", "password", "locked", "blocked"]
    for inc in results.get("incidents", []):
        msg_lower = inc["message"].lower()
        if any(kw in msg_lower for kw in _auth_kws):
            entries_in = inc.get("entries", [])
            ips = []
            for e in entries_in:
                ips.extend(_IP_RE.findall(e.get("message", "")))
            findings.append({
                "type":        "Repeated Auth Failure",
                "risk_level":  "MEDIUM" if inc["severity"] == "ERROR" else "HIGH",
                "description": _truncate(inc["message"]),
                "timestamps":  [inc["first_seen"], inc["last_seen"]],
                "ips":         sorted(set(ips)),
            })

    # Deduplicate by description to avoid showing the same event twice.
    seen_desc: set = set()
    unique = []
    for f in findings:
        if f["description"] not in seen_desc:
            seen_desc.add(f["description"])
            unique.append(f)

    # Sort: HIGH risk first, then MEDIUM.
    _risk_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    unique.sort(key=lambda x: _risk_order.get(x["risk_level"], 9))
    return unique


def _truncate(text: str, max_width: int = MAX_MSG_WIDTH) -> str:
    if len(text) <= max_width:
        return text
    return text[: max_width - 3] + "..."
