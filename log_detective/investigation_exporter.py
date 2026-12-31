"""
investigation_exporter.py
-------------------------
Serialises the root cause investigation report to a JSON file.

The exported document is intentionally compact: it contains category
counts, the full finding text and evidence for each finding, and the
debugging steps.  It never contains raw sensitive data beyond what
was already present in the log entry messages (which are truncated to
120 characters in the evidence fields by investigator.py).
"""

import json
import os
from datetime import datetime


def export_investigation_json(report, output_path, source_file=""):
    """
    Write the investigation report to output_path as JSON.

    Parameters
    ----------
    report       : dict returned by investigator.investigate()
    output_path  : str — destination path; parent dirs are created
    source_file  : str — the log file that was analysed (for metadata)

    Raises
    ------
    ValueError  if the report has no findings (nothing worth exporting)
    OSError     if the file cannot be written
    """
    if report.get("total_findings", 0) == 0:
        raise ValueError(
            "Cannot export: the investigation found no actionable patterns."
        )

    document = {
        "metadata": {
            "source_file": source_file,
            "exported_at": datetime.now().isoformat(timespec="seconds"),
            "tool":        "Log Detective - Root Cause Investigation",
        },
        "summary": {
            "total_findings":         report["total_findings"],
            "confirmed_observations": len(report.get("confirmed_observations", [])),
            "possible_correlations":  len(report.get("possible_correlations",  [])),
            "hypotheses":             len(report.get("hypotheses",             [])),
        },
        "confirmed_observations": report.get("confirmed_observations", []),
        "possible_correlations":  report.get("possible_correlations",  []),
        "hypotheses":             report.get("hypotheses",             []),
        "debugging_steps":        report.get("debugging_steps",        []),
    }

    parent = os.path.dirname(output_path)
    if parent:
        os.makedirs(parent, exist_ok=True)

    try:
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(document, f, indent=2, ensure_ascii=False)
            f.write("\n")
    except OSError as e:
        raise OSError(f"Could not write investigation export: {e}")

    return document
