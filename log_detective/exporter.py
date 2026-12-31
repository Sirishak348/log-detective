"""
exporter.py
-----------
Serialises analysis results to a JSON file.

The exported document contains:
  - metadata     : source file path and export timestamp
  - summary      : total log count, counts per severity level
  - filters_used : which level and keyword filters were active (if any)
  - repeated_errors : list of {message, count} for recurring errors
  - critical_issues : list of {timestamp, level, message} for every
                      CRITICAL entry in the (optionally filtered) results
  - filtered_entries: list of {timestamp, level, message} for all entries
                      that passed the active filters (equals the full entry
                      list when no filters were applied)

The function raises OSError if the output path cannot be written.
"""

import json
import os
from datetime import datetime


def export_json(results, output_path, active_levels=None, active_keyword=None):
    """
    Write a JSON analysis report to output_path.

    Parameters
    ----------
    results        : dict returned by analyzer.analyse()
    output_path    : str — destination file path; parent dirs are created
    active_levels  : list of level strings that were filtered on, or None
    active_keyword : keyword string that was filtered on, or None

    Raises
    ------
    ValueError  if results is empty or no_parseable (nothing to export)
    OSError     if the file cannot be written
    """
    if results.get("empty") or results.get("no_parseable"):
        raise ValueError(
            "Cannot export: the log file contained no parseable entries."
        )

    # Build the structured document
    document = {
        "metadata": {
            "source_file":    results["filepath"],
            "exported_at":    datetime.now().isoformat(timespec="seconds"),
            "tool":           "Log Detective",
        },
        "summary": {
            "total_lines":    results["total_lines"],
            "total_entries":  results["total_entries"],
            "skipped_lines":  results["skipped"],
            "severity_counts": results["counts"],
        },
        "filters_used": {
            "levels":   active_levels if active_levels else [],
            "keyword":  active_keyword if active_keyword else "",
        },
        "repeated_errors": [
            {"message": msg, "count": count}
            for msg, count in results.get("repeated", [])
        ],
        "critical_issues": [
            {
                "timestamp": e["timestamp"],
                "level":     e["level"],
                "message":   e["message"],
            }
            for e in results.get("error_entries", [])
            if e["level"] == "CRITICAL"
        ],
        "filtered_entries": [
            {
                "timestamp": e["timestamp"],
                "level":     e["level"],
                "message":   e["message"],
            }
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

    # Create parent directories if they don't exist
    parent = os.path.dirname(output_path)
    if parent:
        os.makedirs(parent, exist_ok=True)

    try:
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(document, f, indent=2, ensure_ascii=False)
            f.write("\n")  # trailing newline — good practice for text files
    except OSError as e:
        raise OSError(f"Could not write export file: {e}")

    return document  # return for testing convenience
