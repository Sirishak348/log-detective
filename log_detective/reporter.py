"""
reporter.py
-----------
Takes the results dict produced by analyzer.analyse() and prints
a clean, readable terminal report. No analysis logic lives here.
"""

from log_detective.investigation_reporter import print_investigation

# Maximum characters to display for a single log message.
# Messages longer than this are truncated with an ellipsis so the
# report stays within a sensible terminal width.
MAX_MSG_WIDTH = 120


def _divider(char="-", width=64):
    """Returns a horizontal divider string."""
    return char * width


def _section(title):
    """Prints a titled section header."""
    print(f"\n{_divider()}")
    print(f"  {title}")
    print(_divider())


def _truncate(text, max_width=MAX_MSG_WIDTH):
    """
    Truncates text to max_width characters. When truncated, replaces
    the last three characters with '...' so the reader knows it continues.
    """
    if len(text) <= max_width:
        return text
    return text[: max_width - 3] + "..."


def print_filter_summary(levels, keyword):
    """
    Prints a one-line banner above the report showing which filters are active.
    Called by main.py only when at least one filter is in use.
    """
    parts = []
    if levels:
        parts.append(f"level={', '.join(levels)}")
    if keyword:
        parts.append(f"keyword='{keyword}'")
    print(f"\n  Filters active: {' | '.join(parts)}")


def print_report(results):
    """
    Prints the full analysis report to the terminal.
    Handles three distinct states from the analyser:
      - empty       : file had no content at all
      - no_parseable: file had content but no lines matched the log format
      - normal      : at least one valid entry was found
    """
    print(_divider("="))
    print("  LOG DETECTIVE  -  Analysis Report")
    print(_divider("="))

    filepath = results.get("filepath", "unknown")

    # ── Empty file ────────────────────────────────────────────────
    if results.get("empty"):
        print(f"\n  File : {filepath}")
        print("\n  The log file is empty. Nothing to analyse.")
        print(f"\n{_divider('=')}\n")
        return

    # ── All-malformed file ────────────────────────────────────────
    # The file had content but none of its lines matched the expected format.
    if results.get("no_parseable"):
        print(f"\n  File         : {filepath}")
        print(f"  Content lines: {results['total_lines']}")
        print(f"  Skipped      : {results['skipped']} malformed line(s)")
        print(
            "\n  No parseable log entries found.\n"
            "  Expected format: YYYY-MM-DD HH:MM:SS LEVEL Message\n"
            "  Supported levels: INFO, WARNING, ERROR, CRITICAL"
        )
        print(f"\n{_divider('=')}\n")
        return

    # ── File summary ──────────────────────────────────────────────
    _section("File Summary")
    total_entries = results["total_entries"]
    # "entry" vs "entries" — grammatically correct singular/plural
    entry_word = "entry" if total_entries == 1 else "entries"
    print(f"  File   : {filepath}")
    print(f"  Lines  : {results['total_lines']}")
    print(f"  Parsed : {total_entries} valid {entry_word}")
    if results["skipped"] > 0:
        skip = results["skipped"]
        line_word = "line" if skip == 1 else "lines"
        print(f"  Skipped: {skip} malformed {line_word}")

    # ── Severity breakdown ────────────────────────────────────────
    _section("Severity Breakdown")
    counts = results["counts"]
    for level in ["INFO", "WARNING", "ERROR", "CRITICAL"]:
        count = counts[level]
        bar = _make_bar(count, total_entries)
        print(f"  {level:<10} {count:>4}  {bar}")

    # ── Matching entries (all levels when unfiltered; filtered subset otherwise)
    error_entries = results["error_entries"]
    _section(f"Matching Entries  ({len(error_entries)} total)")

    if not error_entries:
        print("  None found.")
    else:
        for entry in error_entries:
            # Fixed-width label: "[CRITICAL]" = 10 chars, "[ERROR]   " = 10 chars
            label = f"[{entry['level']}]"
            msg = _truncate(entry["message"])
            print(f"  {label:<10}  {entry['timestamp']}  {msg}")

    # ── Repeated error messages ───────────────────────────────────
    repeated = results["repeated"]
    _section("Repeated Error Messages")

    if not repeated:
        print("  No repeated error messages detected.")
    else:
        for msg, count in repeated:
            print(f"  x{count:<4}  {_truncate(msg)}")

    # ── Most frequent error ───────────────────────────────────────
    top_message, top_count = results["top_error"]
    _section("Most Frequent Error")

    if top_message is None:
        print("  No repeated errors found.")
    else:
        print(f"  Occurred {top_count} time(s):")
        print(f"  >> {_truncate(top_message)}")

    # ── Incidents ─────────────────────────────────────────────────
    print_incidents(results.get("incidents", []))

    # ── Root Cause Investigation ───────────────────────────────────
    print_investigation(results.get("investigation", {
        "confirmed_observations": [],
        "possible_correlations":  [],
        "hypotheses":             [],
        "debugging_steps":        [],
        "total_findings":         0,
    }))

    # ── Footer ────────────────────────────────────────────────────
    print(f"\n{_divider('=')}\n")


def print_incidents(incidents):
    """
    Print the Detected Incidents section.

    Each incident is displayed as a numbered block showing its kind,
    severity, time range, occurrence count, and representative message.
    Clearly separated from ordinary error listings by its own header style.
    Called by print_report(); also importable for testing.
    """
    _section("Detected Incidents")

    if not incidents:
        print("  No incidents detected.")
        return

    inc_word = "incident" if len(incidents) == 1 else "incidents"
    print(f"  {len(incidents)} {inc_word} detected.\n")

    for inc in incidents:
        kind_label = (
            "Error Spike"
            if inc["kind"] == "spike"
            else "Consecutive Failures"
        )

        # Header line — incident number and kind
        print(f"  [INCIDENT #{inc['id']}]  {kind_label}  |  Severity: {inc['severity']}")
        print(f"  {'-' * 56}")

        # Time span
        if inc["first_seen"] == inc["last_seen"]:
            print(f"  Time      : {inc['first_seen']}")
        else:
            print(f"  First seen: {inc['first_seen']}")
            print(f"  Last seen : {inc['last_seen']}")

        print(f"  Count     : {inc['occurrences']} occurrence(s)")
        print(f"  Message   : {_truncate(inc['message'])}")
        print()


def _make_bar(count, total, width=20):
    """
    Returns a simple ASCII progress bar proportional to count/total.
    Uses '#' for filled and '.' for empty segments.
    When total is zero every bar is empty to avoid division by zero.
    """
    if total == 0:
        filled = 0
    else:
        filled = round((count / total) * width)
    return "#" * filled + "." * (width - filled)
