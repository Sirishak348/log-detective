"""
analyzer.py
-----------
Reads a log file and extracts structured information from each entry.
Returns counts per severity level, all error/critical messages,
and a frequency table of repeated messages.
"""

import re
from collections import Counter
from log_detective.incident_detector import detect_incidents
from log_detective.investigator import investigate

# Matches lines in the format: YYYY-MM-DD HH:MM:SS LEVEL Message
LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+"
    r"(?P<level>INFO|WARNING|ERROR|CRITICAL)\s+"
    r"(?P<message>.+)$"
)

SEVERITY_LEVELS = ["INFO", "WARNING", "ERROR", "CRITICAL"]


def read_log_file(filepath):
    """
    Opens and returns the lines of a log file.
    Raises a descriptive error if the file is missing or unreadable.
    """
    try:
        # utf-8-sig transparently strips a UTF-8 BOM if present (common on Windows),
        # so the first log entry is never silently dropped.
        with open(filepath, "r", encoding="utf-8-sig") as f:
            lines = f.readlines()
    except FileNotFoundError:
        raise FileNotFoundError(f"Log file not found: {filepath}")
    except OSError as e:
        raise OSError(f"Could not read log file: {e}")

    return lines


def parse_log_lines(lines):
    """
    Parses raw log lines into a list of dicts with keys:
        timestamp, level, message
    Blank lines are ignored silently.
    Lines that contain content but don't match the expected format are
    counted as skipped so the caller can report them.
    Returns (entries, skipped_count).
    """
    entries = []
    skipped = 0

    for line in lines:
        line = line.strip()
        if not line:
            continue  # ignore blank / whitespace-only lines

        match = LOG_PATTERN.match(line)
        if match:
            entries.append({
                "timestamp": match.group("timestamp"),
                "level":     match.group("level"),
                "message":   match.group("message"),
            })
        else:
            skipped += 1  # count but do not crash on malformed lines

    return entries, skipped


def count_by_severity(entries):
    """
    Returns a dict with the count of entries for each severity level.
    All four levels are always present in the result, even if zero.
    """
    counts = {level: 0 for level in SEVERITY_LEVELS}
    for entry in entries:
        level = entry["level"]
        if level in counts:
            counts[level] += 1
    return counts


def get_errors_and_criticals(entries):
    """
    Returns a list of entries whose level is ERROR or CRITICAL.
    """
    return [e for e in entries if e["level"] in ("ERROR", "CRITICAL")]


def find_repeated_messages(entries):
    """
    Counts how many times each unique message text appears across
    all ERROR and CRITICAL entries.
    Returns a list of (message, count) tuples sorted by frequency,
    most common first.
    """
    messages = [e["message"] for e in entries if e["level"] in ("ERROR", "CRITICAL")]
    frequency = Counter(messages)
    # Only keep messages that appear more than once
    repeated = [(msg, count) for msg, count in frequency.most_common() if count > 1]
    return repeated


def find_top_error(entries):
    """
    Returns the single most frequently occurring ERROR or CRITICAL message
    and its count, but only if it appears more than once (i.e. it is actually
    repeated). Returns (None, 0) if there are no errors, or if every error
    message is unique.
    """
    messages = [e["message"] for e in entries if e["level"] in ("ERROR", "CRITICAL")]
    if not messages:
        return None, 0
    top_message, top_count = Counter(messages).most_common(1)[0]
    # Only report it as a "top error" when it genuinely recurs
    if top_count < 2:
        return None, 0
    return top_message, top_count


def analyse(filepath):
    """
    Main analysis function. Reads the file at filepath and returns a
    results dict containing everything the reporter needs.

    The returned dict always contains 'empty' (bool) and 'filepath'.
    When empty is False it also contains the full set of analysis keys.
    When no_parseable is True it means lines were present but none matched
    the expected format (all malformed), which is reported differently from
    a truly empty file.
    """
    lines = read_log_file(filepath)

    # Count non-empty lines so trailing newlines don't inflate the number.
    non_empty_lines = [l for l in lines if l.strip()]

    if not non_empty_lines:
        return {"empty": True, "filepath": filepath, "no_parseable": False}

    entries, skipped = parse_log_lines(lines)

    # Every content line was malformed — report this distinctly.
    if not entries:
        return {
            "empty":        False,
            "no_parseable": True,
            "filepath":     filepath,
            "total_lines":  len(non_empty_lines),
            "skipped":      skipped,
        }

    incidents = detect_incidents(entries)

    results = {
        "empty":           False,
        "no_parseable":    False,
        "filepath":        filepath,
        "total_lines":     len(non_empty_lines),
        "total_entries":   len(entries),
        "skipped":         skipped,
        "counts":          count_by_severity(entries),
        "error_entries":   get_errors_and_criticals(entries),
        "repeated":        find_repeated_messages(entries),
        "top_error":       find_top_error(entries),
        "incidents":       incidents,
        "investigation":   investigate(entries, incidents),
    }

    return results
