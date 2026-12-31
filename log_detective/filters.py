"""
filters.py
----------
Pure filtering functions that operate on a list of parsed log entry dicts.
Each function takes a list and returns a new filtered list; the input is
never modified.

Entry dict format (produced by analyzer.parse_log_lines):
    {
        "timestamp": "YYYY-MM-DD HH:MM:SS",
        "level":     "INFO" | "WARNING" | "ERROR" | "CRITICAL",
        "message":   str
    }
"""

from log_detective.analyzer import SEVERITY_LEVELS


def filter_by_level(entries, levels):
    """
    Return only entries whose level is in the given collection.

    Parameters
    ----------
    entries : list of entry dicts
    levels  : iterable of level strings, e.g. ["ERROR", "CRITICAL"]
              Values are normalised to uppercase before comparison so the
              caller does not need to pre-normalise.

    Returns an empty list when levels is empty or None.
    """
    if not levels:
        return []

    # Normalise to uppercase and discard anything not in the known set.
    valid = {l.upper() for l in levels if l.upper() in SEVERITY_LEVELS}
    if not valid:
        return []

    return [e for e in entries if e["level"] in valid]


def filter_by_keyword(entries, keyword):
    """
    Return only entries whose message contains the keyword.
    The comparison is case-insensitive and matches anywhere in the message.

    Parameters
    ----------
    entries : list of entry dicts
    keyword : str — empty string or None returns the original list unchanged

    Returns the original list unchanged when keyword is falsy so callers
    can apply this unconditionally without a guard.
    """
    if not keyword:
        return entries

    needle = keyword.lower()
    return [e for e in entries if needle in e["message"].lower()]
