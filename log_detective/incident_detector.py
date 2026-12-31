"""
incident_detector.py
--------------------
Identifies potential incidents from a list of parsed log entries.

An incident is a cluster of ERROR / CRITICAL entries that are dense
enough in time to suggest a single failure event.  Two independent
detectors are run and their results are merged:

  Spike detector
      Finds any window of SPIKE_WINDOW_SECONDS seconds that contains
      at least MIN_SPIKE_COUNT error-tier entries.  This catches sudden
      bursts regardless of message content.

  Consecutive-failure detector
      For each distinct error message, groups occurrences into runs
      where every consecutive pair is separated by at most
      CONSEC_GAP_SECONDS seconds.  Runs of length >= 2 become incidents.
      This catches repeating failures that may be slightly wider apart
      than a pure spike.

Both detectors work only on entries whose timestamp can be parsed.
Entries with missing or malformed timestamps are skipped silently and
are never counted as evidence for an incident.

The public API is a single function:  detect_incidents(entries)
"""

from datetime import datetime, timedelta
from collections import defaultdict

# ── Tunable thresholds ────────────────────────────────────────────────────
# Adjust these if you need more or less sensitive detection.

# Spike: how wide the sliding window is (seconds)
SPIKE_WINDOW_SECONDS = 60

# Spike: minimum number of error-tier entries inside the window to call it
MIN_SPIKE_COUNT = 3

# Consecutive failures: maximum gap between two occurrences of the same
# message before they are split into separate runs
CONSEC_GAP_SECONDS = 90

# Minimum occurrences for a consecutive-failure run to become an incident
MIN_CONSEC_COUNT = 2

# Deduplication: if two incidents share this fraction of entries or more,
# they are merged into one
OVERLAP_THRESHOLD = 0.5

# Severity ordering for picking the "highest" level in a cluster
_SEVERITY_RANK = {"INFO": 0, "WARNING": 1, "ERROR": 2, "CRITICAL": 3}

TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"


# ── Internal helpers ──────────────────────────────────────────────────────

def _parse_ts(ts_str):
    """
    Parse a timestamp string into a datetime object.
    Returns None if the string is missing or does not match the expected
    format, so callers can skip the entry without crashing.
    """
    if not ts_str:
        return None
    try:
        return datetime.strptime(ts_str, TIMESTAMP_FORMAT)
    except (ValueError, TypeError):
        return None


def _highest_severity(entries):
    """Return the severity label of the highest-ranked entry in the list."""
    return max(
        (e["level"] for e in entries),
        key=lambda lvl: _SEVERITY_RANK.get(lvl, 0),
    )


def _most_common_message(entries):
    """Return the message text that appears most often in the entry list."""
    counts = defaultdict(int)
    for e in entries:
        counts[e["message"]] += 1
    return max(counts, key=counts.__getitem__)


def _make_incident(kind, entries, incident_id):
    """
    Build a standard incident dict from a cluster of entries.
    Entries are assumed to be sorted by timestamp already.
    """
    return {
        "id":          incident_id,
        "kind":        kind,
        "severity":    _highest_severity(entries),
        "message":     _most_common_message(entries),
        "first_seen":  entries[0]["timestamp"],
        "last_seen":   entries[-1]["timestamp"],
        "occurrences": len(entries),
        "entries":     list(entries),   # copy so callers cannot mutate
    }


# ── Spike detector ────────────────────────────────────────────────────────

def _detect_spikes(error_entries):
    """
    Sliding-window spike detector.

    Walks the error_entries list (already filtered to ERROR/CRITICAL).
    For each starting entry, counts how many subsequent entries fall
    within SPIKE_WINDOW_SECONDS.  When the count reaches MIN_SPIKE_COUNT
    the window is extended to its natural end and emitted as an incident.
    The scan then resumes from the entry after the window to avoid
    double-counting the same burst.

    Entries with unparseable timestamps are skipped.
    Returns a list of raw incident dicts (without IDs yet).
    """
    # Pre-parse timestamps; keep only entries where parsing succeeded.
    timed = []
    for e in error_entries:
        ts = _parse_ts(e["timestamp"])
        if ts is not None:
            timed.append((ts, e))

    incidents = []
    i = 0
    while i < len(timed):
        window_start_ts, _ = timed[i]
        window_end_ts = window_start_ts + timedelta(seconds=SPIKE_WINDOW_SECONDS)

        # Collect all entries within the window.
        cluster = [timed[j][1] for j in range(i, len(timed))
                   if timed[j][0] <= window_end_ts]

        if len(cluster) >= MIN_SPIKE_COUNT:
            incidents.append(_make_incident("spike", cluster, 0))
            # Skip past all entries that were consumed by this window.
            i += len(cluster)
        else:
            i += 1

    return incidents


# ── Consecutive-failure detector ──────────────────────────────────────────

def _detect_consecutive_failures(error_entries):
    """
    Groups occurrences of each distinct error message into runs where
    every consecutive pair is within CONSEC_GAP_SECONDS of each other.
    Runs of length >= MIN_CONSEC_COUNT become incidents.

    Entries with unparseable timestamps are skipped.
    Returns a list of raw incident dicts (without IDs yet).
    """
    # Group entries by their message text.
    by_message = defaultdict(list)
    for e in error_entries:
        ts = _parse_ts(e["timestamp"])
        if ts is not None:
            by_message[e["message"]].append((ts, e))

    incidents = []
    gap = timedelta(seconds=CONSEC_GAP_SECONDS)

    for message, timed in by_message.items():
        # Sort by timestamp in case the log file is not strictly ordered.
        timed.sort(key=lambda x: x[0])

        current_run = [timed[0][1]]

        for j in range(1, len(timed)):
            prev_ts = timed[j - 1][0]
            curr_ts = timed[j][0]
            if curr_ts - prev_ts <= gap:
                current_run.append(timed[j][1])
            else:
                # Gap is too large — close this run and start a new one.
                if len(current_run) >= MIN_CONSEC_COUNT:
                    incidents.append(_make_incident("consecutive_failures",
                                                    current_run, 0))
                current_run = [timed[j][1]]

        # Close the final run.
        if len(current_run) >= MIN_CONSEC_COUNT:
            incidents.append(_make_incident("consecutive_failures",
                                            current_run, 0))

    return incidents


# ── Deduplication ─────────────────────────────────────────────────────────

def _entry_key(entry):
    """Unique key for an entry: timestamp + message."""
    return (entry["timestamp"], entry["message"])


def _overlap_ratio(a_entries, b_entries):
    """
    Fraction of a_entries that are also in b_entries.
    Returns a value in [0.0, 1.0].
    """
    a_keys = {_entry_key(e) for e in a_entries}
    b_keys = {_entry_key(e) for e in b_entries}
    if not a_keys:
        return 0.0
    return len(a_keys & b_keys) / len(a_keys)


def _deduplicate(incidents):
    """
    Remove incidents that substantially overlap with a larger incident.

    For every pair (A, B), if more than OVERLAP_THRESHOLD of A's entries
    are also in B, A is considered a subset of B and is dropped.
    The survivor is the one with more occurrences (or A on a tie).

    Returns the deduplicated list sorted by first_seen timestamp.
    """
    if len(incidents) <= 1:
        return list(incidents)

    # Mark incidents for removal.
    removed = set()
    for i, a in enumerate(incidents):
        if i in removed:
            continue
        for j, b in enumerate(incidents):
            if i == j or j in removed:
                continue
            ratio = _overlap_ratio(a["entries"], b["entries"])
            if ratio > OVERLAP_THRESHOLD:
                # Drop whichever has fewer occurrences.
                if a["occurrences"] <= b["occurrences"]:
                    removed.add(i)
                    break
                else:
                    removed.add(j)

    survivors = [inc for idx, inc in enumerate(incidents) if idx not in removed]

    # Sort by first_seen so the report is in chronological order.
    survivors.sort(key=lambda inc: inc["first_seen"])
    return survivors


# ── Public API ────────────────────────────────────────────────────────────

def detect_incidents(entries):
    """
    Run both detectors on the full entry list and return a deduplicated,
    chronologically sorted list of incident dicts.

    Parameters
    ----------
    entries : list of entry dicts produced by analyzer.parse_log_lines()
              All severity levels are accepted; the detectors internally
              filter to ERROR and CRITICAL.

    Returns
    -------
    list of incident dicts, each containing:
        id          : int  — 1-based display index
        kind        : str  — "spike" | "consecutive_failures"
        severity    : str  — highest severity level in the cluster
        message     : str  — most common message text in the cluster
        first_seen  : str  — timestamp of first entry
        last_seen   : str  — timestamp of last entry
        occurrences : int  — number of entries in the cluster
        entries     : list — the raw entry dicts that form the cluster

    Returns an empty list when:
        - there are no ERROR or CRITICAL entries
        - no cluster meets the minimum thresholds
        - all error-tier entries have unparseable timestamps
    """
    # Restrict both detectors to error-tier entries only.
    error_entries = [e for e in entries if e["level"] in ("ERROR", "CRITICAL")]

    if not error_entries:
        return []

    spikes       = _detect_spikes(error_entries)
    consecutives = _detect_consecutive_failures(error_entries)

    all_candidates = spikes + consecutives
    if not all_candidates:
        return []

    deduplicated = _deduplicate(all_candidates)

    # Assign stable 1-based IDs after deduplication.
    for idx, incident in enumerate(deduplicated, start=1):
        incident["id"] = idx

    return deduplicated
