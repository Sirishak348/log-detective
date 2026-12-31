"""
investigator.py
---------------
Root Cause Investigation Assistant.

Analyses the parsed entry list and detected incidents already computed by
analyzer.analyse() and incident_detector.detect_incidents().  Produces a
structured investigation report without reading any files.

Public API
----------
    investigate(entries, incidents) -> dict

The returned report contains three finding categories plus debugging steps:

    confirmed_observations  - directly visible in the log, no inference
    possible_correlations   - temporal or contextual relationships between events
    hypotheses              - patterns that suggest a cause but need verification
    debugging_steps         - practical next actions keyed to detected patterns

Safety rules
------------
- No finding is emitted without at least one evidence entry.
- Hypothesis text always uses hedging language ("may indicate", "investigate
  whether") — never asserts a cause.
- Message text in evidence is truncated to MAX_MSG_WIDTH characters so long
  lines (which may contain sensitive data) cannot overflow reports.
- No actual sensitive values (passwords, tokens, IPs beyond what the log
  already shows) are introduced by this module.
- Input lists are never mutated.
"""

import re
from collections import defaultdict

# Maximum message length in evidence entries — matches reporter.py constant.
MAX_MSG_WIDTH = 120

# How many log lines to look at before and after each error entry when
# building context windows.
CONTEXT_WINDOW = 5

# Minimum shared prefix length to consider two error messages "related".
MIN_SHARED_LENGTH = 20

# ── Causal chain patterns ─────────────────────────────────────────────────
# Each tuple: (trigger_keywords, consequence_keywords, relationship_text)
# Both trigger and consequence are matched case-insensitively against the
# message text.  When a trigger entry is followed within the context window
# by a consequence entry the pair becomes a possible_correlation finding.

CAUSAL_PATTERNS = [
    (
        ["database connection lost", "db connection", "connection lost",
         "connection refused", "connection timeout", "connection pool",
         "database error", "db error"],
        ["api timeout", "api service", "service unreachable", "request failed",
         "gateway", "upstream"],
        "Database connectivity failure may have caused downstream API degradation.",
    ),
    (
        ["memory", "heap", "out of memory", "oom"],
        ["timeout", "slow", "unresponsive", "crash", "killed"],
        "Memory pressure may have caused service timeouts or crashes.",
    ),
    (
        ["failed login", "login attempt", "authentication", "invalid credential",
         "wrong password", "auth failure"],
        ["account locked", "too many", "blocked", "banned", "rate limit"],
        "Repeated authentication failures triggered an account or IP lockout.",
    ),
    (
        ["disk", "storage", "no space", "write failed", "permission denied"],
        ["log", "backup", "write", "file"],
        "Storage or permission issues may have caused write failures.",
    ),
    (
        ["cpu", "load average", "high load", "thread pool", "thread exhausted"],
        ["timeout", "slow", "queue", "rejected"],
        "CPU saturation or thread exhaustion may have caused request timeouts.",
    ),
    (
        ["ssl", "certificate", "tls", "handshake"],
        ["connection", "refused", "expired", "trust"],
        "TLS or certificate issues may have caused connection failures.",
    ),
    (
        ["cache", "evict", "flush", "expired"],
        ["slow", "miss", "database", "db"],
        "Cache invalidation may have caused increased load on the database.",
    ),
]

# ── Debugging step templates ──────────────────────────────────────────────
# Keyed by incident kind or pattern name.  Values are lists of step strings.

DEBUGGING_STEPS = {
    "spike": [
        "Review infrastructure metrics (CPU, memory, network) at the time of the spike.",
        "Check whether a deployment or configuration change occurred just before the spike.",
        "Correlate the spike window with upstream dependency health (DB, cache, external APIs).",
    ],
    "consecutive_failures": [
        "Identify whether the failing component recovered on its own or required intervention.",
        "Check retry logic: excessive retries can mask the underlying failure and generate noise.",
        "Review circuit-breaker settings if applicable.",
    ],
    "db_api": [
        "Inspect database connection pool size and current active connections.",
        "Check database server logs for the same time window.",
        "Verify that connection pool timeouts match your API response-time SLA.",
    ],
    "memory": [
        "Collect heap dumps or memory profiles at the time of the incident.",
        "Review recent code changes that may have introduced memory leaks.",
        "Check container or VM memory limits and whether they were hit.",
    ],
    "auth": [
        "Review authentication logs for the affected user or IP.",
        "Check whether this was a brute-force attempt or a misconfigured service account.",
        "Verify password-rotation or token-refresh schedules.",
    ],
    "disk": [
        "Check disk usage on all mount points, especially log and data volumes.",
        "Review log rotation and retention settings.",
        "Verify filesystem permissions for the application's service account.",
    ],
    "cpu": [
        "Profile the application to identify hot code paths.",
        "Review recent changes to concurrency settings or thread-pool sizes.",
        "Check whether GC pauses contributed to the high CPU.",
    ],
    "ssl": [
        "Check certificate expiry dates for all services in the call chain.",
        "Verify that certificate renewal automation is working correctly.",
        "Test TLS handshake manually: openssl s_client -connect host:port",
    ],
    "general": [
        "Reproduce the failure in a staging environment with verbose logging.",
        "Enable DEBUG-level logging temporarily and re-run the failing scenario.",
        "Compare this log file with a baseline from a known-good run.",
    ],
}


# ── Helpers ───────────────────────────────────────────────────────────────

def _safe_message(message):
    """Truncate a message to MAX_MSG_WIDTH to avoid leaking long sensitive lines."""
    if len(message) <= MAX_MSG_WIDTH:
        return message
    return message[: MAX_MSG_WIDTH - 3] + "..."


def _make_evidence(entry):
    """Build a compact evidence dict from a parsed log entry."""
    return {
        "timestamp": entry["timestamp"],
        "level":     entry["level"],
        "message":   _safe_message(entry["message"]),
    }


def _msg_lower(entry):
    return entry["message"].lower()


def _matches_any(text, keywords):
    """Return True if any keyword appears as a substring of text."""
    return any(kw in text for kw in keywords)


# ── Pass 1: confirmed observations from incidents ─────────────────────────

def _confirmed_from_incidents(incidents):
    """
    Turn each detected incident into a confirmed observation.
    Incidents are already evidence-backed clusters — this just formats them.
    """
    findings = []
    for inc in incidents:
        kind_label = (
            "error spike" if inc["kind"] == "spike" else "consecutive failure run"
        )
        finding_text = (
            f"Confirmed {kind_label}: {inc['occurrences']} occurrence(s) of "
            f"'{_safe_message(inc['message'])}' "
            f"between {inc['first_seen']} and {inc['last_seen']} "
            f"(severity: {inc['severity']})."
        )
        evidence = [_make_evidence(e) for e in inc.get("entries", [])]
        if evidence:
            findings.append({
                "finding":  finding_text,
                "evidence": evidence,
                "category": "confirmed_observation",
            })
    return findings


# ── Pass 2: possible correlations via causal chain patterns ───────────────

def _build_context_windows(entries):
    """
    For each ERROR/CRITICAL entry, collect the CONTEXT_WINDOW entries
    immediately before and after it in the log (by list position, not time).

    Returns a list of (error_entry, before_entries, after_entries) tuples.
    """
    windows = []
    for i, entry in enumerate(entries):
        if entry["level"] not in ("ERROR", "CRITICAL"):
            continue
        before = entries[max(0, i - CONTEXT_WINDOW): i]
        after  = entries[i + 1: i + 1 + CONTEXT_WINDOW]
        windows.append((entry, before, after))
    return windows


def _correlations_from_windows(windows):
    """
    Walk context windows and match causal patterns.

    For each error entry, check whether the entries in its context window
    contain both a trigger and a consequence from the same CAUSAL_PATTERNS
    rule.  When both are present in the right order (trigger before error,
    or error as trigger with consequence after) emit a possible_correlation.

    De-duplicate: each (trigger_entry, consequence_entry) pair is only
    reported once regardless of how many errors share the same window.
    """
    findings = []
    seen_pairs = set()

    for error_entry, before, after in windows:
        all_before = before + [error_entry]
        all_after  = [error_entry] + after

        for trigger_kws, consequence_kws, relationship in CAUSAL_PATTERNS:
            # Find the most recent trigger entry in the before-context.
            trigger_entry = None
            for e in reversed(all_before):
                if _matches_any(_msg_lower(e), trigger_kws):
                    trigger_entry = e
                    break

            # Find the earliest consequence entry in the after-context.
            consequence_entry = None
            for e in all_after:
                if _matches_any(_msg_lower(e), consequence_kws):
                    consequence_entry = e
                    break

            if trigger_entry is None or consequence_entry is None:
                continue
            if trigger_entry is consequence_entry:
                continue

            pair_key = (trigger_entry["message"][:60],
                        consequence_entry["message"][:60],
                        relationship)
            if pair_key in seen_pairs:
                continue
            seen_pairs.add(pair_key)

            findings.append({
                "finding":  relationship,
                "evidence": [
                    _make_evidence(trigger_entry),
                    _make_evidence(consequence_entry),
                ],
                "category": "possible_correlation",
            })

    return findings


# ── Pass 3: hypotheses from repeated message groups ───────────────────────

def _hypotheses_from_groups(entries):
    """
    Group ERROR/CRITICAL entries that share a common message prefix of at
    least MIN_SHARED_LENGTH characters.  When a group has 3+ members and
    spans multiple timestamps, emit a hypothesis that there may be a
    systemic root cause.

    Three or more occurrences is chosen deliberately — two occurrences are
    already captured by the consecutive-failure detector as confirmed
    observations.  A group at this level suggests a persistent pattern that
    warrants investigation beyond the incident window.
    """
    # Bucket by normalised message prefix.
    buckets = defaultdict(list)
    for entry in entries:
        if entry["level"] not in ("ERROR", "CRITICAL"):
            continue
        prefix = entry["message"][:MIN_SHARED_LENGTH].lower().strip()
        buckets[prefix].append(entry)

    findings = []
    for prefix, group in buckets.items():
        if len(group) < 3:
            continue

        timestamps = sorted({e["timestamp"] for e in group})
        if len(timestamps) < 2:
            continue   # all at the same timestamp — likely a log flush, not a pattern

        finding_text = (
            f"Investigate whether repeated occurrences of "
            f"'{_safe_message(group[0]['message'])}' "
            f"({len(group)} times across {len(timestamps)} distinct timestamps) "
            f"indicate a systemic root cause rather than isolated failures."
        )
        # Use the first and last occurrence as evidence to bound the range.
        evidence = [_make_evidence(group[0]), _make_evidence(group[-1])]
        findings.append({
            "finding":  finding_text,
            "evidence": evidence,
            "category": "hypothesis",
        })

    return findings


# ── Pass 4: collect debugging steps ──────────────────────────────────────

def _collect_debugging_steps(incidents, correlations):
    """
    Build a de-duplicated list of debugging steps from:
      - incident kinds (spike / consecutive_failures)
      - matched causal patterns (identified by relationship text)
    """
    steps = []
    seen  = set()

    def _add(key):
        for step in DEBUGGING_STEPS.get(key, []):
            if step not in seen:
                seen.add(step)
                steps.append(step)

    # Steps from incidents.
    for inc in incidents:
        _add(inc["kind"])

    # Steps from correlations — map relationship text back to step key.
    relationship_to_key = {
        rel: key
        for key, kws in [
            ("db_api",   CAUSAL_PATTERNS[0][2]),
            ("memory",   CAUSAL_PATTERNS[1][2]),
            ("auth",     CAUSAL_PATTERNS[2][2]),
            ("disk",     CAUSAL_PATTERNS[3][2]),
            ("cpu",      CAUSAL_PATTERNS[4][2]),
            ("ssl",      CAUSAL_PATTERNS[5][2]),
            ("cache",    CAUSAL_PATTERNS[6][2]),
        ]
        for rel in [kws]
    }
    for corr in correlations:
        key = relationship_to_key.get(corr["finding"])
        if key:
            _add(key)

    # Always include the general steps.
    _add("general")

    return steps


# ── Public API ────────────────────────────────────────────────────────────

def investigate(entries, incidents):
    """
    Analyse entries and incidents to produce a root cause investigation report.

    Parameters
    ----------
    entries   : list of entry dicts from analyzer.parse_log_lines()
    incidents : list of incident dicts from incident_detector.detect_incidents()

    Returns
    -------
    dict with keys:
        confirmed_observations  list[finding_dict]
        possible_correlations   list[finding_dict]
        hypotheses              list[finding_dict]
        debugging_steps         list[str]
        total_findings          int

    Each finding_dict has:
        finding   str   — human-readable statement
        evidence  list  — supporting {timestamp, level, message} dicts
        category  str   — one of the three category names above
    """
    if not entries:
        return _empty_report()

    error_entries = [e for e in entries if e["level"] in ("ERROR", "CRITICAL")]
    if not error_entries:
        return _empty_report()

    # Pass 1 — confirmed observations from incidents.
    confirmed = _confirmed_from_incidents(incidents)

    # Pass 2 — possible correlations from context windows.
    windows      = _build_context_windows(entries)
    correlations = _correlations_from_windows(windows)

    # Pass 3 — hypotheses from message groups.
    hypotheses = _hypotheses_from_groups(entries)

    # Pass 4 — debugging steps.
    steps = _collect_debugging_steps(incidents, correlations)

    total = len(confirmed) + len(correlations) + len(hypotheses)

    return {
        "confirmed_observations": confirmed,
        "possible_correlations":  correlations,
        "hypotheses":             hypotheses,
        "debugging_steps":        steps,
        "total_findings":         total,
    }


def _empty_report():
    """Return a well-formed report with zero findings."""
    return {
        "confirmed_observations": [],
        "possible_correlations":  [],
        "hypotheses":             [],
        "debugging_steps":        [],
        "total_findings":         0,
    }
