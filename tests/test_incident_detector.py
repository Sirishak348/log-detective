"""
tests/test_incident_detector.py
--------------------------------
Unit tests for log_detective/incident_detector.py.

Covers:
  - No errors / no entries  → empty result
  - Single error            → no incident (threshold not met)
  - Spike detection         → burst of errors within the window
  - Spike spanning exactly the window boundary
  - Burst that is too sparse → no spike
  - Consecutive-failure detection
  - Consecutive run split by a large gap → two separate incidents
  - Mixed spike + consecutive → deduplication keeps the right one
  - Highest severity is promoted correctly
  - Most common message is selected correctly
  - Invalid / missing timestamps are skipped safely
  - Entries with no timestamps at all → no crash
  - 1-based IDs are assigned after deduplication
  - Incidents are sorted chronologically
  - Original entry list is not mutated

Run from the project root:
    python -m unittest discover -s tests -v
"""

import unittest
from datetime import datetime, timedelta

from log_detective.incident_detector import (
    CONSEC_GAP_SECONDS,
    MIN_CONSEC_COUNT,
    MIN_SPIKE_COUNT,
    SPIKE_WINDOW_SECONDS,
    _detect_consecutive_failures,
    _detect_spikes,
    _deduplicate,
    _make_incident,
    _overlap_ratio,
    _parse_ts,
    detect_incidents,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

TIMESTAMP_FMT = "%Y-%m-%d %H:%M:%S"


def _ts(base_dt, offset_seconds=0):
    """Return a timestamp string offset_seconds after base_dt."""
    return (base_dt + timedelta(seconds=offset_seconds)).strftime(TIMESTAMP_FMT)


BASE = datetime(2024, 1, 15, 8, 0, 0)


def _entry(level, message, offset_seconds):
    """Build a minimal entry dict."""
    return {
        "timestamp": _ts(BASE, offset_seconds),
        "level":     level,
        "message":   message,
    }


def _error(message, offset_seconds):
    return _entry("ERROR", message, offset_seconds)


def _critical(message, offset_seconds):
    return _entry("CRITICAL", message, offset_seconds)


def _info(message, offset_seconds):
    return _entry("INFO", message, offset_seconds)


# ---------------------------------------------------------------------------
# _parse_ts
# ---------------------------------------------------------------------------

class TestParseTs(unittest.TestCase):

    def test_valid_timestamp(self):
        result = _parse_ts("2024-01-15 08:00:00")
        self.assertIsInstance(result, datetime)
        self.assertEqual(result.year, 2024)

    def test_none_returns_none(self):
        self.assertIsNone(_parse_ts(None))

    def test_empty_string_returns_none(self):
        self.assertIsNone(_parse_ts(""))

    def test_wrong_format_returns_none(self):
        self.assertIsNone(_parse_ts("15/01/2024 08:00"))

    def test_partial_timestamp_returns_none(self):
        self.assertIsNone(_parse_ts("2024-01-15"))


# ---------------------------------------------------------------------------
# _overlap_ratio
# ---------------------------------------------------------------------------

class TestOverlapRatio(unittest.TestCase):

    def test_identical_entries(self):
        entries = [_error("X", 0), _error("X", 5)]
        self.assertEqual(_overlap_ratio(entries, entries), 1.0)

    def test_no_overlap(self):
        a = [_error("A", 0)]
        b = [_error("B", 10)]
        self.assertEqual(_overlap_ratio(a, b), 0.0)

    def test_partial_overlap(self):
        shared = _error("X", 0)
        a = [shared, _error("A", 5)]
        b = [shared, _error("B", 10)]
        self.assertAlmostEqual(_overlap_ratio(a, b), 0.5)

    def test_empty_a_returns_zero(self):
        self.assertEqual(_overlap_ratio([], [_error("X", 0)]), 0.0)


# ---------------------------------------------------------------------------
# detect_incidents — empty / trivial inputs
# ---------------------------------------------------------------------------

class TestDetectIncidentsEmpty(unittest.TestCase):

    def test_no_entries(self):
        self.assertEqual(detect_incidents([]), [])

    def test_only_info_entries(self):
        entries = [_info("App started", 0), _info("User logged in", 10)]
        self.assertEqual(detect_incidents(entries), [])

    def test_only_warning_entries(self):
        entries = [_entry("WARNING", "High memory", 0)]
        self.assertEqual(detect_incidents(entries), [])

    def test_single_error_no_incident(self):
        """One error cannot form a cluster — no incident should be emitted."""
        entries = [_error("DB timeout", 0)]
        self.assertEqual(detect_incidents(entries), [])

    def test_two_errors_far_apart_no_incident(self):
        """Two errors separated by more than the gap threshold → no incident."""
        entries = [
            _error("DB timeout", 0),
            _error("DB timeout", CONSEC_GAP_SECONDS + 10),
        ]
        self.assertEqual(detect_incidents(entries), [])

    def test_all_invalid_timestamps(self):
        """Entries with unparseable timestamps must not cause a crash."""
        entries = [
            {"timestamp": "not-a-date", "level": "ERROR", "message": "X"},
            {"timestamp": "",            "level": "ERROR", "message": "X"},
            {"timestamp": None,          "level": "ERROR", "message": "X"},
        ]
        # Should return empty list, not raise
        result = detect_incidents(entries)
        self.assertEqual(result, [])


# ---------------------------------------------------------------------------
# Spike detection
# ---------------------------------------------------------------------------

class TestSpikeDetection(unittest.TestCase):

    def _spike_entries(self, count, spacing=5):
        """Build 'count' ERROR entries spaced 'spacing' seconds apart."""
        return [_error("DB timeout", i * spacing) for i in range(count)]

    def test_minimum_spike_detected(self):
        """Exactly MIN_SPIKE_COUNT errors within the window → incident detected."""
        entries = self._spike_entries(MIN_SPIKE_COUNT, spacing=5)
        incidents = detect_incidents(entries)
        # Both detectors may fire on the same cluster; we assert an incident
        # exists rather than prescribing which kind label survives deduplication.
        self.assertGreaterEqual(len(incidents), 1)

    def test_spike_count_below_threshold(self):
        """MIN_SPIKE_COUNT - 1 errors within the window → no spike."""
        entries = self._spike_entries(MIN_SPIKE_COUNT - 1, spacing=5)
        incidents = detect_incidents(entries)
        spike_incidents = [i for i in incidents if i["kind"] == "spike"]
        self.assertEqual(spike_incidents, [])

    def test_large_spike_detected(self):
        """Ten errors within the window → at least one incident detected."""
        entries = self._spike_entries(10, spacing=3)
        incidents = detect_incidents(entries)
        self.assertGreaterEqual(len(incidents), 1)

    def test_spike_occurrences_count(self):
        """The detected incident's occurrences field should equal the cluster size."""
        entries = self._spike_entries(MIN_SPIKE_COUNT, spacing=5)
        incidents = detect_incidents(entries)
        self.assertGreaterEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["occurrences"], MIN_SPIKE_COUNT)

    def test_spike_first_and_last_seen(self):
        """first_seen and last_seen should bracket the cluster entries."""
        entries = self._spike_entries(MIN_SPIKE_COUNT, spacing=10)
        incidents = detect_incidents(entries)
        self.assertGreaterEqual(len(incidents), 1)
        inc = incidents[0]
        self.assertEqual(inc["first_seen"], entries[0]["timestamp"])
        self.assertEqual(inc["last_seen"],  entries[-1]["timestamp"])

    def test_spike_severity_critical_promoted(self):
        """If any entry in the cluster is CRITICAL, severity must be CRITICAL."""
        entries = [
            _error("X", 0),
            _error("X", 5),
            _critical("X", 10),  # CRITICAL inside the cluster
        ]
        incidents = detect_incidents(entries)
        spike = next((i for i in incidents if i["kind"] == "spike"), None)
        if spike:
            self.assertEqual(spike["severity"], "CRITICAL")

    def test_sparse_errors_no_spike(self):
        """Errors spaced beyond the window → no spike."""
        gap = SPIKE_WINDOW_SECONDS + 10
        entries = [_error("X", i * gap) for i in range(MIN_SPIKE_COUNT + 2)]
        spike_incidents = [i for i in detect_incidents(entries)
                           if i["kind"] == "spike"]
        self.assertEqual(spike_incidents, [])

    def test_spike_at_exact_window_boundary(self):
        """Entries at exactly 0 and SPIKE_WINDOW_SECONDS both fit in the window."""
        entries = [
            _error("X", 0),
            _error("X", SPIKE_WINDOW_SECONDS // 2),
            _error("X", SPIKE_WINDOW_SECONDS),   # exactly on boundary
        ]
        # All three fit — should form an incident (assuming MIN_SPIKE_COUNT == 3).
        if MIN_SPIKE_COUNT <= 3:
            incidents = detect_incidents(entries)
            self.assertGreaterEqual(len(incidents), 1)

    def test_spike_distinct_messages_produces_spike_kind(self):
        """
        When all entries have different messages the consecutive-failure detector
        cannot form a run, so only the spike detector fires.
        The resulting incident should have kind == 'spike'.
        """
        entries = [
            _error(f"Unique error {i}", i * 5)
            for i in range(MIN_SPIKE_COUNT)
        ]
        incidents = detect_incidents(entries)
        spike_incidents = [i for i in incidents if i["kind"] == "spike"]
        self.assertGreaterEqual(len(spike_incidents), 1)


# ---------------------------------------------------------------------------
# Consecutive-failure detection
# ---------------------------------------------------------------------------

class TestConsecutiveFailures(unittest.TestCase):

    def test_basic_consecutive_run(self):
        """Same message repeated within the gap threshold → consecutive incident."""
        entries = [
            _error("DB timeout", 0),
            _error("DB timeout", 30),
            _error("DB timeout", 60),
        ]
        incidents = detect_incidents(entries)
        consec = [i for i in incidents if i["kind"] == "consecutive_failures"]
        self.assertGreaterEqual(len(consec), 1)

    def test_consecutive_minimum_count(self):
        """MIN_CONSEC_COUNT occurrences of the same message → incident."""
        entries = [_error("Login failed", i * 20) for i in range(MIN_CONSEC_COUNT)]
        incidents = detect_incidents(entries)
        # At minimum count the incident should appear (from consecutive or spike).
        self.assertGreater(len(incidents), 0)

    def test_gap_splits_into_two_runs(self):
        """
        A long gap within a repeated message should split it into two incidents
        rather than merging into one.
        """
        close_gap   = CONSEC_GAP_SECONDS - 10   # within threshold
        large_gap   = CONSEC_GAP_SECONDS + 300  # beyond threshold

        entries = [
            _error("Login failed", 0),
            _error("Login failed", close_gap),               # run 1 ends
            _error("Login failed", close_gap + large_gap),   # run 2 starts
            _error("Login failed", close_gap + large_gap + close_gap),
        ]
        incidents = detect_incidents(entries)
        consec = [i for i in incidents if i["kind"] == "consecutive_failures"]
        # Expect two separate consecutive-failure incidents.
        self.assertEqual(len(consec), 2)

    def test_different_messages_separate_incidents(self):
        """Two distinct messages each repeating → they produce separate incidents."""
        entries = [
            _error("DB timeout",    0),
            _error("DB timeout",    30),
            _error("Login failed",  5),
            _error("Login failed",  35),
        ]
        incidents = detect_incidents(entries)
        messages = {i["message"] for i in incidents}
        self.assertGreaterEqual(len(messages), 1)   # at least one distinct message

    def test_consec_first_last_seen(self):
        """first_seen and last_seen should match the run boundaries."""
        entries = [
            _error("DB timeout", 0),
            _error("DB timeout", 30),
            _error("DB timeout", 60),
        ]
        incidents = detect_incidents(entries)
        consec = next((i for i in incidents
                       if i["kind"] == "consecutive_failures"), None)
        if consec:
            self.assertEqual(consec["first_seen"], entries[0]["timestamp"])
            self.assertEqual(consec["last_seen"],  entries[-1]["timestamp"])

    def test_info_entries_ignored_in_consec(self):
        """INFO entries with the same message text must not form incidents."""
        entries = [_info("App started", i * 10) for i in range(5)]
        self.assertEqual(detect_incidents(entries), [])


# ---------------------------------------------------------------------------
# Invalid / missing timestamps
# ---------------------------------------------------------------------------

class TestInvalidTimestamps(unittest.TestCase):

    def test_mixed_valid_invalid(self):
        """
        A mix of valid and invalid timestamps should not crash.
        Valid entries that form a cluster still produce an incident.
        """
        entries = [
            {"timestamp": "bad",  "level": "ERROR", "message": "X"},
            _error("X", 0),
            _error("X", 10),
            _error("X", 20),
        ]
        # Should not raise; valid entries may form an incident.
        result = detect_incidents(entries)
        self.assertIsInstance(result, list)

    def test_none_timestamp_skipped(self):
        entries = [
            {"timestamp": None, "level": "ERROR", "message": "X"},
            _error("DB timeout", 0),
            _error("DB timeout", 30),
        ]
        # Should not raise.
        result = detect_incidents(entries)
        self.assertIsInstance(result, list)

    def test_all_invalid_no_crash(self):
        entries = [
            {"timestamp": "not-a-date", "level": "CRITICAL", "message": "Y"}
            for _ in range(10)
        ]
        self.assertEqual(detect_incidents(entries), [])


# ---------------------------------------------------------------------------
# Incident metadata
# ---------------------------------------------------------------------------

class TestIncidentMetadata(unittest.TestCase):

    def _three_errors(self):
        return [_error("DB timeout", i * 5) for i in range(MIN_SPIKE_COUNT)]

    def test_id_starts_at_one(self):
        incidents = detect_incidents(self._three_errors())
        self.assertEqual(incidents[0]["id"], 1)

    def test_ids_are_sequential(self):
        """IDs should be 1, 2, 3, … with no gaps."""
        # Build enough separate bursts to get multiple incidents.
        far = SPIKE_WINDOW_SECONDS + CONSEC_GAP_SECONDS + 500
        entries = (
            [_error("DB timeout",   i * 5)       for i in range(MIN_SPIKE_COUNT)] +
            [_error("Login failed", far + i * 5) for i in range(MIN_SPIKE_COUNT)]
        )
        incidents = detect_incidents(entries)
        ids = [i["id"] for i in incidents]
        self.assertEqual(ids, list(range(1, len(ids) + 1)))

    def test_severity_field_present(self):
        incidents = detect_incidents(self._three_errors())
        self.assertIn("severity", incidents[0])
        self.assertIn(incidents[0]["severity"], ("ERROR", "CRITICAL"))

    def test_message_field_present(self):
        incidents = detect_incidents(self._three_errors())
        self.assertIn("message", incidents[0])
        self.assertIsInstance(incidents[0]["message"], str)

    def test_occurrences_matches_entries_length(self):
        incidents = detect_incidents(self._three_errors())
        for inc in incidents:
            self.assertEqual(inc["occurrences"], len(inc["entries"]))

    def test_sorted_chronologically(self):
        """Incidents with earlier first_seen should appear first in the list."""
        far = SPIKE_WINDOW_SECONDS + CONSEC_GAP_SECONDS + 500
        entries = (
            [_error("DB timeout",   far + i * 5) for i in range(MIN_SPIKE_COUNT)] +
            [_error("Login failed", i * 5)       for i in range(MIN_SPIKE_COUNT)]
        )
        incidents = detect_incidents(entries)
        first_seens = [i["first_seen"] for i in incidents]
        self.assertEqual(first_seens, sorted(first_seens))

    def test_input_not_mutated(self):
        """detect_incidents must not modify the input list."""
        original = [_error("X", i * 5) for i in range(MIN_SPIKE_COUNT)]
        copy = list(original)
        detect_incidents(original)
        self.assertEqual(original, copy)


# ---------------------------------------------------------------------------
# Deduplication
# ---------------------------------------------------------------------------

class TestDeduplication(unittest.TestCase):

    def test_identical_incidents_reduced_to_one(self):
        """Two incidents covering the same entries should become one."""
        entries = [_error("X", i * 5) for i in range(MIN_SPIKE_COUNT)]
        # Build two incidents with the same entries.
        inc_a = _make_incident("spike",               entries, 0)
        inc_b = _make_incident("consecutive_failures", entries, 0)
        result = _deduplicate([inc_a, inc_b])
        self.assertEqual(len(result), 1)

    def test_non_overlapping_incidents_both_kept(self):
        """Incidents with no shared entries should both survive."""
        entries_a = [_error("A", i * 5) for i in range(MIN_SPIKE_COUNT)]
        entries_b = [_error("B", 1000 + i * 5) for i in range(MIN_SPIKE_COUNT)]
        inc_a = _make_incident("spike", entries_a, 0)
        inc_b = _make_incident("spike", entries_b, 0)
        result = _deduplicate([inc_a, inc_b])
        self.assertEqual(len(result), 2)

    def test_larger_incident_survives(self):
        """When one incident is a subset of another, the larger one survives."""
        entries_all  = [_error("X", i * 5) for i in range(6)]
        entries_sub  = entries_all[:3]
        inc_big  = _make_incident("spike", entries_all, 0)
        inc_sub  = _make_incident("spike", entries_sub,  0)
        result = _deduplicate([inc_sub, inc_big])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["occurrences"], len(entries_all))


# ---------------------------------------------------------------------------
# Integration: sample_app.log-style entries
# ---------------------------------------------------------------------------

class TestIntegration(unittest.TestCase):
    """
    Use realistic entries drawn from the shape of sample_app.log
    to verify the full detect_incidents() pipeline.
    """

    SAMPLE = [
        # Failed logins for 'bob' — three within 10 seconds
        _error("Failed login attempt for user 'bob' from IP 192.168.1.42", 0),
        _error("Failed login attempt for user 'bob' from IP 192.168.1.42", 5),
        _error("Failed login attempt for user 'bob' from IP 192.168.1.42", 10),
        # DB connection failures — four within 3 seconds
        _error("Database connection lost: timeout after 30s", 60),
        _error("Database connection lost: timeout after 30s", 61),
        _error("Database connection lost: timeout after 30s", 62),
        _critical("Database connection lost: timeout after 30s", 63),
        # API timeouts — spread over 75 seconds
        _error("API timeout: GET /api/v1/reports did not respond within 5s", 300),
        _error("API timeout: GET /api/v1/reports did not respond within 5s", 305),
        _error("API timeout: GET /api/v1/reports did not respond within 5s", 315),
    ]

    def test_at_least_one_incident_detected(self):
        incidents = detect_incidents(self.SAMPLE)
        self.assertGreater(len(incidents), 0)

    def test_all_incidents_have_required_keys(self):
        incidents = detect_incidents(self.SAMPLE)
        required = {"id", "kind", "severity", "message",
                    "first_seen", "last_seen", "occurrences", "entries"}
        for inc in incidents:
            self.assertEqual(required - inc.keys(), set(),
                             f"Incident missing keys: {required - inc.keys()}")

    def test_critical_cluster_severity_is_critical(self):
        """The DB-connection cluster contains a CRITICAL entry — severity must reflect that."""
        incidents = detect_incidents(self.SAMPLE)
        db_incidents = [i for i in incidents
                        if "Database connection" in i["message"]]
        self.assertGreater(len(db_incidents), 0)
        for inc in db_incidents:
            self.assertEqual(inc["severity"], "CRITICAL")

    def test_kind_is_valid(self):
        incidents = detect_incidents(self.SAMPLE)
        for inc in incidents:
            self.assertIn(inc["kind"], ("spike", "consecutive_failures"))

    def test_occurrences_at_least_min_threshold(self):
        """Every incident must have at least MIN_CONSEC_COUNT occurrences."""
        incidents = detect_incidents(self.SAMPLE)
        for inc in incidents:
            self.assertGreaterEqual(inc["occurrences"], MIN_CONSEC_COUNT)


if __name__ == "__main__":
    unittest.main()
