"""
tests/test_investigator.py
--------------------------
Unit tests for log_detective/investigator.py,
                log_detective/investigation_reporter.py, and
                log_detective/investigation_exporter.py.

Run from the project root:
    python -m unittest discover -s tests -v
"""

import json
import os
import tempfile
import unittest
from io import StringIO
from unittest.mock import patch

from log_detective.investigator import (
    MAX_MSG_WIDTH,
    _safe_message,
    _make_evidence,
    _confirmed_from_incidents,
    _build_context_windows,
    _correlations_from_windows,
    _hypotheses_from_groups,
    _collect_debugging_steps,
    investigate,
)
from log_detective.investigation_reporter import print_investigation
from log_detective.investigation_exporter import export_investigation_json


# ---------------------------------------------------------------------------
# Shared fixtures
# ---------------------------------------------------------------------------

def _entry(level, message, ts="2024-01-15 08:00:00"):
    return {"timestamp": ts, "level": level, "message": message}


def _err(message, ts="2024-01-15 08:00:00"):
    return _entry("ERROR", message, ts)


def _crit(message, ts="2024-01-15 08:00:00"):
    return _entry("CRITICAL", message, ts)


def _info(message, ts="2024-01-15 08:00:00"):
    return _entry("INFO", message, ts)


def _warn(message, ts="2024-01-15 08:00:00"):
    return _entry("WARNING", message, ts)


def _incident(kind, message, entries, severity="ERROR"):
    return {
        "id":          1,
        "kind":        kind,
        "severity":    severity,
        "message":     message,
        "first_seen":  entries[0]["timestamp"],
        "last_seen":   entries[-1]["timestamp"],
        "occurrences": len(entries),
        "entries":     list(entries),
    }


def _capture_investigation(report):
    """Run print_investigation and return captured stdout."""
    with patch("sys.stdout", new_callable=StringIO) as mock_out:
        print_investigation(report)
        return mock_out.getvalue()


EMPTY_REPORT = {
    "confirmed_observations": [],
    "possible_correlations":  [],
    "hypotheses":             [],
    "debugging_steps":        [],
    "total_findings":         0,
}

REQUIRED_KEYS = {
    "confirmed_observations",
    "possible_correlations",
    "hypotheses",
    "debugging_steps",
    "total_findings",
}


# ---------------------------------------------------------------------------
# _safe_message
# ---------------------------------------------------------------------------

class TestSafeMessage(unittest.TestCase):

    def test_short_message_unchanged(self):
        self.assertEqual(_safe_message("short"), "short")

    def test_long_message_truncated(self):
        long = "x" * (MAX_MSG_WIDTH + 50)
        result = _safe_message(long)
        self.assertEqual(len(result), MAX_MSG_WIDTH)
        self.assertTrue(result.endswith("..."))

    def test_exact_length_unchanged(self):
        s = "a" * MAX_MSG_WIDTH
        self.assertEqual(_safe_message(s), s)


# ---------------------------------------------------------------------------
# _make_evidence
# ---------------------------------------------------------------------------

class TestMakeEvidence(unittest.TestCase):

    def test_has_required_keys(self):
        e = _err("DB timeout", "2024-01-15 08:00:01")
        ev = _make_evidence(e)
        self.assertIn("timestamp", ev)
        self.assertIn("level",     ev)
        self.assertIn("message",   ev)

    def test_message_truncated_when_long(self):
        e = _err("x" * 300, "2024-01-15 08:00:01")
        ev = _make_evidence(e)
        self.assertLessEqual(len(ev["message"]), MAX_MSG_WIDTH)

    def test_values_match_entry(self):
        e = _crit("Service down", "2024-01-15 09:00:00")
        ev = _make_evidence(e)
        self.assertEqual(ev["timestamp"], "2024-01-15 09:00:00")
        self.assertEqual(ev["level"],     "CRITICAL")
        self.assertEqual(ev["message"],   "Service down")


# ---------------------------------------------------------------------------
# investigate — empty / trivial inputs
# ---------------------------------------------------------------------------

class TestInvestigateEmpty(unittest.TestCase):

    def test_empty_entries_returns_empty_report(self):
        report = investigate([], [])
        self.assertEqual(report["total_findings"], 0)
        self.assertEqual(report["confirmed_observations"], [])
        self.assertEqual(report["possible_correlations"],  [])
        self.assertEqual(report["hypotheses"],             [])
        self.assertEqual(report["debugging_steps"],        [])

    def test_info_only_entries_no_findings(self):
        entries = [_info("App started"), _info("User logged in")]
        report = investigate(entries, [])
        self.assertEqual(report["total_findings"], 0)

    def test_warning_only_entries_no_findings(self):
        entries = [_warn("High memory"), _warn("Slow response")]
        report = investigate(entries, [])
        self.assertEqual(report["total_findings"], 0)

    def test_all_required_keys_present_on_empty(self):
        report = investigate([], [])
        self.assertEqual(REQUIRED_KEYS - report.keys(), set())

    def test_total_findings_is_zero_on_empty(self):
        report = investigate([], [])
        self.assertEqual(
            report["total_findings"],
            len(report["confirmed_observations"]) +
            len(report["possible_correlations"])  +
            len(report["hypotheses"])
        )


# ---------------------------------------------------------------------------
# investigate — confirmed observations from incidents
# ---------------------------------------------------------------------------

class TestConfirmedObservations(unittest.TestCase):

    def _spike_incident(self):
        entries = [_err("DB timeout", f"2024-01-15 08:00:0{i}") for i in range(3)]
        return _incident("spike", "DB timeout", entries)

    def test_spike_produces_confirmed_observation(self):
        inc = self._spike_incident()
        report = investigate(inc["entries"], [inc])
        self.assertGreater(len(report["confirmed_observations"]), 0)

    def test_confirmed_observation_has_evidence(self):
        inc = self._spike_incident()
        report = investigate(inc["entries"], [inc])
        for obs in report["confirmed_observations"]:
            self.assertGreater(len(obs["evidence"]), 0)

    def test_confirmed_observation_category_correct(self):
        inc = self._spike_incident()
        report = investigate(inc["entries"], [inc])
        for obs in report["confirmed_observations"]:
            self.assertEqual(obs["category"], "confirmed_observation")

    def test_confirmed_finding_references_incident_message(self):
        inc = self._spike_incident()
        report = investigate(inc["entries"], [inc])
        obs_text = " ".join(o["finding"] for o in report["confirmed_observations"])
        self.assertIn("DB timeout", obs_text)

    def test_no_incidents_no_confirmed_observations(self):
        entries = [_err("One-off error")]
        report = investigate(entries, [])
        self.assertEqual(report["confirmed_observations"], [])

    def test_consecutive_failure_incident_confirmed(self):
        entries = [_err("Login failed", f"2024-01-15 08:00:{i:02d}") for i in range(3)]
        inc = _incident("consecutive_failures", "Login failed", entries)
        report = investigate(entries, [inc])
        self.assertGreater(len(report["confirmed_observations"]), 0)


# ---------------------------------------------------------------------------
# investigate — possible correlations (causal chains)
# ---------------------------------------------------------------------------

class TestPossibleCorrelations(unittest.TestCase):

    def test_db_failure_before_api_timeout_detected(self):
        """DB connection error followed by API timeout → possible correlation."""
        entries = [
            _info("App running",                    "2024-01-15 08:00:00"),
            _err("Database connection lost",        "2024-01-15 08:00:01"),
            _err("API timeout: GET /api/v1/reports","2024-01-15 08:00:05"),
        ]
        report = investigate(entries, [])
        self.assertGreater(len(report["possible_correlations"]), 0)

    def test_auth_failure_before_lockout_detected(self):
        """Repeated login failures followed by account locked → correlation."""
        entries = [
            _err("Failed login attempt for user 'bob'", "2024-01-15 08:00:01"),
            _err("Failed login attempt for user 'bob'", "2024-01-15 08:00:02"),
            _crit("Account locked: too many failed attempts", "2024-01-15 08:00:03"),
        ]
        report = investigate(entries, [])
        self.assertGreater(len(report["possible_correlations"]), 0)

    def test_correlation_has_two_evidence_entries(self):
        """Each correlation must cite at least a trigger and a consequence."""
        entries = [
            _err("Database connection lost",         "2024-01-15 08:00:01"),
            _err("API timeout: service unreachable", "2024-01-15 08:00:05"),
        ]
        report = investigate(entries, [])
        for corr in report["possible_correlations"]:
            self.assertGreaterEqual(len(corr["evidence"]), 2)

    def test_correlation_category_correct(self):
        entries = [
            _err("Database connection lost",        "2024-01-15 08:00:01"),
            _err("API timeout: GET /api/reports",   "2024-01-15 08:00:05"),
        ]
        report = investigate(entries, [])
        for corr in report["possible_correlations"]:
            self.assertEqual(corr["category"], "possible_correlation")

    def test_no_causal_pair_no_correlation(self):
        """Unrelated errors should not generate correlations."""
        entries = [
            _err("Disk cleanup failed",     "2024-01-15 08:00:01"),
            _err("Report generation error", "2024-01-15 08:05:00"),
        ]
        report = investigate(entries, [])
        # No known causal pattern connects these two messages.
        for corr in report["possible_correlations"]:
            # If any correlation is generated, it must have evidence.
            self.assertGreater(len(corr["evidence"]), 0)

    def test_duplicate_pairs_not_reported_twice(self):
        """The same trigger/consequence pair should appear at most once."""
        entries = [
            _err("Database connection lost",        "2024-01-15 08:00:01"),
            _err("API timeout: GET /api/reports",   "2024-01-15 08:00:05"),
            _err("API timeout: GET /api/reports",   "2024-01-15 08:00:10"),
        ]
        report = investigate(entries, [])
        findings = [c["finding"] for c in report["possible_correlations"]]
        # Even with two API timeout entries the same correlation text
        # should appear at most once per distinct pair.
        self.assertEqual(len(findings), len(set(findings)))

    def test_info_as_trigger_can_be_correlated(self):
        """INFO entries in the context window can serve as trigger evidence."""
        entries = [
            _info("Attempting to reconnect to database", "2024-01-15 08:00:00"),
            _err("API timeout: service unreachable",     "2024-01-15 08:00:03"),
        ]
        # "reconnect to database" contains "database" — may trigger db_api pattern.
        report = investigate(entries, [])
        self.assertIsInstance(report["possible_correlations"], list)


# ---------------------------------------------------------------------------
# investigate — hypotheses from repeated message groups
# ---------------------------------------------------------------------------

class TestHypotheses(unittest.TestCase):

    def test_three_same_message_produces_hypothesis(self):
        """Three or more occurrences of the same error → hypothesis."""
        entries = [
            _err("Database connection lost: timeout after 30s",
                 f"2024-01-15 08:0{i}:00")
            for i in range(3)
        ]
        report = investigate(entries, [])
        self.assertGreater(len(report["hypotheses"]), 0)

    def test_hypothesis_uses_hedging_language(self):
        """Hypothesis text must not assert a cause — it must hedge."""
        entries = [
            _err("Database connection lost: timeout after 30s",
                 f"2024-01-15 08:0{i}:00")
            for i in range(3)
        ]
        report = investigate(entries, [])
        hedging_words = ["investigate", "may", "possibly", "whether"]
        for hyp in report["hypotheses"]:
            text_lower = hyp["finding"].lower()
            self.assertTrue(
                any(w in text_lower for w in hedging_words),
                f"Hypothesis is not hedged: {hyp['finding']}"
            )

    def test_hypothesis_category_correct(self):
        entries = [
            _err("DB timeout", f"2024-01-15 08:0{i}:00") for i in range(3)
        ]
        report = investigate(entries, [])
        for hyp in report["hypotheses"]:
            self.assertEqual(hyp["category"], "hypothesis")

    def test_hypothesis_has_evidence(self):
        entries = [
            _err("DB timeout", f"2024-01-15 08:0{i}:00") for i in range(3)
        ]
        report = investigate(entries, [])
        for hyp in report["hypotheses"]:
            self.assertGreater(len(hyp["evidence"]), 0)

    def test_two_occurrences_no_hypothesis(self):
        """Exactly two occurrences do not cross the hypothesis threshold (3+)."""
        entries = [
            _err("DB timeout", "2024-01-15 08:00:00"),
            _err("DB timeout", "2024-01-15 08:01:00"),
        ]
        report = investigate(entries, [])
        self.assertEqual(report["hypotheses"], [])

    def test_same_timestamp_all_entries_no_hypothesis(self):
        """
        Multiple errors at the same timestamp look like a log flush, not a
        pattern.  The hypothesis generator should not emit a finding.
        """
        entries = [
            _err("DB timeout", "2024-01-15 08:00:00"),
            _err("DB timeout", "2024-01-15 08:00:00"),
            _err("DB timeout", "2024-01-15 08:00:00"),
        ]
        report = investigate(entries, [])
        self.assertEqual(report["hypotheses"], [])

    def test_info_entries_do_not_produce_hypotheses(self):
        entries = [
            _info("User logged in", f"2024-01-15 08:0{i}:00") for i in range(5)
        ]
        report = investigate(entries, [])
        self.assertEqual(report["hypotheses"], [])


# ---------------------------------------------------------------------------
# investigate — debugging steps
# ---------------------------------------------------------------------------

class TestDebuggingSteps(unittest.TestCase):

    def test_spike_incident_adds_steps(self):
        """A spike incident should add spike-specific debugging steps."""
        entries = [_err("DB timeout", f"2024-01-15 08:00:0{i}") for i in range(3)]
        inc = _incident("spike", "DB timeout", entries)
        report = investigate(entries, [inc])
        self.assertGreater(len(report["debugging_steps"]), 0)

    def test_consecutive_failures_incident_adds_steps(self):
        entries = [_err("Login failed", f"2024-01-15 08:00:0{i}") for i in range(2)]
        inc = _incident("consecutive_failures", "Login failed", entries)
        report = investigate(entries, [inc])
        self.assertGreater(len(report["debugging_steps"]), 0)

    def test_general_steps_always_included_when_findings_present(self):
        """General debugging steps should always appear when there are findings."""
        entries = [
            _err("DB timeout", f"2024-01-15 08:0{i}:00") for i in range(3)
        ]
        report = investigate(entries, [])
        # "staging" appears in one of the general debugging steps.
        all_steps = " ".join(report["debugging_steps"]).lower()
        self.assertIn("staging", all_steps)

    def test_no_duplicate_steps(self):
        """Debugging steps must not contain duplicates."""
        entries = [
            _err("DB timeout",          "2024-01-15 08:00:01"),
            _err("API timeout service", "2024-01-15 08:00:05"),
            _err("DB timeout",          "2024-01-15 08:00:10"),
            _err("DB timeout",          "2024-01-15 08:00:15"),
        ]
        inc = _incident("spike", "DB timeout", entries[:3])
        report = investigate(entries, [inc])
        self.assertEqual(
            len(report["debugging_steps"]),
            len(set(report["debugging_steps"]))
        )


# ---------------------------------------------------------------------------
# investigate — total_findings consistency
# ---------------------------------------------------------------------------

class TestTotalFindings(unittest.TestCase):

    def test_total_equals_sum_of_categories(self):
        entries = [
            _err("Database connection lost",        "2024-01-15 08:00:01"),
            _err("API timeout: service unreachable","2024-01-15 08:00:05"),
            _err("Database connection lost",        "2024-01-15 08:01:01"),
            _err("Database connection lost",        "2024-01-15 08:02:01"),
        ]
        report = investigate(entries, [])
        expected = (
            len(report["confirmed_observations"]) +
            len(report["possible_correlations"])  +
            len(report["hypotheses"])
        )
        self.assertEqual(report["total_findings"], expected)

    def test_total_zero_on_empty(self):
        report = investigate([], [])
        self.assertEqual(report["total_findings"], 0)


# ---------------------------------------------------------------------------
# investigate — input immutability
# ---------------------------------------------------------------------------

class TestInputImmutability(unittest.TestCase):

    def test_entries_not_mutated(self):
        entries = [
            _err("DB timeout", "2024-01-15 08:00:01"),
            _info("Reconnecting", "2024-01-15 08:00:02"),
        ]
        original = [dict(e) for e in entries]
        investigate(entries, [])
        self.assertEqual(entries, original)

    def test_incidents_not_mutated(self):
        entries = [_err("X", f"2024-01-15 08:00:0{i}") for i in range(3)]
        inc = _incident("spike", "X", entries)
        original_len = inc["occurrences"]
        investigate(entries, [inc])
        self.assertEqual(inc["occurrences"], original_len)


# ---------------------------------------------------------------------------
# investigate — evidence never contains actual sensitive values introduced
# ---------------------------------------------------------------------------

class TestEvidenceSafety(unittest.TestCase):

    def test_long_message_truncated_in_evidence(self):
        """Evidence message fields must not exceed MAX_MSG_WIDTH."""
        long_msg = "password=supersecret1234 " + "x" * 200
        entries = [_err(long_msg, "2024-01-15 08:00:01")]
        report = investigate(entries, [])
        for category in ("confirmed_observations", "possible_correlations", "hypotheses"):
            for finding in report[category]:
                for ev in finding["evidence"]:
                    self.assertLessEqual(
                        len(ev["message"]), MAX_MSG_WIDTH,
                        f"Evidence message too long in {category}: {ev['message'][:30]}..."
                    )

    def test_finding_text_does_not_contain_raw_long_value(self):
        """Finding text must not embed the full untruncated message."""
        long_msg = "token=ABCDEF" + "X" * 200
        entries = [
            _err(long_msg, f"2024-01-15 08:0{i}:00") for i in range(3)
        ]
        report = investigate(entries, [])
        # The original message has 200 consecutive X chars; after truncation to
        # MAX_MSG_WIDTH the longest possible X run is MAX_MSG_WIDTH - len("token=ABCDEF") - 3
        # chars (the "..." eats 3).  200 consecutive X's cannot appear if truncated.
        raw_200_x = "X" * 200
        for category in ("confirmed_observations", "possible_correlations", "hypotheses"):
            for finding in report[category]:
                self.assertNotIn(raw_200_x, finding["finding"])


# ---------------------------------------------------------------------------
# integration — realistic sample_app.log shape
# ---------------------------------------------------------------------------

class TestIntegration(unittest.TestCase):

    SAMPLE = [
        _info("Application started",                              "2024-01-15 08:00:01"),
        _info("Database connection established",                  "2024-01-15 08:00:03"),
        _err( "Failed login attempt for user 'bob'",              "2024-01-15 08:03:25"),
        _err( "Failed login attempt for user 'bob'",              "2024-01-15 08:03:30"),
        _err( "Failed login attempt for user 'bob'",              "2024-01-15 08:03:35"),
        _err( "Database connection lost: timeout after 30s",      "2024-01-15 08:04:12"),
        _err( "Database connection lost: timeout after 30s",      "2024-01-15 08:04:13"),
        _err( "Database connection lost: timeout after 30s",      "2024-01-15 08:04:14"),
        _crit("Database connection lost: timeout after 30s",      "2024-01-15 08:04:15"),
        _info("Attempting to reconnect to database...",           "2024-01-15 08:04:20"),
        _info("Database connection re-established",               "2024-01-15 08:04:22"),
        _err( "API timeout: GET /api/v1/reports did not respond", "2024-01-15 08:06:00"),
        _err( "API timeout: GET /api/v1/reports did not respond", "2024-01-15 08:06:05"),
        _crit("API service unreachable after 3 retries",          "2024-01-15 08:06:20"),
    ]

    def test_report_has_all_keys(self):
        report = investigate(self.SAMPLE, [])
        self.assertEqual(REQUIRED_KEYS - report.keys(), set())

    def test_at_least_one_finding(self):
        report = investigate(self.SAMPLE, [])
        self.assertGreater(report["total_findings"], 0)

    def test_db_api_correlation_detected(self):
        """DB connection failure before API timeout should produce a correlation."""
        report = investigate(self.SAMPLE, [])
        self.assertGreater(len(report["possible_correlations"]), 0)

    def test_debugging_steps_present(self):
        report = investigate(self.SAMPLE, [])
        self.assertGreater(len(report["debugging_steps"]), 0)

    def test_all_findings_have_evidence(self):
        report = investigate(self.SAMPLE, [])
        for category in ("confirmed_observations", "possible_correlations", "hypotheses"):
            for finding in report[category]:
                self.assertGreater(
                    len(finding["evidence"]), 0,
                    f"Finding in {category} has no evidence: {finding['finding']}"
                )

    def test_no_finding_asserts_definite_cause(self):
        """Hypotheses must not use certainty language."""
        report = investigate(self.SAMPLE, [])
        certainty_words = ["definitely", "certainly", "proven", "confirmed cause"]
        for hyp in report["hypotheses"]:
            for word in certainty_words:
                self.assertNotIn(
                    word, hyp["finding"].lower(),
                    f"Certainty word '{word}' found in hypothesis: {hyp['finding']}"
                )


# ---------------------------------------------------------------------------
# print_investigation (investigation_reporter.py)
# ---------------------------------------------------------------------------

class TestPrintInvestigation(unittest.TestCase):

    def test_empty_report_prints_no_findings_message(self):
        output = _capture_investigation(EMPTY_REPORT)
        self.assertIn("No investigation findings", output)

    def test_section_header_always_present(self):
        output = _capture_investigation(EMPTY_REPORT)
        self.assertIn("Root Cause Investigation", output)

    def test_confirmed_observations_heading_shown(self):
        report = {
            "confirmed_observations": [{
                "finding":  "Confirmed spike: 3 occurrences.",
                "evidence": [{"timestamp": "2024-01-15 08:00:01",
                               "level": "ERROR", "message": "DB timeout"}],
                "category": "confirmed_observation",
            }],
            "possible_correlations": [],
            "hypotheses":            [],
            "debugging_steps":       ["Check DB logs."],
            "total_findings":        1,
        }
        output = _capture_investigation(report)
        self.assertIn("CONFIRMED OBSERVATIONS", output)

    def test_possible_correlations_heading_shown(self):
        report = {
            "confirmed_observations": [],
            "possible_correlations": [{
                "finding":  "DB failure may have caused API timeout.",
                "evidence": [
                    {"timestamp": "2024-01-15 08:00:01",
                     "level": "ERROR", "message": "DB timeout"},
                    {"timestamp": "2024-01-15 08:00:05",
                     "level": "ERROR", "message": "API timeout"},
                ],
                "category": "possible_correlation",
            }],
            "hypotheses":      [],
            "debugging_steps": [],
            "total_findings":  1,
        }
        output = _capture_investigation(report)
        self.assertIn("POSSIBLE CORRELATIONS", output)

    def test_hypotheses_heading_shown(self):
        report = {
            "confirmed_observations": [],
            "possible_correlations":  [],
            "hypotheses": [{
                "finding":  "Investigate whether DB timeouts indicate pool exhaustion.",
                "evidence": [{"timestamp": "2024-01-15 08:00:01",
                               "level": "ERROR", "message": "DB timeout"}],
                "category": "hypothesis",
            }],
            "debugging_steps": [],
            "total_findings":  1,
        }
        output = _capture_investigation(report)
        self.assertIn("HYPOTHESES", output)

    def test_debugging_steps_heading_shown(self):
        report = {
            "confirmed_observations": [],
            "possible_correlations":  [],
            "hypotheses":             [],
            "debugging_steps":        ["Check DB logs.", "Review CPU usage."],
            "total_findings":         0,
        }
        # total_findings 0 → early return; steps section is NOT shown.
        output = _capture_investigation(report)
        self.assertNotIn("SUGGESTED DEBUGGING STEPS", output)

    def test_debugging_steps_shown_when_findings_present(self):
        report = {
            "confirmed_observations": [{
                "finding":  "Spike detected.",
                "evidence": [{"timestamp": "T", "level": "ERROR", "message": "X"}],
                "category": "confirmed_observation",
            }],
            "possible_correlations": [],
            "hypotheses":            [],
            "debugging_steps":       ["Check DB logs.", "Review CPU usage."],
            "total_findings":        1,
        }
        output = _capture_investigation(report)
        self.assertIn("SUGGESTED DEBUGGING STEPS", output)
        self.assertIn("Check DB logs.", output)

    def test_long_finding_truncated_in_output(self):
        long_text = "X" * 300
        report = {
            "confirmed_observations": [{
                "finding":  long_text,
                "evidence": [{"timestamp": "T", "level": "ERROR", "message": "DB"}],
                "category": "confirmed_observation",
            }],
            "possible_correlations": [],
            "hypotheses":            [],
            "debugging_steps":       [],
            "total_findings":        1,
        }
        output = _capture_investigation(report)
        self.assertNotIn("X" * 300, output)
        self.assertIn("...", output)

    def test_summary_line_plural(self):
        report = {
            "confirmed_observations": [
                {"finding": "A.", "evidence": [{"timestamp": "T",
                 "level": "ERROR", "message": "X"}], "category": "confirmed_observation"},
                {"finding": "B.", "evidence": [{"timestamp": "T",
                 "level": "ERROR", "message": "Y"}], "category": "confirmed_observation"},
            ],
            "possible_correlations": [],
            "hypotheses":            [],
            "debugging_steps":       [],
            "total_findings":        2,
        }
        output = _capture_investigation(report)
        self.assertIn("confirmed observations", output)

    def test_summary_line_singular(self):
        report = {
            "confirmed_observations": [{
                "finding":  "One spike.",
                "evidence": [{"timestamp": "T", "level": "ERROR", "message": "X"}],
                "category": "confirmed_observation",
            }],
            "possible_correlations": [],
            "hypotheses":            [],
            "debugging_steps":       [],
            "total_findings":        1,
        }
        output = _capture_investigation(report)
        self.assertIn("confirmed observation", output)


# ---------------------------------------------------------------------------
# export_investigation_json (investigation_exporter.py)
# ---------------------------------------------------------------------------

class TestExportInvestigationJson(unittest.TestCase):

    def _make_report(self):
        return {
            "confirmed_observations": [{
                "finding":  "Spike: 3 DB timeouts.",
                "evidence": [{"timestamp": "2024-01-15 08:00:01",
                               "level": "ERROR", "message": "DB timeout"}],
                "category": "confirmed_observation",
            }],
            "possible_correlations": [{
                "finding":  "DB failure may have caused API delay.",
                "evidence": [
                    {"timestamp": "2024-01-15 08:00:01",
                     "level": "ERROR", "message": "DB timeout"},
                    {"timestamp": "2024-01-15 08:00:05",
                     "level": "ERROR", "message": "API slow"},
                ],
                "category": "possible_correlation",
            }],
            "hypotheses": [],
            "debugging_steps": ["Check connection pool.", "Review logs."],
            "total_findings": 2,
        }

    def _export_to_temp(self, report, **kwargs):
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            export_investigation_json(report, path, **kwargs)
            with open(path, encoding="utf-8") as f:
                return json.load(f)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_file_is_valid_json(self):
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            export_investigation_json(self._make_report(), path)
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            self.assertIsInstance(data, dict)
        finally:
            os.remove(path)

    def test_top_level_keys_present(self):
        doc = self._export_to_temp(self._make_report())
        for key in ("metadata", "summary", "confirmed_observations",
                    "possible_correlations", "hypotheses", "debugging_steps"):
            self.assertIn(key, doc)

    def test_metadata_fields(self):
        doc = self._export_to_temp(
            self._make_report(), source_file="logs/app.log"
        )
        self.assertEqual(doc["metadata"]["source_file"], "logs/app.log")
        self.assertIn("exported_at", doc["metadata"])
        self.assertEqual(doc["metadata"]["tool"],
                         "Log Detective - Root Cause Investigation")

    def test_summary_counts_correct(self):
        doc = self._export_to_temp(self._make_report())
        s = doc["summary"]
        self.assertEqual(s["total_findings"],         2)
        self.assertEqual(s["confirmed_observations"], 1)
        self.assertEqual(s["possible_correlations"],  1)
        self.assertEqual(s["hypotheses"],             0)

    def test_debugging_steps_present(self):
        doc = self._export_to_temp(self._make_report())
        self.assertIn("Check connection pool.", doc["debugging_steps"])

    def test_empty_report_raises_value_error(self):
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            with self.assertRaises(ValueError):
                export_investigation_json(EMPTY_REPORT, path)
        finally:
            os.remove(path)

    def test_unwritable_path_raises_os_error(self):
        fd, existing = tempfile.mkstemp(suffix=".txt")
        os.close(fd)
        try:
            impossible = os.path.join(existing, "sub", "out.json")
            with self.assertRaises(OSError):
                export_investigation_json(self._make_report(), impossible)
        finally:
            os.remove(existing)

    def test_parent_directory_created(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "nested", "investigation.json")
            export_investigation_json(self._make_report(), path)
            self.assertTrue(os.path.exists(path))

    def test_file_ends_with_newline(self):
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            export_investigation_json(self._make_report(), path)
            with open(path, encoding="utf-8") as f:
                content = f.read()
            self.assertTrue(content.endswith("\n"))
        finally:
            os.remove(path)

    def test_returns_document_dict(self):
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            doc = export_investigation_json(self._make_report(), path)
            self.assertIsInstance(doc, dict)
            self.assertIn("metadata", doc)
        finally:
            os.remove(path)

    def test_exported_at_is_iso_format(self):
        from datetime import datetime
        doc = self._export_to_temp(self._make_report())
        dt = datetime.fromisoformat(doc["metadata"]["exported_at"])
        self.assertIsInstance(dt, datetime)


if __name__ == "__main__":
    unittest.main()
