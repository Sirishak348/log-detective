"""
tests/test_reporter.py
----------------------
Unit tests for log_detective/reporter.py.

The reporter prints to stdout. Tests capture that output with
io.StringIO and unittest.mock.patch so nothing goes to the terminal
during the test run.

Run from the project root:
    python -m unittest discover -s tests -v
"""

import unittest
from io import StringIO
from unittest.mock import patch

from log_detective.reporter import _make_bar, _truncate, print_report


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _capture(results):
    """Run print_report and return the printed output as a string."""
    with patch("sys.stdout", new_callable=StringIO) as mock_out:
        print_report(results)
        return mock_out.getvalue()


NORMAL_RESULTS = {
    "empty":         False,
    "no_parseable":  False,
    "filepath":      "logs/sample.log",
    "total_lines":   4,
    "total_entries": 4,
    "skipped":       0,
    "counts":        {"INFO": 2, "WARNING": 1, "ERROR": 1, "CRITICAL": 0},
    "error_entries": [
        {"timestamp": "2024-01-15 08:00:03", "level": "ERROR",    "message": "DB timeout"},
    ],
    "repeated":      [],
    "top_error":     (None, 0),
}


# ---------------------------------------------------------------------------
# _make_bar
# ---------------------------------------------------------------------------

class TestMakeBar(unittest.TestCase):

    def test_full_bar(self):
        """count == total should fill the entire bar."""
        bar = _make_bar(10, 10, width=10)
        self.assertEqual(bar, "##########")

    def test_empty_bar(self):
        """count == 0 should give an all-dot bar."""
        bar = _make_bar(0, 10, width=10)
        self.assertEqual(bar, "..........")

    def test_zero_total_no_crash(self):
        """total == 0 should not raise and should return an all-dot bar."""
        bar = _make_bar(0, 0, width=10)
        self.assertEqual(bar, "..........")

    def test_bar_length_is_always_width(self):
        """Bar string length should always equal the width parameter."""
        for count in range(0, 11):
            bar = _make_bar(count, 10, width=10)
            self.assertEqual(len(bar), 10)

    def test_half_bar(self):
        """count == total/2 should produce a half-filled bar."""
        bar = _make_bar(5, 10, width=10)
        self.assertEqual(bar, "#####.....")


# ---------------------------------------------------------------------------
# _truncate
# ---------------------------------------------------------------------------

class TestTruncate(unittest.TestCase):

    def test_short_string_unchanged(self):
        """Strings within the limit should pass through unmodified."""
        self.assertEqual(_truncate("short", 20), "short")

    def test_exact_length_unchanged(self):
        """A string exactly at the limit should not be truncated."""
        s = "x" * 20
        self.assertEqual(_truncate(s, 20), s)

    def test_long_string_truncated(self):
        """A string over the limit should be cut and end with '...'."""
        s = "x" * 50
        result = _truncate(s, 20)
        self.assertTrue(result.endswith("..."))
        self.assertEqual(len(result), 20)

    def test_truncated_length_matches_max(self):
        """Truncated result length must equal max_width exactly."""
        result = _truncate("a" * 200, 120)
        self.assertEqual(len(result), 120)


# ---------------------------------------------------------------------------
# print_report — empty file
# ---------------------------------------------------------------------------

class TestPrintReportEmpty(unittest.TestCase):

    def test_empty_message_shown(self):
        """An empty-file result should print the empty-file notice."""
        results = {"empty": True, "filepath": "logs/empty.log"}
        output = _capture(results)
        self.assertIn("empty", output.lower())

    def test_filepath_shown(self):
        """The filepath should appear in the empty-file report."""
        results = {"empty": True, "filepath": "logs/empty.log"}
        output = _capture(results)
        self.assertIn("logs/empty.log", output)

    def test_no_severity_section_in_empty_report(self):
        """The severity breakdown section should not appear for empty files."""
        results = {"empty": True, "filepath": "logs/empty.log"}
        output = _capture(results)
        self.assertNotIn("Severity", output)


# ---------------------------------------------------------------------------
# print_report — no parseable entries
# ---------------------------------------------------------------------------

class TestPrintReportNoParseable(unittest.TestCase):

    def test_no_parseable_message_shown(self):
        """An all-malformed result should include a 'no parseable' notice."""
        results = {
            "empty":        False,
            "no_parseable": True,
            "filepath":     "logs/bad.log",
            "total_lines":  3,
            "skipped":      3,
        }
        output = _capture(results)
        self.assertIn("No parseable", output)

    def test_expected_format_hint_shown(self):
        """The report should tell the user what format is expected."""
        results = {
            "empty":        False,
            "no_parseable": True,
            "filepath":     "logs/bad.log",
            "total_lines":  3,
            "skipped":      3,
        }
        output = _capture(results)
        self.assertIn("YYYY-MM-DD", output)


# ---------------------------------------------------------------------------
# print_report — normal results
# ---------------------------------------------------------------------------

class TestPrintReportNormal(unittest.TestCase):

    def test_header_present(self):
        """The report header should always appear."""
        output = _capture(NORMAL_RESULTS)
        self.assertIn("LOG DETECTIVE", output)

    def test_filepath_shown(self):
        output = _capture(NORMAL_RESULTS)
        self.assertIn("logs/sample.log", output)

    def test_severity_counts_shown(self):
        """All four severity levels should appear in the breakdown."""
        output = _capture(NORMAL_RESULTS)
        for level in ("INFO", "WARNING", "ERROR", "CRITICAL"):
            self.assertIn(level, output)

    def test_error_message_shown(self):
        """ERROR entries should appear in the matching entries section."""
        output = _capture(NORMAL_RESULTS)
        self.assertIn("DB timeout", output)

    def test_no_repeated_message_shown(self):
        """When there are no repeated errors the section says so."""
        output = _capture(NORMAL_RESULTS)
        self.assertIn("No repeated error messages detected", output)

    def test_no_top_error_message_shown(self):
        """When top_error is (None, 0) the section says no repeated errors."""
        output = _capture(NORMAL_RESULTS)
        self.assertIn("No repeated errors found", output)

    def test_singular_entry_grammar(self):
        """'1 valid entry' should use the singular form, not 'entries'."""
        results = dict(NORMAL_RESULTS)
        results["total_entries"] = 1
        results["counts"] = {"INFO": 1, "WARNING": 0, "ERROR": 0, "CRITICAL": 0}
        results["error_entries"] = []
        output = _capture(results)
        self.assertIn("1 valid entry", output)

    def test_plural_entries_grammar(self):
        """'2 valid entries' should use the plural form."""
        output = _capture(NORMAL_RESULTS)
        self.assertIn("valid entries", output)

    def test_long_message_truncated(self):
        """A message longer than MAX_MSG_WIDTH should be truncated in output."""
        results = dict(NORMAL_RESULTS)
        long_msg = "X" * 200
        results["error_entries"] = [
            {"timestamp": "2024-01-15 08:00:00", "level": "ERROR", "message": long_msg}
        ]
        output = _capture(results)
        self.assertIn("...", output)
        self.assertNotIn("X" * 200, output)

    def test_skipped_shown_when_nonzero(self):
        """The skipped-lines count should appear only when it is greater than zero."""
        results = dict(NORMAL_RESULTS)
        results["skipped"] = 2
        output = _capture(results)
        self.assertIn("malformed", output)

    def test_skipped_hidden_when_zero(self):
        """The skipped-lines notice must not appear when skipped is zero."""
        output = _capture(NORMAL_RESULTS)
        self.assertNotIn("malformed", output)

    def test_repeated_errors_shown(self):
        """Repeated error messages and their counts should appear."""
        results = dict(NORMAL_RESULTS)
        results["repeated"] = [("DB timeout", 3)]
        results["top_error"] = ("DB timeout", 3)
        output = _capture(results)
        self.assertIn("DB timeout", output)
        self.assertIn("x3", output)

    def test_critical_label_in_error_section(self):
        """CRITICAL entries in the error section should show the CRITICAL label."""
        results = dict(NORMAL_RESULTS)
        results["error_entries"] = [
            {"timestamp": "2024-01-15 08:00:00", "level": "CRITICAL", "message": "System down"}
        ]
        output = _capture(results)
        self.assertIn("[CRITICAL]", output)


if __name__ == "__main__":
    unittest.main()
