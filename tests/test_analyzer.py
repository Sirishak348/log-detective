"""
tests/test_analyzer.py
----------------------
Unit tests for log_detective/analyzer.py.

Each test class covers one function in the analyser. Tests are written
with Python's built-in unittest so no extra packages are needed.

Run from the project root:
    python -m unittest discover -s tests -v
"""

import os
import tempfile
import unittest

from log_detective.analyzer import (
    analyse,
    count_by_severity,
    find_repeated_messages,
    find_top_error,
    get_errors_and_criticals,
    parse_log_lines,
    read_log_file,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_temp_log(content, encoding="utf-8"):
    """Write content to a temporary file and return its path."""
    fd, path = tempfile.mkstemp(suffix=".log")
    with os.fdopen(fd, "w", encoding=encoding) as f:
        f.write(content)
    return path


VALID_LINES = [
    "2024-01-15 08:00:01 INFO Application started\n",
    "2024-01-15 08:00:02 WARNING High memory\n",
    "2024-01-15 08:00:03 ERROR DB timeout\n",
    "2024-01-15 08:00:04 CRITICAL Service down\n",
]

SAMPLE_ENTRIES = [
    {"timestamp": "2024-01-15 08:00:01", "level": "INFO",     "message": "Application started"},
    {"timestamp": "2024-01-15 08:00:02", "level": "WARNING",  "message": "High memory"},
    {"timestamp": "2024-01-15 08:00:03", "level": "ERROR",    "message": "DB timeout"},
    {"timestamp": "2024-01-15 08:00:04", "level": "CRITICAL", "message": "Service down"},
]


# ---------------------------------------------------------------------------
# read_log_file
# ---------------------------------------------------------------------------

class TestReadLogFile(unittest.TestCase):

    def test_reads_existing_file(self):
        """A normal file should be returned as a list of lines."""
        path = _make_temp_log("2024-01-15 08:00:00 INFO Hello\n")
        try:
            lines = read_log_file(path)
            self.assertEqual(len(lines), 1)
            self.assertIn("INFO Hello", lines[0])
        finally:
            os.remove(path)

    def test_missing_file_raises_file_not_found(self):
        """A FileNotFoundError should be raised for a non-existent path."""
        with self.assertRaises(FileNotFoundError) as ctx:
            read_log_file("/nonexistent/path/to/file.log")
        self.assertIn("Log file not found", str(ctx.exception))

    def test_bom_stripped_on_first_line(self):
        """A UTF-8 BOM at the start of the file must not break line parsing."""
        bom = "\ufeff"
        path = _make_temp_log(f"{bom}2024-01-15 08:00:00 INFO BOM line\n")
        try:
            lines = read_log_file(path)
            # After strip the BOM should be gone
            self.assertFalse(lines[0].startswith("\ufeff"))
        finally:
            os.remove(path)

    def test_empty_file_returns_empty_list(self):
        """An empty file should return an empty list (not raise)."""
        path = _make_temp_log("")
        try:
            lines = read_log_file(path)
            self.assertEqual(lines, [])
        finally:
            os.remove(path)


# ---------------------------------------------------------------------------
# parse_log_lines
# ---------------------------------------------------------------------------

class TestParseLogLines(unittest.TestCase):

    def test_valid_lines_parsed_correctly(self):
        """All four severity levels should parse into dicts."""
        entries, skipped = parse_log_lines(VALID_LINES)
        self.assertEqual(len(entries), 4)
        self.assertEqual(skipped, 0)

    def test_blank_lines_ignored(self):
        """Blank and whitespace-only lines should not be counted as skipped."""
        lines = ["   \n", "\n", "2024-01-15 08:00:00 INFO Hello\n"]
        entries, skipped = parse_log_lines(lines)
        self.assertEqual(len(entries), 1)
        self.assertEqual(skipped, 0)

    def test_malformed_lines_counted(self):
        """Lines that don't match the format increment skipped."""
        lines = [
            "not a log line\n",
            "2024-01-15 08:00:00 INFO Valid\n",
            "also bad\n",
        ]
        entries, skipped = parse_log_lines(lines)
        self.assertEqual(len(entries), 1)
        self.assertEqual(skipped, 2)

    def test_all_malformed_returns_zero_entries(self):
        """A file with no valid lines should yield empty entries."""
        lines = ["bad\n", "also bad\n"]
        entries, skipped = parse_log_lines(lines)
        self.assertEqual(entries, [])
        self.assertEqual(skipped, 2)

    def test_entry_fields_correct(self):
        """Each parsed entry should have the correct timestamp, level, message."""
        lines = ["2024-01-15 08:03:25 ERROR DB connection failed\n"]
        entries, _ = parse_log_lines(lines)
        self.assertEqual(entries[0]["timestamp"], "2024-01-15 08:03:25")
        self.assertEqual(entries[0]["level"],     "ERROR")
        self.assertEqual(entries[0]["message"],   "DB connection failed")

    def test_message_with_spaces_and_colons(self):
        """Messages containing spaces, colons and special chars should parse."""
        lines = ["2024-01-15 09:00:00 ERROR API timeout: GET /api/v1 took 5s\n"]
        entries, _ = parse_log_lines(lines)
        self.assertEqual(entries[0]["message"], "API timeout: GET /api/v1 took 5s")

    def test_unknown_level_not_parsed(self):
        """A line with an unrecognised level should be counted as skipped."""
        lines = ["2024-01-15 09:00:00 DEBUG This is debug output\n"]
        entries, skipped = parse_log_lines(lines)
        self.assertEqual(entries, [])
        self.assertEqual(skipped, 1)


# ---------------------------------------------------------------------------
# count_by_severity
# ---------------------------------------------------------------------------

class TestCountBySeverity(unittest.TestCase):

    def test_all_levels_present_in_output(self):
        """The result dict should always contain all four severity keys."""
        counts = count_by_severity([])
        self.assertIn("INFO",     counts)
        self.assertIn("WARNING",  counts)
        self.assertIn("ERROR",    counts)
        self.assertIn("CRITICAL", counts)

    def test_counts_are_correct(self):
        """Each level should be counted accurately."""
        counts = count_by_severity(SAMPLE_ENTRIES)
        self.assertEqual(counts["INFO"],     1)
        self.assertEqual(counts["WARNING"],  1)
        self.assertEqual(counts["ERROR"],    1)
        self.assertEqual(counts["CRITICAL"], 1)

    def test_empty_entries_all_zeros(self):
        """An empty entry list should produce all-zero counts."""
        counts = count_by_severity([])
        self.assertTrue(all(v == 0 for v in counts.values()))

    def test_multiple_of_same_level(self):
        """Repeated levels should accumulate correctly."""
        entries = [
            {"level": "ERROR", "message": "a"},
            {"level": "ERROR", "message": "b"},
            {"level": "INFO",  "message": "c"},
        ]
        counts = count_by_severity(entries)
        self.assertEqual(counts["ERROR"], 2)
        self.assertEqual(counts["INFO"],  1)


# ---------------------------------------------------------------------------
# get_errors_and_criticals
# ---------------------------------------------------------------------------

class TestGetErrorsAndCriticals(unittest.TestCase):

    def test_returns_only_error_and_critical(self):
        """INFO and WARNING entries should be excluded."""
        result = get_errors_and_criticals(SAMPLE_ENTRIES)
        levels = {e["level"] for e in result}
        self.assertNotIn("INFO",    levels)
        self.assertNotIn("WARNING", levels)
        self.assertIn("ERROR",    levels)
        self.assertIn("CRITICAL", levels)

    def test_empty_input_returns_empty_list(self):
        self.assertEqual(get_errors_and_criticals([]), [])

    def test_no_errors_returns_empty_list(self):
        """When only INFO and WARNING entries exist the result is empty."""
        entries = [
            {"level": "INFO",    "message": "ok"},
            {"level": "WARNING", "message": "careful"},
        ]
        self.assertEqual(get_errors_and_criticals(entries), [])


# ---------------------------------------------------------------------------
# find_repeated_messages
# ---------------------------------------------------------------------------

class TestFindRepeatedMessages(unittest.TestCase):

    def test_repeated_messages_detected(self):
        """A message appearing twice should be in the result."""
        entries = [
            {"level": "ERROR", "message": "DB timeout"},
            {"level": "ERROR", "message": "DB timeout"},
            {"level": "ERROR", "message": "Login failed"},
        ]
        repeated = find_repeated_messages(entries)
        messages = [msg for msg, _ in repeated]
        self.assertIn("DB timeout", messages)
        self.assertNotIn("Login failed", messages)

    def test_count_is_correct(self):
        """The count for a repeated message should match its occurrences."""
        entries = [{"level": "ERROR", "message": "X"}] * 5
        repeated = find_repeated_messages(entries)
        self.assertEqual(repeated[0][1], 5)

    def test_sorted_by_frequency(self):
        """Results should be ordered most-frequent first."""
        entries = [
            {"level": "ERROR", "message": "A"},
            {"level": "ERROR", "message": "B"},
            {"level": "ERROR", "message": "B"},
            {"level": "ERROR", "message": "B"},
            {"level": "ERROR", "message": "A"},
        ]
        repeated = find_repeated_messages(entries)
        self.assertEqual(repeated[0][0], "B")
        self.assertEqual(repeated[1][0], "A")

    def test_no_repeats_returns_empty(self):
        """All-unique messages should return an empty list."""
        entries = [
            {"level": "ERROR", "message": "X"},
            {"level": "ERROR", "message": "Y"},
        ]
        self.assertEqual(find_repeated_messages(entries), [])

    def test_info_messages_excluded(self):
        """INFO and WARNING messages should not appear even if repeated."""
        entries = [
            {"level": "INFO", "message": "startup"},
            {"level": "INFO", "message": "startup"},
        ]
        self.assertEqual(find_repeated_messages(entries), [])


# ---------------------------------------------------------------------------
# find_top_error
# ---------------------------------------------------------------------------

class TestFindTopError(unittest.TestCase):

    def test_returns_most_frequent(self):
        """The most common repeated error message should be returned."""
        entries = [
            {"level": "ERROR", "message": "A"},
            {"level": "ERROR", "message": "B"},
            {"level": "ERROR", "message": "B"},
        ]
        msg, count = find_top_error(entries)
        self.assertEqual(msg, "B")
        self.assertEqual(count, 2)

    def test_no_entries_returns_none(self):
        msg, count = find_top_error([])
        self.assertIsNone(msg)
        self.assertEqual(count, 0)

    def test_all_unique_returns_none(self):
        """When every error is unique (count=1) the result should be (None, 0)."""
        entries = [
            {"level": "ERROR", "message": "X"},
            {"level": "ERROR", "message": "Y"},
        ]
        msg, count = find_top_error(entries)
        self.assertIsNone(msg)
        self.assertEqual(count, 0)

    def test_only_info_returns_none(self):
        """INFO entries should not qualify as the top error."""
        entries = [
            {"level": "INFO", "message": "ok"},
            {"level": "INFO", "message": "ok"},
        ]
        msg, count = find_top_error(entries)
        self.assertIsNone(msg)
        self.assertEqual(count, 0)


# ---------------------------------------------------------------------------
# analyse  (integration — uses real temp files)
# ---------------------------------------------------------------------------

class TestAnalyse(unittest.TestCase):

    def test_normal_file(self):
        """A well-formed log file should return a full results dict."""
        content = "".join(VALID_LINES)
        path = _make_temp_log(content)
        try:
            r = analyse(path)
            self.assertFalse(r["empty"])
            self.assertFalse(r["no_parseable"])
            self.assertEqual(r["total_entries"], 4)
            self.assertEqual(r["skipped"], 0)
        finally:
            os.remove(path)

    def test_empty_file(self):
        """An empty file should return empty=True."""
        path = _make_temp_log("")
        try:
            r = analyse(path)
            self.assertTrue(r["empty"])
        finally:
            os.remove(path)

    def test_blank_lines_only(self):
        """A file of only blank lines should be treated as empty."""
        path = _make_temp_log("\n\n\n")
        try:
            r = analyse(path)
            self.assertTrue(r["empty"])
        finally:
            os.remove(path)

    def test_all_malformed(self):
        """A file where every line is malformed should return no_parseable=True."""
        path = _make_temp_log("not a log\nalso bad\n")
        try:
            r = analyse(path)
            self.assertFalse(r["empty"])
            self.assertTrue(r["no_parseable"])
            self.assertEqual(r["skipped"], 2)
        finally:
            os.remove(path)

    def test_mixed_valid_and_malformed(self):
        """Malformed lines should be counted but valid ones still parsed."""
        content = (
            "2024-01-15 08:00:00 INFO Good line\n"
            "this is garbage\n"
            "2024-01-15 08:00:01 ERROR Another good line\n"
        )
        path = _make_temp_log(content)
        try:
            r = analyse(path)
            self.assertEqual(r["total_entries"], 2)
            self.assertEqual(r["skipped"], 1)
        finally:
            os.remove(path)

    def test_missing_file_raises(self):
        """analyse() should propagate FileNotFoundError for missing files."""
        with self.assertRaises(FileNotFoundError):
            analyse("/no/such/file.log")

    def test_total_lines_excludes_blank_lines(self):
        """total_lines should count only non-empty lines."""
        content = "2024-01-15 08:00:00 INFO Hello\n\n\n"
        path = _make_temp_log(content)
        try:
            r = analyse(path)
            self.assertEqual(r["total_lines"], 1)
        finally:
            os.remove(path)

    def test_severity_counts_correct(self):
        """count_by_severity values should match the fixture entries."""
        content = "".join(VALID_LINES)
        path = _make_temp_log(content)
        try:
            r = analyse(path)
            self.assertEqual(r["counts"]["INFO"],     1)
            self.assertEqual(r["counts"]["WARNING"],  1)
            self.assertEqual(r["counts"]["ERROR"],    1)
            self.assertEqual(r["counts"]["CRITICAL"], 1)
        finally:
            os.remove(path)

    def test_whitespace_only_file_is_empty(self):
        """A file with only spaces and tabs should be treated as empty."""
        path = _make_temp_log("   \t  \n   \t  \n")
        try:
            r = analyse(path)
            self.assertTrue(r["empty"])
        finally:
            os.remove(path)

    def test_large_file_does_not_crash(self):
        """analyse() should handle a file with 5,000 lines without error."""
        lines = []
        for i in range(5_000):
            ts = f"2024-01-15 {8 + i // 3600:02d}:{(i % 3600) // 60:02d}:{i % 60:02d}"
            level = ["INFO", "WARNING", "ERROR", "CRITICAL"][i % 4]
            lines.append(f"{ts} {level} Entry {i}\n")
        content = "".join(lines)
        path = _make_temp_log(content)
        try:
            r = analyse(path)
            self.assertFalse(r["empty"])
            self.assertEqual(r["total_entries"], 5_000)
        finally:
            os.remove(path)

    def test_unicode_message_parsed_correctly(self):
        """Messages with non-ASCII characters should parse without error."""
        content = "2024-01-15 08:00:00 ERROR Données invalides: café\n"
        path = _make_temp_log(content, encoding="utf-8")
        try:
            r = analyse(path)
            self.assertFalse(r["empty"])
            self.assertEqual(r["total_entries"], 1)
        finally:
            os.remove(path)

    def test_incidents_key_present_in_results(self):
        """The 'incidents' key should always be present in a full results dict."""
        content = "".join(VALID_LINES)
        path = _make_temp_log(content)
        try:
            r = analyse(path)
            self.assertIn("incidents", r)
        finally:
            os.remove(path)

    def test_investigation_key_present_in_results(self):
        """The 'investigation' key should always be present in a full results dict."""
        content = "".join(VALID_LINES)
        path = _make_temp_log(content)
        try:
            r = analyse(path)
            self.assertIn("investigation", r)
        finally:
            os.remove(path)


if __name__ == "__main__":
    unittest.main()
