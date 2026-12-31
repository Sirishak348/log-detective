"""
tests/test_filters.py
---------------------
Unit tests for log_detective/filters.py.

Run from the project root:
    python -m unittest discover -s tests -v
"""

import unittest

from log_detective.filters import filter_by_level, filter_by_keyword


# ---------------------------------------------------------------------------
# Shared fixture
# ---------------------------------------------------------------------------

ENTRIES = [
    {"timestamp": "2024-01-15 08:00:01", "level": "INFO",     "message": "Application started"},
    {"timestamp": "2024-01-15 08:00:02", "level": "WARNING",  "message": "High memory usage"},
    {"timestamp": "2024-01-15 08:00:03", "level": "ERROR",    "message": "Database timeout"},
    {"timestamp": "2024-01-15 08:00:04", "level": "CRITICAL", "message": "Service unreachable"},
    {"timestamp": "2024-01-15 08:00:05", "level": "ERROR",    "message": "API timeout occurred"},
    {"timestamp": "2024-01-15 08:00:06", "level": "INFO",     "message": "Reconnecting to database"},
]


# ---------------------------------------------------------------------------
# filter_by_level
# ---------------------------------------------------------------------------

class TestFilterByLevel(unittest.TestCase):

    def test_single_level_error(self):
        """Filtering on ERROR should return only ERROR entries."""
        result = filter_by_level(ENTRIES, ["ERROR"])
        self.assertTrue(all(e["level"] == "ERROR" for e in result))
        self.assertEqual(len(result), 2)

    def test_single_level_critical(self):
        """Filtering on CRITICAL should return only the CRITICAL entry."""
        result = filter_by_level(ENTRIES, ["CRITICAL"])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["level"], "CRITICAL")

    def test_single_level_info(self):
        """Filtering on INFO should return only INFO entries."""
        result = filter_by_level(ENTRIES, ["INFO"])
        self.assertTrue(all(e["level"] == "INFO" for e in result))
        self.assertEqual(len(result), 2)

    def test_multiple_levels(self):
        """ERROR and CRITICAL together should return all error-tier entries."""
        result = filter_by_level(ENTRIES, ["ERROR", "CRITICAL"])
        levels = {e["level"] for e in result}
        self.assertEqual(levels, {"ERROR", "CRITICAL"})
        self.assertEqual(len(result), 3)

    def test_all_levels_returns_all(self):
        """Passing all four levels should return the complete list."""
        result = filter_by_level(ENTRIES, ["INFO", "WARNING", "ERROR", "CRITICAL"])
        self.assertEqual(len(result), len(ENTRIES))

    def test_empty_levels_returns_empty(self):
        """An empty levels list should return an empty list."""
        result = filter_by_level(ENTRIES, [])
        self.assertEqual(result, [])

    def test_none_levels_returns_empty(self):
        """None as levels should return an empty list."""
        result = filter_by_level(ENTRIES, None)
        self.assertEqual(result, [])

    def test_case_insensitive_level_input(self):
        """Level strings should be normalised so 'error' matches ERROR."""
        result = filter_by_level(ENTRIES, ["error"])
        self.assertEqual(len(result), 2)

    def test_unknown_level_ignored(self):
        """An unrecognised level string should not cause a crash."""
        result = filter_by_level(ENTRIES, ["DEBUG"])
        self.assertEqual(result, [])

    def test_mixed_known_and_unknown_levels(self):
        """Known levels should still work when mixed with unknown ones."""
        result = filter_by_level(ENTRIES, ["DEBUG", "ERROR"])
        self.assertEqual(len(result), 2)

    def test_empty_entries_returns_empty(self):
        """An empty entry list should always return an empty list."""
        result = filter_by_level([], ["ERROR"])
        self.assertEqual(result, [])

    def test_original_list_not_mutated(self):
        """filter_by_level must not modify the input list."""
        original = list(ENTRIES)
        filter_by_level(ENTRIES, ["ERROR"])
        self.assertEqual(ENTRIES, original)


# ---------------------------------------------------------------------------
# filter_by_keyword
# ---------------------------------------------------------------------------

class TestFilterByKeyword(unittest.TestCase):

    def test_keyword_match(self):
        """Entries containing the keyword should be returned."""
        result = filter_by_keyword(ENTRIES, "timeout")
        self.assertEqual(len(result), 2)

    def test_keyword_case_insensitive(self):
        """Keyword matching should ignore case."""
        result_lower = filter_by_keyword(ENTRIES, "database")
        result_upper = filter_by_keyword(ENTRIES, "DATABASE")
        self.assertEqual(result_lower, result_upper)

    def test_keyword_partial_match(self):
        """A partial word should still match entries containing it."""
        result = filter_by_keyword(ENTRIES, "time")
        # "timeout", "Database timeout", "API timeout" all contain "time"
        self.assertGreater(len(result), 0)
        self.assertTrue(all("time" in e["message"].lower() for e in result))

    def test_no_match_returns_empty(self):
        """A keyword that matches nothing should return an empty list."""
        result = filter_by_keyword(ENTRIES, "xyzzy_no_match")
        self.assertEqual(result, [])

    def test_empty_keyword_returns_all(self):
        """An empty keyword string should return the full list unchanged."""
        result = filter_by_keyword(ENTRIES, "")
        self.assertEqual(result, ENTRIES)

    def test_none_keyword_returns_all(self):
        """None as keyword should return the full list unchanged."""
        result = filter_by_keyword(ENTRIES, None)
        self.assertEqual(result, ENTRIES)

    def test_empty_entries_returns_empty(self):
        """An empty entry list should always return an empty list."""
        result = filter_by_keyword([], "timeout")
        self.assertEqual(result, [])

    def test_original_list_not_mutated(self):
        """filter_by_keyword must not modify the input list."""
        original = list(ENTRIES)
        filter_by_keyword(ENTRIES, "timeout")
        self.assertEqual(ENTRIES, original)

    def test_single_character_keyword(self):
        """A single character keyword should match any message containing it."""
        result = filter_by_keyword(ENTRIES, "e")
        self.assertTrue(len(result) > 0)

    def test_keyword_at_start_of_message(self):
        """Match when the keyword appears at the beginning of a message."""
        result = filter_by_keyword(ENTRIES, "Application")
        self.assertEqual(len(result), 1)
        self.assertIn("Application", result[0]["message"])

    def test_keyword_at_end_of_message(self):
        """Match when the keyword appears at the end of a message."""
        result = filter_by_keyword(ENTRIES, "occurred")
        self.assertEqual(len(result), 1)


# ---------------------------------------------------------------------------
# Combined: level + keyword filters chained (as main.py uses them)
# ---------------------------------------------------------------------------

class TestCombinedFilters(unittest.TestCase):

    def test_level_then_keyword(self):
        """Chaining level then keyword should intersect correctly."""
        level_filtered   = filter_by_level(ENTRIES, ["ERROR"])
        keyword_filtered = filter_by_keyword(level_filtered, "timeout")
        # Both ERROR entries contain "timeout"
        self.assertEqual(len(keyword_filtered), 2)
        self.assertTrue(all(e["level"] == "ERROR" for e in keyword_filtered))

    def test_keyword_excludes_matching_level(self):
        """Keyword can further narrow a level-filtered set to zero results."""
        level_filtered   = filter_by_level(ENTRIES, ["INFO"])
        keyword_filtered = filter_by_keyword(level_filtered, "timeout")
        # INFO entries don't contain "timeout"
        self.assertEqual(keyword_filtered, [])

    def test_no_filters_applied_returns_all(self):
        """With no level and no keyword the full list passes through."""
        level_filtered   = filter_by_level(ENTRIES, None)
        # level returned [] — in main.py this path uses all_parsed directly.
        # Simulate main.py logic: no levels → use all entries.
        effective = ENTRIES if not level_filtered else level_filtered
        keyword_filtered = filter_by_keyword(effective, None)
        self.assertEqual(keyword_filtered, ENTRIES)


if __name__ == "__main__":
    unittest.main()
