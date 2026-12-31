"""
tests/test_exporter.py
----------------------
Unit tests for log_detective/exporter.py.

Run from the project root:
    python -m unittest discover -s tests -v
"""

import json
import os
import tempfile
import unittest

from log_detective.exporter import export_json


# ---------------------------------------------------------------------------
# Shared fixtures
# ---------------------------------------------------------------------------

NORMAL_RESULTS = {
    "empty":         False,
    "no_parseable":  False,
    "filepath":      "logs/sample.log",
    "total_lines":   10,
    "total_entries": 8,
    "skipped":       2,
    "counts":        {"INFO": 4, "WARNING": 1, "ERROR": 2, "CRITICAL": 1},
    "error_entries": [
        {"timestamp": "2024-01-15 08:00:03", "level": "ERROR",    "message": "DB timeout"},
        {"timestamp": "2024-01-15 08:00:04", "level": "CRITICAL", "message": "Service down"},
        {"timestamp": "2024-01-15 08:00:05", "level": "ERROR",    "message": "Login failed"},
    ],
    "repeated": [("DB timeout", 3)],
    "top_error": ("DB timeout", 3),
}


def _export_to_temp(results, **kwargs):
    """Export to a temp file, load the JSON, delete the file, return the doc."""
    fd, path = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    try:
        export_json(results, path, **kwargs)
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    finally:
        if os.path.exists(path):
            os.remove(path)


# ---------------------------------------------------------------------------
# Document structure
# ---------------------------------------------------------------------------

class TestExportJsonStructure(unittest.TestCase):

    def setUp(self):
        self.doc = _export_to_temp(NORMAL_RESULTS)

    def test_top_level_keys_present(self):
        """The exported document must contain all required top-level keys."""
        for key in ("metadata", "summary", "filters_used",
                    "repeated_errors", "critical_issues", "filtered_entries"):
            self.assertIn(key, self.doc, f"Missing key: {key}")

    def test_metadata_fields(self):
        """metadata must include source_file, exported_at and tool."""
        meta = self.doc["metadata"]
        self.assertIn("source_file", meta)
        self.assertIn("exported_at", meta)
        self.assertIn("tool",        meta)
        self.assertEqual(meta["source_file"], "logs/sample.log")
        self.assertEqual(meta["tool"],        "Log Detective")

    def test_summary_fields(self):
        """summary must include total counts and severity distribution."""
        s = self.doc["summary"]
        self.assertEqual(s["total_lines"],    10)
        self.assertEqual(s["total_entries"],  8)
        self.assertEqual(s["skipped_lines"],  2)
        self.assertIn("severity_counts", s)

    def test_severity_counts_correct(self):
        """severity_counts in summary should match the input counts dict."""
        counts = self.doc["summary"]["severity_counts"]
        self.assertEqual(counts["INFO"],     4)
        self.assertEqual(counts["WARNING"],  1)
        self.assertEqual(counts["ERROR"],    2)
        self.assertEqual(counts["CRITICAL"], 1)

    def test_repeated_errors_correct(self):
        """repeated_errors should list each repeated message with its count."""
        repeated = self.doc["repeated_errors"]
        self.assertEqual(len(repeated), 1)
        self.assertEqual(repeated[0]["message"], "DB timeout")
        self.assertEqual(repeated[0]["count"],   3)

    def test_critical_issues_only_critical(self):
        """critical_issues must contain only CRITICAL-level entries."""
        for item in self.doc["critical_issues"]:
            self.assertEqual(item["level"], "CRITICAL")

    def test_critical_issues_count(self):
        """The correct number of CRITICAL entries should be exported."""
        self.assertEqual(len(self.doc["critical_issues"]), 1)
        self.assertEqual(self.doc["critical_issues"][0]["message"], "Service down")

    def test_filtered_entries_all_present(self):
        """filtered_entries should contain all error_entries when no filter."""
        self.assertEqual(len(self.doc["filtered_entries"]), 3)

    def test_filtered_entries_have_required_fields(self):
        """Every entry in filtered_entries must have timestamp, level, message."""
        for entry in self.doc["filtered_entries"]:
            self.assertIn("timestamp", entry)
            self.assertIn("level",     entry)
            self.assertIn("message",   entry)


# ---------------------------------------------------------------------------
# filters_used field
# ---------------------------------------------------------------------------

class TestExportFiltersUsed(unittest.TestCase):

    def test_no_filters_produces_empty_fields(self):
        """When no filters are active both levels and keyword should be empty."""
        doc = _export_to_temp(NORMAL_RESULTS)
        self.assertEqual(doc["filters_used"]["levels"],  [])
        self.assertEqual(doc["filters_used"]["keyword"], "")

    def test_level_filter_recorded(self):
        """Active level filters should appear in filters_used.levels."""
        doc = _export_to_temp(NORMAL_RESULTS, active_levels=["ERROR", "CRITICAL"])
        self.assertIn("ERROR",    doc["filters_used"]["levels"])
        self.assertIn("CRITICAL", doc["filters_used"]["levels"])

    def test_keyword_filter_recorded(self):
        """An active keyword should appear in filters_used.keyword."""
        doc = _export_to_temp(NORMAL_RESULTS, active_keyword="timeout")
        self.assertEqual(doc["filters_used"]["keyword"], "timeout")

    def test_both_filters_recorded(self):
        """Both level and keyword filters should be recorded together."""
        doc = _export_to_temp(
            NORMAL_RESULTS,
            active_levels=["ERROR"],
            active_keyword="login",
        )
        self.assertIn("ERROR", doc["filters_used"]["levels"])
        self.assertEqual(doc["filters_used"]["keyword"], "login")


# ---------------------------------------------------------------------------
# Error cases
# ---------------------------------------------------------------------------

class TestExportJsonErrors(unittest.TestCase):

    def test_empty_results_raises_value_error(self):
        """Attempting to export an empty-file result should raise ValueError."""
        empty = {"empty": True, "filepath": "logs/empty.log"}
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            with self.assertRaises(ValueError) as ctx:
                export_json(empty, path)
            self.assertIn("no parseable", str(ctx.exception).lower())
        finally:
            os.remove(path)

    def test_no_parseable_raises_value_error(self):
        """Attempting to export an all-malformed result should raise ValueError."""
        bad = {
            "empty":        False,
            "no_parseable": True,
            "filepath":     "logs/bad.log",
            "total_lines":  3,
            "skipped":      3,
        }
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            with self.assertRaises(ValueError):
                export_json(bad, path)
        finally:
            os.remove(path)

    def test_unwritable_path_raises_os_error(self):
        """A path that cannot be written should raise OSError."""
        # Use a path that descends through an existing *file* (not a directory),
        # which is impossible to open for writing on any OS.
        fd, existing_file = tempfile.mkstemp(suffix=".txt")
        os.close(fd)
        try:
            impossible_path = os.path.join(existing_file, "subdir", "out.json")
            with self.assertRaises(OSError):
                export_json(NORMAL_RESULTS, impossible_path)
        finally:
            os.remove(existing_file)


# ---------------------------------------------------------------------------
# File output
# ---------------------------------------------------------------------------

class TestExportJsonFileOutput(unittest.TestCase):

    def test_file_is_valid_json(self):
        """The exported file must parse as valid JSON without error."""
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            export_json(NORMAL_RESULTS, path)
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            self.assertIsInstance(data, dict)
        finally:
            os.remove(path)

    def test_file_ends_with_newline(self):
        """The exported file should end with a newline character."""
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            export_json(NORMAL_RESULTS, path)
            with open(path, encoding="utf-8") as f:
                content = f.read()
            self.assertTrue(content.endswith("\n"))
        finally:
            os.remove(path)

    def test_parent_directory_created(self):
        """export_json should create missing parent directories automatically."""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "subdir", "nested", "out.json")
            export_json(NORMAL_RESULTS, output_path)
            self.assertTrue(os.path.exists(output_path))

    def test_returns_document_dict(self):
        """export_json should return the document dict for testing convenience."""
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            doc = export_json(NORMAL_RESULTS, path)
            self.assertIsInstance(doc, dict)
            self.assertIn("metadata", doc)
        finally:
            os.remove(path)

    def test_exported_at_is_iso_format(self):
        """exported_at should be a valid ISO 8601 datetime string."""
        from datetime import datetime
        doc = _export_to_temp(NORMAL_RESULTS)
        # This will raise ValueError if the format is wrong
        dt = datetime.fromisoformat(doc["metadata"]["exported_at"])
        self.assertIsInstance(dt, datetime)

    def test_no_repeated_errors_exports_empty_list(self):
        """When there are no repeated errors the field should be an empty list."""
        results = dict(NORMAL_RESULTS)
        results["repeated"] = []
        doc = _export_to_temp(results)
        self.assertEqual(doc["repeated_errors"], [])

    def test_no_critical_entries_exports_empty_list(self):
        """When there are no CRITICAL entries the field should be an empty list."""
        results = dict(NORMAL_RESULTS)
        results["error_entries"] = [
            {"timestamp": "2024-01-15 08:00:03", "level": "ERROR", "message": "DB timeout"},
        ]
        doc = _export_to_temp(results)
        self.assertEqual(doc["critical_issues"], [])


if __name__ == "__main__":
    unittest.main()
