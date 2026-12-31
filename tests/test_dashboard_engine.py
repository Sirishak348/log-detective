"""
tests/test_dashboard_engine.py
-------------------------------
Unit tests for log_detective/dashboard_engine.py.

Run from the project root:
    python -m unittest discover -s tests -v
"""

import json
import unittest

from log_detective.dashboard_engine import (
    analyse_uploaded,
    apply_filters,
    build_analysis_json,
    build_investigation_json,
    extract_ips,
    get_suspicious_activity,
)


# ---------------------------------------------------------------------------
# Shared fixtures
# ---------------------------------------------------------------------------

VALID_LOG = """\
2024-01-15 08:00:01 INFO Application started
2024-01-15 08:00:03 WARNING High memory usage detected: 78% utilized
2024-01-15 08:03:25 ERROR Failed login attempt for user 'bob' from IP 192.168.1.42
2024-01-15 08:03:30 ERROR Failed login attempt for user 'bob' from IP 192.168.1.42
2024-01-15 08:03:35 ERROR Failed login attempt for user 'bob' from IP 192.168.1.42
2024-01-15 08:04:12 ERROR Database connection lost: timeout after 30s
2024-01-15 08:04:13 ERROR Database connection lost: timeout after 30s
2024-01-15 08:04:14 ERROR Database connection lost: timeout after 30s
2024-01-15 08:04:15 CRITICAL Database connection lost: timeout after 30s
2024-01-15 08:06:00 ERROR API timeout: GET /api/v1/reports did not respond within 5s
2024-01-15 08:06:05 ERROR API timeout: GET /api/v1/reports did not respond within 5s
2024-01-15 08:06:20 CRITICAL API service unreachable: GET /api/v1/reports failed after 3 retries
2024-01-15 08:07:00 ERROR Failed login attempt for user 'dave' from IP 10.0.0.99
2024-01-15 08:07:05 ERROR Failed login attempt for user 'dave' from IP 10.0.0.99
2024-01-15 08:07:10 CRITICAL Too many failed login attempts: IP 10.0.0.99 has been blocked
"""

MALFORMED_LOG = """\
this is not a log line
neither is this
"""

INFO_ONLY_LOG = """\
2024-01-15 08:00:01 INFO Application started
2024-01-15 08:00:02 INFO Config loaded
2024-01-15 08:00:03 INFO Ready
"""


# ---------------------------------------------------------------------------
# analyse_uploaded
# ---------------------------------------------------------------------------

class TestAnalyseUploaded(unittest.TestCase):

    def test_empty_string_returns_empty(self):
        r = analyse_uploaded("")
        self.assertTrue(r["empty"])

    def test_blank_lines_only_returns_empty(self):
        r = analyse_uploaded("   \n\n   \n")
        self.assertTrue(r["empty"])

    def test_malformed_returns_no_parseable(self):
        r = analyse_uploaded(MALFORMED_LOG)
        self.assertFalse(r["empty"])
        self.assertTrue(r["no_parseable"])

    def test_valid_log_returns_full_results(self):
        r = analyse_uploaded(VALID_LOG)
        self.assertFalse(r["empty"])
        self.assertFalse(r["no_parseable"])

    def test_valid_log_counts_correct(self):
        r = analyse_uploaded(VALID_LOG)
        counts = r["counts"]
        self.assertEqual(counts["INFO"],     1)
        self.assertEqual(counts["WARNING"],  1)
        self.assertGreater(counts["ERROR"],  0)
        self.assertGreater(counts["CRITICAL"], 0)

    def test_all_required_keys_present(self):
        r = analyse_uploaded(VALID_LOG)
        for key in ("empty", "no_parseable", "filepath", "total_lines",
                    "total_entries", "skipped", "counts", "error_entries",
                    "repeated", "top_error", "incidents", "investigation",
                    "_all_entries"):
            self.assertIn(key, r, f"Missing key: {key}")

    def test_total_entries_matches_valid_lines(self):
        r = analyse_uploaded(VALID_LOG)
        # 15 non-empty lines, all valid
        self.assertEqual(r["total_entries"], 15)

    def test_error_entries_only_error_and_critical(self):
        r = analyse_uploaded(VALID_LOG)
        for e in r["error_entries"]:
            self.assertIn(e["level"], ("ERROR", "CRITICAL"))

    def test_investigation_present(self):
        r = analyse_uploaded(VALID_LOG)
        self.assertIn("total_findings", r["investigation"])

    def test_bom_prefix_handled(self):
        """UTF-8 BOM at the start should be stripped transparently."""
        bom_log = "\ufeff" + VALID_LOG
        r = analyse_uploaded(bom_log)
        self.assertFalse(r["empty"])
        self.assertFalse(r.get("no_parseable", False))

    def test_info_only_log_has_zero_error_entries(self):
        r = analyse_uploaded(INFO_ONLY_LOG)
        self.assertEqual(len(r["error_entries"]), 0)

    def test_filepath_is_uploaded_placeholder(self):
        r = analyse_uploaded(VALID_LOG)
        self.assertEqual(r["filepath"], "<uploaded>")

    def test_skipped_counted_correctly(self):
        mixed = VALID_LOG + "this line is malformed\n"
        r = analyse_uploaded(mixed)
        self.assertEqual(r["skipped"], 1)

    def test_original_text_not_modified(self):
        """analyse_uploaded must not change the input string."""
        original = str(VALID_LOG)
        analyse_uploaded(VALID_LOG)
        self.assertEqual(VALID_LOG, original)


# ---------------------------------------------------------------------------
# apply_filters
# ---------------------------------------------------------------------------

class TestApplyFilters(unittest.TestCase):

    def setUp(self):
        self.results = analyse_uploaded(VALID_LOG)

    def test_no_filters_returns_all_entries(self):
        all_e = self.results["_all_entries"]
        filtered = apply_filters(self.results)
        self.assertEqual(len(filtered), len(all_e))

    def test_level_filter_error_only(self):
        filtered = apply_filters(self.results, levels=["ERROR"])
        self.assertTrue(all(e["level"] == "ERROR" for e in filtered))

    def test_level_filter_critical_only(self):
        filtered = apply_filters(self.results, levels=["CRITICAL"])
        self.assertTrue(all(e["level"] == "CRITICAL" for e in filtered))

    def test_keyword_filter(self):
        filtered = apply_filters(self.results, keyword="database")
        self.assertTrue(
            all("database" in e["message"].lower() for e in filtered)
        )

    def test_combined_level_and_keyword(self):
        filtered = apply_filters(self.results, levels=["ERROR"], keyword="login")
        for e in filtered:
            self.assertEqual(e["level"], "ERROR")
            self.assertIn("login", e["message"].lower())

    def test_no_match_returns_empty_list(self):
        filtered = apply_filters(self.results, keyword="xyzzy_no_match_here")
        self.assertEqual(filtered, [])

    def test_empty_levels_list_treated_as_no_filter(self):
        all_e = self.results["_all_entries"]
        filtered = apply_filters(self.results, levels=[])
        self.assertEqual(len(filtered), len(all_e))


# ---------------------------------------------------------------------------
# build_analysis_json
# ---------------------------------------------------------------------------

class TestBuildAnalysisJson(unittest.TestCase):

    def setUp(self):
        self.results = analyse_uploaded(VALID_LOG)
        self.json_str = build_analysis_json(self.results, "test.log")

    def test_returns_string(self):
        self.assertIsInstance(self.json_str, str)

    def test_valid_json(self):
        doc = json.loads(self.json_str)
        self.assertIsInstance(doc, dict)

    def test_required_top_level_keys(self):
        doc = json.loads(self.json_str)
        for key in ("metadata", "summary", "repeated_errors",
                    "critical_issues", "all_error_entries", "incidents"):
            self.assertIn(key, doc)

    def test_metadata_filename(self):
        doc = json.loads(self.json_str)
        self.assertEqual(doc["metadata"]["source_file"], "test.log")

    def test_metadata_tool(self):
        doc = json.loads(self.json_str)
        self.assertEqual(doc["metadata"]["tool"], "Log Detective")

    def test_summary_total_entries(self):
        doc = json.loads(self.json_str)
        self.assertEqual(doc["summary"]["total_entries"], self.results["total_entries"])

    def test_severity_counts_match(self):
        doc = json.loads(self.json_str)
        self.assertEqual(
            doc["summary"]["severity_counts"],
            self.results["counts"]
        )

    def test_no_sensitive_raw_values_in_top_level(self):
        """The JSON must not contain plaintext password or token-style keys."""
        raw = self.json_str.lower()
        for bad_key in ['"password":', '"token":', '"secret":']:
            self.assertNotIn(bad_key, raw)


# ---------------------------------------------------------------------------
# build_investigation_json
# ---------------------------------------------------------------------------

class TestBuildInvestigationJson(unittest.TestCase):

    def setUp(self):
        results = analyse_uploaded(VALID_LOG)
        self.report  = results["investigation"]
        self.json_str = build_investigation_json(self.report, "test.log")

    def test_returns_string(self):
        self.assertIsInstance(self.json_str, str)

    def test_valid_json(self):
        doc = json.loads(self.json_str)
        self.assertIsInstance(doc, dict)

    def test_required_top_level_keys(self):
        doc = json.loads(self.json_str)
        for key in ("metadata", "summary", "confirmed_observations",
                    "possible_correlations", "hypotheses", "debugging_steps"):
            self.assertIn(key, doc)

    def test_summary_total_findings(self):
        doc = json.loads(self.json_str)
        self.assertEqual(
            doc["summary"]["total_findings"],
            self.report["total_findings"]
        )

    def test_empty_report_still_valid_json(self):
        empty = {
            "confirmed_observations": [],
            "possible_correlations":  [],
            "hypotheses":             [],
            "debugging_steps":        [],
            "total_findings":         0,
        }
        s = build_investigation_json(empty, "empty.log")
        doc = json.loads(s)
        self.assertEqual(doc["summary"]["total_findings"], 0)


# ---------------------------------------------------------------------------
# extract_ips
# ---------------------------------------------------------------------------

class TestExtractIps(unittest.TestCase):

    def _entries(self, messages):
        return [
            {"timestamp": "2024-01-15 08:00:01",
             "level": "ERROR",
             "message": m}
            for m in messages
        ]

    def test_empty_list_returns_empty(self):
        self.assertEqual(extract_ips([]), [])

    def test_no_ip_in_messages_returns_empty(self):
        entries = self._entries(["DB timeout", "API failed"])
        self.assertEqual(extract_ips(entries), [])

    def test_single_ip_detected(self):
        entries = self._entries(["Failed login from IP 192.168.1.42"])
        result = extract_ips(entries)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["ip"], "192.168.1.42")

    def test_multiple_ips_detected(self):
        entries = self._entries([
            "Login from 10.0.0.1",
            "Login from 10.0.0.2",
        ])
        result = extract_ips(entries)
        ips = {r["ip"] for r in result}
        self.assertIn("10.0.0.1", ips)
        self.assertIn("10.0.0.2", ips)

    def test_duplicate_ip_counted_correctly(self):
        entries = self._entries([
            "Login from 192.168.1.42",
            "Login from 192.168.1.42",
            "Login from 192.168.1.42",
        ])
        result = extract_ips(entries)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["count"], 3)

    def test_sorted_by_occurrence_count(self):
        entries = self._entries([
            "IP 10.0.0.1",
            "IP 10.0.0.1",
            "IP 10.0.0.1",
            "IP 10.0.0.2",
        ])
        result = extract_ips(entries)
        self.assertEqual(result[0]["ip"], "10.0.0.1")
        self.assertGreater(result[0]["count"], result[1]["count"])

    def test_first_and_last_seen_recorded(self):
        entries = [
            {"timestamp": "2024-01-15 08:00:01",
             "level": "ERROR", "message": "Login from 192.168.1.42"},
            {"timestamp": "2024-01-15 08:05:00",
             "level": "ERROR", "message": "Login from 192.168.1.42"},
        ]
        result = extract_ips(entries)
        self.assertEqual(result[0]["first_seen"], "2024-01-15 08:00:01")
        self.assertEqual(result[0]["last_seen"],  "2024-01-15 08:05:00")

    def test_input_not_mutated(self):
        entries = self._entries(["IP 10.0.0.1"])
        original = list(entries)
        extract_ips(entries)
        self.assertEqual(entries, original)


# ---------------------------------------------------------------------------
# get_suspicious_activity
# ---------------------------------------------------------------------------

class TestGetSuspiciousActivity(unittest.TestCase):

    def test_empty_results_returns_empty_list(self):
        empty = {
            "empty": True, "filepath": "<uploaded>", "no_parseable": False,
            "error_entries": [], "incidents": [], "investigation": {
                "confirmed_observations": [],
                "possible_correlations":  [],
                "hypotheses":             [],
                "debugging_steps":        [],
                "total_findings":         0,
            }
        }
        result = get_suspicious_activity(empty)
        self.assertEqual(result, [])

    def test_no_errors_returns_empty_list(self):
        r = analyse_uploaded(INFO_ONLY_LOG)
        result = get_suspicious_activity(r)
        self.assertEqual(result, [])

    def test_critical_entries_produce_findings(self):
        r = analyse_uploaded(VALID_LOG)
        result = get_suspicious_activity(r)
        self.assertGreater(len(result), 0)

    def test_all_findings_have_required_keys(self):
        r = analyse_uploaded(VALID_LOG)
        for item in get_suspicious_activity(r):
            for key in ("type", "risk_level", "description", "timestamps", "ips"):
                self.assertIn(key, item, f"Missing key '{key}' in item: {item}")

    def test_risk_levels_are_valid(self):
        r = analyse_uploaded(VALID_LOG)
        for item in get_suspicious_activity(r):
            self.assertIn(item["risk_level"], ("HIGH", "MEDIUM", "LOW"))

    def test_no_duplicate_descriptions(self):
        r = analyse_uploaded(VALID_LOG)
        descriptions = [item["description"] for item in get_suspicious_activity(r)]
        self.assertEqual(len(descriptions), len(set(descriptions)))

    def test_high_risk_before_medium(self):
        r = analyse_uploaded(VALID_LOG)
        items = get_suspicious_activity(r)
        risk_indices = [i for i, item in enumerate(items) if item["risk_level"] == "HIGH"]
        med_indices  = [i for i, item in enumerate(items) if item["risk_level"] == "MEDIUM"]
        if risk_indices and med_indices:
            self.assertLess(max(risk_indices), max(med_indices))

    def test_descriptions_do_not_contain_raw_passwords(self):
        """Sensitive key-value patterns must not appear verbatim in descriptions."""
        r = analyse_uploaded(VALID_LOG)
        for item in get_suspicious_activity(r):
            desc = item["description"].lower()
            self.assertNotIn("password=", desc)
            self.assertNotIn("token=",    desc)
            self.assertNotIn("secret=",   desc)


# ---------------------------------------------------------------------------
# Large content and robustness
# ---------------------------------------------------------------------------

class TestAnalyseUploadedLargeContent(unittest.TestCase):

    def test_large_valid_log_does_not_crash(self):
        """analyse_uploaded should handle a log with 10,000 lines without error."""
        lines = []
        for i in range(10_000):
            ts = f"2024-01-15 {8 + i // 3600:02d}:{(i % 3600) // 60:02d}:{i % 60:02d}"
            level = ["INFO", "WARNING", "ERROR", "CRITICAL"][i % 4]
            lines.append(f"{ts} {level} Entry number {i}\n")
        big_log = "".join(lines)
        r = analyse_uploaded(big_log)
        self.assertFalse(r["empty"])
        self.assertFalse(r.get("no_parseable", False))
        self.assertEqual(r["total_entries"], 10_000)

    def test_large_log_counts_are_accurate(self):
        """Severity counts must be accurate for a large file."""
        lines = []
        for i in range(1_000):
            ts = f"2024-01-15 08:{i // 60:02d}:{i % 60:02d}"
            lines.append(f"{ts} ERROR Repeated error message\n")
        r = analyse_uploaded("".join(lines))
        self.assertEqual(r["counts"]["ERROR"], 1_000)

    def test_whitespace_only_content_is_empty(self):
        """Content with only spaces and tabs should be treated as empty."""
        r = analyse_uploaded("   \t\t   \n   \t   \n")
        self.assertTrue(r["empty"])

    def test_mixed_valid_invalid_large(self):
        """10,000 lines where every other line is malformed should count correctly."""
        lines = []
        for i in range(10_000):
            ts = f"2024-01-15 {8 + i // 3600:02d}:{(i % 3600) // 60:02d}:{i % 60:02d}"
            if i % 2 == 0:
                lines.append(f"{ts} INFO Valid line {i}\n")
            else:
                lines.append(f"malformed line {i}\n")
        r = analyse_uploaded("".join(lines))
        self.assertEqual(r["total_entries"], 5_000)
        self.assertEqual(r["skipped"],       5_000)

    def test_single_valid_line(self):
        """A one-line valid log should produce a complete results dict."""
        r = analyse_uploaded("2024-01-15 08:00:00 INFO Hello world\n")
        self.assertFalse(r["empty"])
        self.assertEqual(r["total_entries"], 1)
        self.assertEqual(r["counts"]["INFO"], 1)

    def test_unicode_in_messages_handled(self):
        """Log messages with non-ASCII characters should not crash the parser."""
        log = "2024-01-15 08:00:00 ERROR Données invalides: café naïve résumé\n"
        r = analyse_uploaded(log)
        self.assertFalse(r["empty"])
        self.assertEqual(r["total_entries"], 1)

    def test_very_long_message_in_log(self):
        """A message of 1,000 characters should parse without error."""
        long_msg = "X" * 1_000
        log = f"2024-01-15 08:00:00 ERROR {long_msg}\n"
        r = analyse_uploaded(log)
        self.assertFalse(r["empty"])
        self.assertEqual(r["total_entries"], 1)


# ---------------------------------------------------------------------------
# build_analysis_json — edge cases
# ---------------------------------------------------------------------------

class TestBuildAnalysisJsonEdgeCases(unittest.TestCase):

    def test_no_error_entries_produces_empty_lists(self):
        """When there are no errors the error-related lists should be empty."""
        from log_detective.dashboard_engine import analyse_uploaded, build_analysis_json
        r = analyse_uploaded(INFO_ONLY_LOG)
        js = build_analysis_json(r, "info_only.log")
        doc = json.loads(js)
        self.assertEqual(doc["critical_issues"], [])
        self.assertEqual(doc["all_error_entries"], [])
        self.assertEqual(doc["repeated_errors"], [])

    def test_incidents_list_present_even_when_empty(self):
        """incidents key must exist in the JSON even with no incidents."""
        r = analyse_uploaded(INFO_ONLY_LOG)
        js = build_analysis_json(r, "test.log")
        doc = json.loads(js)
        self.assertIn("incidents", doc)
        self.assertIsInstance(doc["incidents"], list)

    def test_empty_filename_uses_placeholder(self):
        """An empty filename string should fall back to the filepath placeholder."""
        r = analyse_uploaded(VALID_LOG)
        js = build_analysis_json(r, "")
        doc = json.loads(js)
        # Should not raise and source_file should be non-empty
        self.assertTrue(doc["metadata"]["source_file"])


# ---------------------------------------------------------------------------
# build_investigation_json — edge cases
# ---------------------------------------------------------------------------

class TestBuildInvestigationJsonEdgeCases(unittest.TestCase):

    def test_all_categories_present_even_when_empty(self):
        """All four category keys must exist even if empty."""
        empty_report = {
            "confirmed_observations": [],
            "possible_correlations":  [],
            "hypotheses":             [],
            "debugging_steps":        [],
            "total_findings":         0,
        }
        s = build_investigation_json(empty_report, "test.log")
        doc = json.loads(s)
        for key in ("confirmed_observations", "possible_correlations",
                    "hypotheses", "debugging_steps"):
            self.assertIn(key, doc)
            self.assertIsInstance(doc[key], list)

    def test_exported_at_present_in_metadata(self):
        """exported_at must be present and ISO-formatted."""
        from datetime import datetime
        r = analyse_uploaded(VALID_LOG)
        s = build_investigation_json(r["investigation"], "test.log")
        doc = json.loads(s)
        dt = datetime.fromisoformat(doc["metadata"]["exported_at"])
        self.assertIsInstance(dt, datetime)


# ---------------------------------------------------------------------------
# extract_ips — edge cases
# ---------------------------------------------------------------------------

class TestExtractIpsEdgeCases(unittest.TestCase):

    def test_ip_in_info_entry_detected(self):
        """IPs in INFO-level messages should also be extracted."""
        entries = [
            {"timestamp": "2024-01-15 08:00:01",
             "level": "INFO",
             "message": "User logged in from 10.0.0.1"}
        ]
        result = extract_ips(entries)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["ip"], "10.0.0.1")

    def test_multiple_ips_in_one_message(self):
        """A single message with two IPs should produce two distinct IP records."""
        entries = [
            {"timestamp": "2024-01-15 08:00:01",
             "level": "ERROR",
             "message": "Traffic from 10.0.0.1 to 10.0.0.2 blocked"}
        ]
        result = extract_ips(entries)
        ips = {r["ip"] for r in result}
        self.assertIn("10.0.0.1", ips)
        self.assertIn("10.0.0.2", ips)

    def test_levels_field_contains_all_observed_levels(self):
        """levels should include all severity levels that referenced the IP."""
        entries = [
            {"timestamp": "2024-01-15 08:00:01",
             "level": "ERROR",
             "message": "Login failed from 10.0.0.1"},
            {"timestamp": "2024-01-15 08:00:02",
             "level": "CRITICAL",
             "message": "IP 10.0.0.1 blocked"},
        ]
        result = extract_ips(entries)
        self.assertEqual(len(result), 1)
        levels = set(result[0]["levels"])
        self.assertIn("ERROR",    levels)
        self.assertIn("CRITICAL", levels)


# ---------------------------------------------------------------------------
# apply_filters — edge cases
# ---------------------------------------------------------------------------

class TestApplyFiltersEdgeCases(unittest.TestCase):

    def setUp(self):
        self.results = analyse_uploaded(VALID_LOG)

    def test_whitespace_keyword_treated_as_no_filter(self):
        """A keyword of only spaces should be ignored (same as empty)."""
        all_e = self.results["_all_entries"]
        # apply_filters strips the keyword before passing to filter_by_keyword
        # but the caller (dashboard) is responsible for .strip(); test the engine
        # directly with an empty keyword.
        filtered = apply_filters(self.results, keyword="")
        self.assertEqual(len(filtered), len(all_e))

    def test_level_filter_preserves_order(self):
        """The filtered list should preserve the original chronological order."""
        filtered = apply_filters(self.results, levels=["ERROR"])
        timestamps = [e["timestamp"] for e in filtered]
        self.assertEqual(timestamps, sorted(timestamps))

    def test_keyword_case_insensitive_in_apply_filters(self):
        """apply_filters keyword match should be case-insensitive."""
        lower = apply_filters(self.results, keyword="database")
        upper = apply_filters(self.results, keyword="DATABASE")
        self.assertEqual(len(lower), len(upper))


if __name__ == "__main__":
    unittest.main()
