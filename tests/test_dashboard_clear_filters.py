"""
tests/test_dashboard_clear_filters.py
--------------------------------------
Unit tests for the Clear Filters button logic in dashboard.py.

Streamlit itself is not imported here; we test only the pure callback
behaviour that _clear_filters() relies on (session_state mutation) by
simulating session_state with a plain dict.

Run from the project root:
    python -m pytest tests/ -v
"""

import unittest


# ---------------------------------------------------------------------------
# Simulate the _clear_filters callback in isolation
# ---------------------------------------------------------------------------

def _make_clear_filters_callback(session_state: dict):
    """
    Returns a function equivalent to dashboard._clear_filters but operating
    on the given dict instead of st.session_state. This lets us test the
    callback logic without importing Streamlit.
    """
    def _clear_filters():
        session_state["level_filter"] = []
        session_state["keyword_filter"] = ""
    return _clear_filters


class TestClearFiltersCallback(unittest.TestCase):
    """The callback must reset both filter keys to their empty defaults."""

    def _run(self, initial_state: dict) -> dict:
        """Run the callback against initial_state and return it."""
        cb = _make_clear_filters_callback(initial_state)
        cb()
        return initial_state

    def test_level_filter_reset_to_empty_list(self):
        state = {"level_filter": ["ERROR", "CRITICAL"], "keyword_filter": ""}
        result = self._run(state)
        self.assertEqual(result["level_filter"], [])

    def test_keyword_filter_reset_to_empty_string(self):
        state = {"level_filter": [], "keyword_filter": "timeout"}
        result = self._run(state)
        self.assertEqual(result["keyword_filter"], "")

    def test_both_filters_reset_simultaneously(self):
        state = {"level_filter": ["WARNING"], "keyword_filter": "database"}
        result = self._run(state)
        self.assertEqual(result["level_filter"], [])
        self.assertEqual(result["keyword_filter"], "")

    def test_already_empty_stays_empty(self):
        """Calling the callback when filters are already clear is a no-op."""
        state = {"level_filter": [], "keyword_filter": ""}
        result = self._run(state)
        self.assertEqual(result["level_filter"], [])
        self.assertEqual(result["keyword_filter"], "")

    def test_callback_does_not_remove_other_keys(self):
        """Callback must not touch any session_state key it does not own."""
        state = {
            "level_filter": ["INFO"],
            "keyword_filter": "foo",
            "file_uploader": "some_file",
            "other_key": 42,
        }
        result = self._run(state)
        self.assertEqual(result["file_uploader"], "some_file")
        self.assertEqual(result["other_key"], 42)

    def test_level_filter_value_is_list_not_none(self):
        """After reset, level_filter must be [] (not None or any other falsy value)."""
        state = {"level_filter": ["ERROR"], "keyword_filter": ""}
        result = self._run(state)
        self.assertIsInstance(result["level_filter"], list)
        self.assertEqual(len(result["level_filter"]), 0)

    def test_keyword_filter_value_is_str_not_none(self):
        """After reset, keyword_filter must be '' (not None)."""
        state = {"level_filter": [], "keyword_filter": "crash"}
        result = self._run(state)
        self.assertIsInstance(result["keyword_filter"], str)
        self.assertEqual(result["keyword_filter"], "")

    def test_multiple_invocations_are_idempotent(self):
        """Calling the callback twice must produce the same result as once."""
        state = {"level_filter": ["CRITICAL"], "keyword_filter": "timeout"}
        cb = _make_clear_filters_callback(state)
        cb()
        cb()
        self.assertEqual(state["level_filter"], [])
        self.assertEqual(state["keyword_filter"], "")


# ---------------------------------------------------------------------------
# Button visibility logic
# ---------------------------------------------------------------------------

class TestClearFiltersButtonVisibility(unittest.TestCase):
    """
    The 'Clear filters' button must be shown only when at least one filter
    is active. We reproduce the same boolean guard used in dashboard.py:

        if level_filter or keyword_filter.strip():
            ...render button...
    """

    def _should_show(self, level_filter: list, keyword_filter: str) -> bool:
        return bool(level_filter or keyword_filter.strip())

    def test_no_filters_hides_button(self):
        self.assertFalse(self._should_show([], ""))

    def test_whitespace_keyword_hides_button(self):
        self.assertFalse(self._should_show([], "   "))

    def test_level_filter_set_shows_button(self):
        self.assertTrue(self._should_show(["ERROR"], ""))

    def test_keyword_set_shows_button(self):
        self.assertTrue(self._should_show([], "timeout"))

    def test_both_set_shows_button(self):
        self.assertTrue(self._should_show(["WARNING"], "database"))

    def test_whitespace_keyword_with_level_shows_button(self):
        self.assertTrue(self._should_show(["INFO"], "   "))

    def test_multiple_levels_shows_button(self):
        self.assertTrue(self._should_show(["INFO", "ERROR", "CRITICAL"], ""))


if __name__ == "__main__":
    unittest.main()
