"""
tests/test_detector.py
----------------------
Unit tests for PhishingDetector, PatternHashMap, and WeightedScoreLinkedList.
Tests cover: normal URLs, phishing URLs, edge cases, boundary conditions,
custom data structure correctness, and score normalisation.
All tests are isolated — no database, no network, no GUI required.
"""

import unittest
from core.detector import PhishingDetector, FeatureResult
from core.hash_map import PatternHashMap
from core.score_list import WeightedScoreLinkedList


class TestPatternHashMap(unittest.TestCase):
    """
    Unit tests for the custom PatternHashMap data structure.
    Verifies insert, lookup, delete, collision handling, and iteration.
    """

    def setUp(self):
        """Create a fresh PatternHashMap before each test."""
        self.pm = PatternHashMap(size=11)   # Small prime for easy testing

    def test_insert_and_lookup_basic(self):
        """Inserting a key and looking it up returns the correct weight."""
        self.pm.insert("login", 2.5)
        self.assertEqual(self.pm.lookup("login"), 2.5)

    def test_lookup_missing_key_returns_zero(self):
        """Looking up a key that was never inserted returns 0.0 (safe default)."""
        self.assertEqual(self.pm.lookup("nonexistent"), 0.0)

    def test_insert_updates_existing_key(self):
        """Inserting the same key twice updates the weight in place."""
        self.pm.insert("secure", 1.0)
        self.pm.insert("secure", 3.0)
        self.assertEqual(self.pm.lookup("secure"), 3.0)
        self.assertEqual(len(self.pm), 1)   # Still only one entry

    def test_delete_existing_key(self):
        """Deleting an existing key removes it and returns True."""
        self.pm.insert("verify", 2.0)
        result = self.pm.delete("verify")
        self.assertTrue(result)
        self.assertEqual(self.pm.lookup("verify"), 0.0)

    def test_delete_missing_key_returns_false(self):
        """Deleting a key that does not exist returns False without error."""
        result = self.pm.delete("never_inserted")
        self.assertFalse(result)

    def test_len_tracks_count_correctly(self):
        """__len__ returns the correct count after inserts and deletes."""
        self.pm.insert("a", 1.0)
        self.pm.insert("b", 1.0)
        self.pm.insert("c", 1.0)
        self.assertEqual(len(self.pm), 3)
        self.pm.delete("b")
        self.assertEqual(len(self.pm), 2)

    def test_keys_generator_yields_all_keys(self):
        """keys() yields every inserted key exactly once."""
        inserted = {"alpha": 1.0, "beta": 2.0, "gamma": 3.0}
        for k, v in inserted.items():
            self.pm.insert(k, v)
        found = set(self.pm.keys())
        self.assertEqual(found, set(inserted.keys()))

    def test_invalid_size_raises_valueerror(self):
        """Constructing a PatternHashMap with size < 1 raises ValueError."""
        with self.assertRaises(ValueError):
            PatternHashMap(size=0)


class TestWeightedScoreLinkedList(unittest.TestCase):
    """
    Unit tests for the WeightedScoreLinkedList data structure.
    Verifies append, total_score, to_list, tail pointer O(1) append, and clear.
    """

    def setUp(self):
        """Create a fresh WeightedScoreLinkedList before each test."""
        self.ll = WeightedScoreLinkedList()

    def test_empty_list_has_zero_total(self):
        """A newly created list has zero total score and zero length."""
        self.assertEqual(self.ll.total_score(), 0.0)
        self.assertEqual(len(self.ll), 0)

    def test_append_single_node_and_retrieve(self):
        """Appending one node and calling to_list returns that node's data."""
        self.ll.append("ip_as_host", value=1, weight=3.0, contribution=3.0)
        result = self.ll.to_list()
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["name"], "ip_as_host")
        self.assertAlmostEqual(result[0]["weight"], 3.0)

    def test_total_score_sums_contributions(self):
        """total_score() returns the sum of all node contributions."""
        self.ll.append("f1", value=1, weight=2.0, contribution=2.0)
        self.ll.append("f2", value=1, weight=3.0, contribution=3.0)
        self.assertAlmostEqual(self.ll.total_score(), 5.0)

    def test_clear_resets_list(self):
        """clear() resets head, tail, size to empty state."""
        self.ll.append("f1", value=1, weight=1.0, contribution=1.0)
        self.ll.clear()
        self.assertEqual(len(self.ll), 0)
        self.assertEqual(self.ll.total_score(), 0.0)
        self.assertEqual(self.ll.to_list(), [])


class TestPhishingDetector(unittest.TestCase):
    """
    Unit tests for the PhishingDetector four-phase analysis engine.
    Tests cover: safe URLs, clear phishing URLs, boundary conditions, edge cases.
    """

    def setUp(self):
        """Create a single PhishingDetector instance reused across all tests."""
        self.detector = PhishingDetector()

    def test_safe_url_scores_low(self):
        """A well-known legitimate HTTPS URL should receive a low score (Safe)."""
        result = self.detector.analyse("https://www.bbc.co.uk/news")
        self.assertLessEqual(result.score, 30)
        self.assertEqual(result.classification, "Safe")

    def test_clear_phishing_url_scores_high(self):
        """A URL with multiple strong phishing indicators should score above 30 (Suspicious/Phishing)."""
        result = self.detector.analyse("http://192.168.1.1/webscr/login?cmd=verify&password=1&account=suspend")
        self.assertGreater(result.score, 30)
        self.assertIn(result.classification, ["Suspicious", "Phishing"])

    def test_ip_address_hostname_triggers_feature(self):
        """A URL with an IP address as hostname should trigger ip_as_host feature."""
        result = self.detector.analyse("http://192.168.1.1/login")
        self.assertIn("ip_as_host", result.triggered_feature_names())

    def test_https_absence_triggers_feature(self):
        """A plain http:// URL should trigger the no_https feature."""
        result = self.detector.analyse("http://example.com")
        self.assertIn("no_https", result.triggered_feature_names())

    def test_suspicious_tld_triggers_feature(self):
        """A .tk domain should trigger the suspicious_tld feature."""
        result = self.detector.analyse("https://somefakesite.tk/index.html")
        self.assertIn("suspicious_tld", result.triggered_feature_names())

    def test_empty_url_raises_valueerror(self):
        """Submitting an empty string should raise ValueError."""
        with self.assertRaises(ValueError):
            self.detector.analyse("")

    def test_missing_scheme_raises_valueerror(self):
        """A URL without http:// or https:// should raise ValueError."""
        with self.assertRaises(ValueError):
            self.detector.analyse("www.google.com")

    def test_score_always_clamped_to_0_100(self):
        """Score must always be within [0, 100] regardless of input."""
        result = self.detector.analyse("http://192.168.1.1/webscr/login?cmd=verify&password=yes")
        self.assertGreaterEqual(result.score, 0.0)
        self.assertLessEqual(result.score, 100.0)

    def test_https_safe_url_does_not_trigger_no_https(self):
        """An https:// URL must NOT trigger the no_https feature."""
        result = self.detector.analyse("https://legitimate-bank.com/account")
        self.assertNotIn("no_https", result.triggered_feature_names())


if __name__ == "__main__":
    unittest.main(verbosity=2)
