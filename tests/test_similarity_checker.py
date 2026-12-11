"""
test_similarity_checker.py - Unit tests for detection/similarity_checker.py (AstroWeb typosquatting checker).

Run from the project folder (the one containing the detection/ package):
    python -m unittest -v test_similarity_checker
    python -m unittest discover -v          (runs every test_*.py file)
"""

import unittest

from detection.similarity_checker import (
    BRANDS,
    INVALID,
    LOOKALIKE,
    NO_MATCH,
    OFFICIAL,
    calculate_similarity,
    check_brand_similarity,
    classify_typo,
    damerau_levenshtein,
    skeleton,
)

RESULT_KEYS = {"url", "domain", "possible_brand", "official_domains", "similarity",
               "technique", "status", "issues", "error"}
ALL_STATUSES = {OFFICIAL, LOOKALIKE, NO_MATCH, INVALID}


class TestOfficialSites(unittest.TestCase):
    """Real brand sites are recognised and never reported as look-alikes."""

    def test_official_paypal(self):
        result = check_brand_similarity("https://paypal.com")
        self.assertEqual(result["status"], OFFICIAL)
        self.assertEqual(result["possible_brand"], "paypal")
        self.assertEqual(result["issues"], [])

    def test_official_subdomains_and_country_sites(self):
        for url, brand in [
            ("https://www.google.com", "google"),
            ("https://accounts.google.com", "google"),
            ("https://www.esewa.com.np", "esewa"),
        ]:
            with self.subTest(url=url):
                result = check_brand_similarity(url)
                self.assertEqual((result["status"], result["possible_brand"]), (OFFICIAL, brand))


class TestLookalikes(unittest.TestCase):
    """Each typosquatting trick is caught AND named correctly."""

    def test_paypal_lookalike(self):
        result = check_brand_similarity("https://paypa1.com")
        self.assertEqual(result["status"], LOOKALIKE)
        self.assertEqual(result["possible_brand"], "paypal")
        self.assertEqual(result["similarity"], 100.0)
        self.assertEqual(result["technique"], "Digits used as letters (1 for l, 0 for o)")

    def test_google_lookalike(self):
        result = check_brand_similarity("https://gooogle.com")
        self.assertEqual(result["status"], LOOKALIKE)
        self.assertEqual(result["possible_brand"], "google")
        self.assertEqual(result["technique"], "Doubled letter")

    def test_every_technique_is_named(self):
        cases = [
            # (url, brand imitated, technique the checker must report)
            ("https://paypla.com",                "paypal",    "Swapped letters"),
            ("https://goigle.com",                "google",    "Keyboard typo (neighbouring key)"),
            ("https://gogle.com",                 "google",    "Missing letter"),
            ("https://faceboook.com",             "facebook",  "Doubled letter"),
            ("https://аpple.com",                 "apple",     "Look-alike letters from another alphabet (homograph attack)"),
            ("https://xn--pple-43d.com",          "apple",     "Look-alike letters from another alphabet (homograph attack)"),
            ("https://rnicrosoft.com",            "microsoft", "Letter combinations that look alike (rn for m, vv for w)"),
            ("https://paypal.net",                "paypal",    "Real brand name on a different domain ending"),
            ("https://paypal.com.evil.xyz",       "paypal",    "Real brand name used as a subdomain to look trustworthy"),
            ("https://paypal-login-security.com", "paypal",    "Real brand name mixed into another domain name"),
            ("https://paypalsecure.net",          "paypal",    "Brand name joined with a phishing word or number"),
            ("https://esewa2024.com",             "esewa",     "Brand name joined with a phishing word or number"),
        ]
        for url, brand, technique in cases:
            with self.subTest(url=url):
                result = check_brand_similarity(url)
                self.assertEqual(result["status"], LOOKALIKE)
                self.assertEqual(result["possible_brand"], brand)
                self.assertEqual(result["technique"], technique)
                self.assertIn(sorted(BRANDS[brand])[0], result["issues"][0])   # names the real site

    def test_exact_copies_score_higher_than_typos(self):
        exact = check_brand_similarity("https://paypa1.com")["similarity"]      # looks identical
        typo = check_brand_similarity("https://paypla.com")["similarity"]       # visibly different
        self.assertGreater(exact, typo)


class TestNoMatch(unittest.TestCase):
    """Innocent names must not be linked to brands (false-positive guard)."""

    def test_unknown_domain(self):
        result = check_brand_similarity("https://random-example-test.com")
        self.assertEqual(result["status"], NO_MATCH)
        self.assertIsNone(result["possible_brand"])
        self.assertEqual(result["similarity"], 0.0)

    def test_real_words_that_resemble_brands(self):
        for url in [
            "https://pineapple.com",   # contains "apple"
            "https://snapple.com",     # contains "apple"
            "https://apply.com",       # one letter from "apple"
            "https://maple.com",       # similar letters to "apple"
            "https://amazing.com",     # starts like "amazon"
            "https://1.2.3.4",         # IP address: no name to compare
        ]:
            with self.subTest(url=url):
                self.assertEqual(check_brand_similarity(url)["status"], NO_MATCH)


class TestInvalidInput(unittest.TestCase):

    def test_bad_inputs_are_rejected_with_a_reason(self):
        for bad in ["javascript:alert(1)", "", None, 42, "http://[bad", "http://x.com:99999"]:
            with self.subTest(input=repr(bad)):
                result = check_brand_similarity(bad)
                self.assertEqual(result["status"], INVALID)
                self.assertTrue(result["error"])


class TestSimilarityMaths(unittest.TestCase):
    """The building blocks, tested directly."""

    def test_damerau_levenshtein_counts_edits(self):
        cases = [
            ("abc", "abc", 0),
            ("paypla", "paypal", 1),       # one swap counts as ONE edit
            ("gogle", "google", 1),        # one missing letter
            ("kitten", "sitting", 3),      # classic textbook example
            ("", "abc", 3),
        ]
        for a, b, expected in cases:
            with self.subTest(a=a, b=b):
                self.assertEqual(damerau_levenshtein(a, b), expected)
                self.assertEqual(damerau_levenshtein(b, a), expected)       # order does not matter

    def test_calculate_similarity_is_between_0_and_1(self):
        self.assertEqual(calculate_similarity("abc", "abc"), 1.0)
        self.assertEqual(calculate_similarity("", "abc"), 0.0)
        self.assertEqual(calculate_similarity("GOOGLE", "google"), 1.0)     # case-insensitive
        self.assertTrue(0.0 < calculate_similarity("gooogle", "google") < 1.0)

    def test_classify_typo_names_each_kind(self):
        cases = [
            ("paypla", "paypal", "Swapped letters"),
            ("goigle", "google", "Keyboard typo (neighbouring key)"),
            ("gxogle", "google", "Replaced letter"),
            ("gooogle", "google", "Doubled letter"),
            ("googlex", "google", "Extra letter"),
            ("gogle", "google", "Missing letter"),
        ]
        for word, brand, expected in cases:
            with self.subTest(word=word):
                self.assertEqual(classify_typo(word, brand), expected)

    def test_skeleton_reveals_what_a_word_looks_like(self):
        self.assertEqual(skeleton("paypa1"), "paypal")
        self.assertEqual(skeleton("G00GLE"), "google")
        self.assertEqual(skeleton("rnicrosoft"), "microsoft")


class TestResultShape(unittest.TestCase):
    """Every result has the same structure, so the app and templates can rely on it."""

    SAMPLES = ["https://paypal.com", "https://paypa1.com", "https://example.com", "javascript:alert(1)", None]

    def test_every_result_has_the_same_keys_and_valid_values(self):
        for url in self.SAMPLES:
            with self.subTest(url=url):
                result = check_brand_similarity(url)
                self.assertEqual(set(result), RESULT_KEYS)
                self.assertIn(result["status"], ALL_STATUSES)
                self.assertTrue(0.0 <= result["similarity"] <= 100.0)
                brand = result["possible_brand"]
                self.assertEqual(result["official_domains"], sorted(BRANDS[brand]) if brand else [])

    def test_technique_and_issue_only_for_lookalikes(self):
        for url in self.SAMPLES:
            with self.subTest(url=url):
                result = check_brand_similarity(url)
                if result["status"] == LOOKALIKE:
                    self.assertTrue(result["technique"])
                    self.assertEqual(len(result["issues"]), 1)
                else:
                    self.assertIsNone(result["technique"])
                    self.assertEqual(result["issues"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)