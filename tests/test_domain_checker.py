"""
test_domain_checker.py - Unit tests for detection/domain_checker.py (AstroWeb brand checker).

Run from the project folder (the one containing the detection/ package):
    python -m unittest -v test_domain_checker
    python -m unittest discover -v          (runs every test_*.py file)
"""

import unittest

from detection.domain_checker import (
    INVALID,
    LOOKALIKE,
    MATCH,
    POSSIBLE_IMPERSONATION,
    TRUSTED_DOMAINS,
    UNKNOWN,
    check_domain,
)

RESULT_KEYS = {"url", "domain", "brand_match", "official_domains", "status", "confidence", "message"}
ALL_STATUSES = {MATCH, POSSIBLE_IMPERSONATION, LOOKALIKE, UNKNOWN, INVALID}


class TestOfficialDomains(unittest.TestCase):
    """The real brand websites must be recognised as official."""

    def test_official_paypal(self):
        result = check_domain("https://paypal.com")
        self.assertEqual(result["status"], MATCH)
        self.assertEqual(result["brand_match"], "paypal")
        self.assertEqual(result["confidence"], "high")

    def test_official_google(self):
        result = check_domain("https://google.com")
        self.assertEqual(result["status"], MATCH)
        self.assertEqual(result["brand_match"], "google")

    def test_subdomains_and_country_sites_are_official(self):
        cases = [
            ("https://accounts.google.com/signin", "google"),
            ("https://google.com.np", "google"),
            ("https://www.amazon.co.uk", "amazon"),
            ("https://www.esewa.com.np", "esewa"),
            ("khalti.com", "khalti"),                      # no https:// typed
        ]
        for url, brand in cases:
            with self.subTest(url=url):
                result = check_domain(url)
                self.assertEqual(result["status"], MATCH)
                self.assertEqual(result["brand_match"], brand)

    def test_every_configured_official_domain_matches_its_brand(self):
        # Grows automatically when you add a brand to TRUSTED_DOMAINS
        for brand, domains in TRUSTED_DOMAINS.items():
            for domain in domains:
                with self.subTest(domain=domain):
                    result = check_domain(f"https://{domain}")
                    self.assertEqual((result["status"], result["brand_match"]), (MATCH, brand))


class TestImpersonation(unittest.TestCase):
    """Fake sites that use or imitate a brand name must be caught, as the right type."""

    def test_paypal_lookalike(self):
        result = check_domain("https://paypa1-secure-login.xyz")
        self.assertEqual(result["status"], LOOKALIKE)         # "1" used instead of "l"
        self.assertEqual(result["brand_match"], "paypal")
        self.assertIn("paypal.com", result["official_domains"])

    def test_real_brand_name_on_the_wrong_domain(self):
        cases = [
            ("https://paypal-login.xyz", "paypal", "high"),
            ("https://paypal.com.secure-update.top", "paypal", "high"),   # brand hidden in a subdomain
            ("https://login.khalti.com.np", "khalti", "high"),            # real site is khalti.com
            ("https://paypalsecure.net", "paypal", "medium"),             # brand glued to a phishing word
            ("https://esewa2024.com", "esewa", "medium"),                 # brand glued to a number
        ]
        for url, brand, confidence in cases:
            with self.subTest(url=url):
                result = check_domain(url)
                self.assertEqual(result["status"], POSSIBLE_IMPERSONATION)
                self.assertEqual(result["brand_match"], brand)
                self.assertEqual(result["confidence"], confidence)

    def test_lookalike_spellings_and_characters(self):
        cases = [
            ("https://g00gle.com", "google", "high"),         # zeros for o's
            ("https://rnicrosoft.com", "microsoft", "high"),  # "rn" looks like "m"
            ("https://аpple.com", "apple", "high"),           # Cyrillic "а"
            ("https://xn--pple-43d.com", "apple", "high"),    # the same, as punycode
            ("https://paypall.com", "paypal", "medium"),      # one extra letter
            ("https://faceboook.com", "facebook", "medium"),  # one extra letter
        ]
        for url, brand, confidence in cases:
            with self.subTest(url=url):
                result = check_domain(url)
                self.assertEqual(result["status"], LOOKALIKE)
                self.assertEqual(result["brand_match"], brand)
                self.assertEqual(result["confidence"], confidence)


class TestUnknownDomains(unittest.TestCase):
    """Sites with no brand connection must not be flagged (false-positive guard)."""

    def test_unknown_domain(self):
        result = check_domain("https://random-example-test.com")
        self.assertEqual(result["status"], UNKNOWN)
        self.assertIsNone(result["brand_match"])
        self.assertEqual(result["official_domains"], [])

    def test_innocent_names_are_not_linked_to_brands(self):
        for url in [
            "https://pineapple.com",                       # contains "apple"
            "https://apply.com",                           # one letter from "apple"
            "https://example.com/?r=https://paypal.com",   # brand only in the query string
            "https://1.2.3.4",                             # IP address, no name to compare
            "localhost:5000",                              # not a public domain
        ]:
            with self.subTest(url=url):
                result = check_domain(url)
                self.assertEqual(result["status"], UNKNOWN)
                self.assertIsNone(result["brand_match"])


class TestInvalidInput(unittest.TestCase):

    def test_bad_inputs_are_rejected_with_a_reason(self):
        for bad in ["javascript:alert(1)", "ftp://paypal.com", "", "   ", None, 42,
                    "http://", "http://[bad", "http://example.com:99999"]:
            with self.subTest(input=repr(bad)):
                result = check_domain(bad)
                self.assertEqual(result["status"], INVALID)
                self.assertTrue(result["message"], "an invalid result must explain why")


class TestResultShape(unittest.TestCase):
    """Every result has the same structure, so the app and templates can rely on it."""

    SAMPLES = ["https://paypal.com", "https://paypa1.com", "https://example.com", "javascript:alert(1)", None]

    def test_every_result_has_the_same_keys_and_valid_values(self):
        for url in self.SAMPLES:
            with self.subTest(url=url):
                result = check_domain(url)
                self.assertEqual(set(result), RESULT_KEYS)
                self.assertIn(result["status"], ALL_STATUSES)
                self.assertIn(result["confidence"], {"high", "medium", None})
                self.assertTrue(result["message"])

    def test_official_domains_always_match_the_brand(self):
        for url in self.SAMPLES:
            with self.subTest(url=url):
                result = check_domain(url)
                brand = result["brand_match"]
                expected = sorted(TRUSTED_DOMAINS[brand]) if brand else []
                self.assertEqual(result["official_domains"], expected)


if __name__ == "__main__":
    unittest.main(verbosity=2)