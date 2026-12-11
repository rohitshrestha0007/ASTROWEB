"""
test_url_detection.py - Unit tests for detection/url_detection.py (AstroWeb URL scanner).

Run from the project folder (the one containing the detection/ package):
    python -m unittest -v test_url_detection
    python -m unittest discover -v          (runs every test_*.py file)
"""

import unittest

from detection.url_detection import (
    DANGEROUS_AT,
    MAX_URL_LENGTH,
    SUSPICIOUS_AT,
    analyze_url,
)

REPORT_KEYS = {"url", "normalized_url", "domain", "risk_score", "status", "issues", "findings", "error"}
VALID_STATUSES = {"safe", "suspicious", "dangerous", "invalid"}
SEVERITIES = {"high", "medium", "low", "info"}


def codes(result: dict) -> set:
    """The finding codes in a result, e.g. {"no_https", "typosquat"}."""
    return {finding["code"] for finding in result["findings"]}


class TestSafeWebsites(unittest.TestCase):
    """Real, legitimate sites must not be flagged (false-positive guard)."""

    def test_github_is_safe_with_zero_risk(self):
        result = analyze_url("https://github.com")
        self.assertEqual(result["status"], "safe")
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["domain"], "github.com")
        self.assertEqual(result["issues"], [])

    def test_legitimate_sites_stay_safe(self):
        for url in [
            "https://www.wikipedia.org",
            "https://www.esewa.com.np",
            "https://accounts.google.com/signin",   # contains "signin" but is the real Google
            "https://medium.com/@user/post",        # "@" in the path is not the userinfo trick
            "https://pineapple.com",                # contains "apple" but is not Apple
        ]:
            with self.subTest(url=url):
                self.assertEqual(analyze_url(url)["status"], "safe")


class TestPhishingDetection(unittest.TestCase):
    """Common phishing tricks must be caught, and with the right reason."""

    def test_phishing_lookalike(self):
        result = analyze_url("http://paypa1-secure-login.xyz/verify")
        self.assertEqual(result["status"], "dangerous")
        self.assertGreaterEqual(result["risk_score"], DANGEROUS_AT)
        self.assertTrue({"typosquat", "no_https", "risky_tld"} <= codes(result))

    def test_tricks_are_detected_with_the_right_finding(self):
        cases = [
            # (url, expected status, finding code that must be present)
            ("https://esewa.com.np@192.168.4.20/login",      "dangerous",  "userinfo"),
            ("http://3232235521/admin",                      "dangerous",  "obfuscated_ip"),
            ("http://0xC0A80001/",                           "dangerous",  "obfuscated_ip"),
            ("https://paypal.com.account-update.top/signin", "dangerous",  "brand_misuse"),
            ("https://rnicrosoft.com",                       "suspicious", "typosquat"),
            ("https://xn--pple-43d.com",                     "suspicious", "punycode"),
            ("https://example.com/files/update.apk",         "suspicious", "file_download"),
            ("https://bit.ly/abc",                           "safe",       "shortener"),
        ]
        for url, expected_status, expected_code in cases:
            with self.subTest(url=url):
                result = analyze_url(url)
                self.assertEqual(result["status"], expected_status)
                self.assertIn(expected_code, codes(result))

    def test_disguised_ip_is_decoded(self):
        result = analyze_url("http://3232235521/admin")
        self.assertEqual(result["domain"], "192.168.0.1")


class TestHttpDetection(unittest.TestCase):

    def test_http_detection(self):
        result = analyze_url("http://example.com")
        self.assertGreater(result["risk_score"], 0)
        self.assertIn("no_https", codes(result))
        self.assertEqual(result["status"], "suspicious")

    def test_https_is_not_flagged(self):
        self.assertNotIn("no_https", codes(analyze_url("https://example.com")))

    def test_missing_scheme_assumes_https(self):
        result = analyze_url("example.com")
        self.assertEqual(result["normalized_url"], "https://example.com")
        self.assertIn("assumed_https", codes(result))
        self.assertEqual(result["risk_score"], 0)          # an assumption is info, not risk


class TestInvalidInput(unittest.TestCase):
    """Bad input is rejected with a message, never scored as safe or dangerous."""

    def test_invalid_url(self):
        result = analyze_url("javascript:alert(1)")
        self.assertEqual(result["status"], "invalid")

    def test_bad_inputs_are_rejected_with_a_reason(self):
        for bad in [
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "ftp://files.example.com",
            "",
            "   ",
            None,
            12345,
            "http://",
            "http://exa mple.com",
            "http://example.com:99999",
            "https://example.com/" + "a" * MAX_URL_LENGTH,
        ]:
            with self.subTest(input=repr(bad)[:40]):
                result = analyze_url(bad)
                self.assertEqual(result["status"], "invalid")
                self.assertEqual(result["risk_score"], 0)
                self.assertTrue(result["error"], "an invalid result must explain why")


class TestReportShape(unittest.TestCase):
    """Every result has the same structure, so the app and templates can rely on it."""

    SAMPLES = [
        "https://github.com",
        "http://paypa1-secure-login.xyz/verify",
        "javascript:alert(1)",
        None,
    ]

    def test_every_result_has_the_same_keys(self):
        for url in self.SAMPLES:
            with self.subTest(url=url):
                self.assertEqual(set(analyze_url(url)), REPORT_KEYS)

    def test_score_and_status_are_consistent(self):
        for url in self.SAMPLES:
            with self.subTest(url=url):
                result = analyze_url(url)
                score, status = result["risk_score"], result["status"]
                self.assertIn(status, VALID_STATUSES)
                self.assertTrue(0 <= score <= 100)
                if status == "dangerous":
                    self.assertGreaterEqual(score, DANGEROUS_AT)
                elif status == "suspicious":
                    self.assertTrue(SUSPICIOUS_AT <= score < DANGEROUS_AT)
                elif status == "safe":
                    self.assertLess(score, SUSPICIOUS_AT)

    def test_findings_are_well_formed_and_sorted(self):
        result = analyze_url("http://paypa1-secure-login.xyz/verify")
        for finding in result["findings"]:
            self.assertEqual(set(finding), {"code", "message", "severity", "points"})
            self.assertIn(finding["severity"], SEVERITIES)
        points = [f["points"] for f in result["findings"]]
        self.assertEqual(points, sorted(points, reverse=True), "most serious findings must come first")

    def test_same_input_gives_same_result(self):
        url = "http://paypa1-secure-login.xyz/verify"
        self.assertEqual(analyze_url(url), analyze_url(url))


if __name__ == "__main__":
    unittest.main(verbosity=2)