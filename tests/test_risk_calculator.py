"""
Tests for AstroWeb risk_calculator.py.

Run from the project root:
    python -m unittest discover -s tests -p "test_risk_calculator.py" -v
"""

import copy
import inspect
import unittest

from detection.risk_calculator import (
    BRAND_RISK,
    DANGEROUS_AT,
    FLOOR_BRAND_PLUS_SECRETS,
    FLOOR_HIDDEN_DESTINATION,
    FLOOR_SECRET_TO_OTHER_SITE,
    SIMILARITY_BRAND_MAX,
    SOURCE_WEIGHT,
    SUSPICIOUS_AT,
    _noisy_or,
    calculate_risk,
)

HIGH_BRAND = round(BRAND_RISK[("possible_impersonation", "high")] * 100)      # 45
MEDIUM_BRAND = round(BRAND_RISK[("possible_impersonation", "medium")] * 100)  # 35


# Fake results from the other AstroWeb modules
def url_result(score=0, status="safe", findings=None):
    return {
        "risk_score": score,
        "status": status,
        "findings": findings if findings is not None else [],
        "issues": [],
    }


def finding(code, points=10, severity="medium", message=None):
    return {
        "code": code,
        "points": points,
        "severity": severity,
        "message": message or code.replace("_", " ").title(),
    }


def domain_result(status="safe", confidence="high", brand=None):
    return {
        "status": status,
        "confidence": confidence,
        "brand_match": brand,
        "message": f"Possible impersonation of {brand}." if brand else "",
    }


def similarity_result(status="safe", brand=None, similarity=0):
    return {
        "status": status,
        "possible_brand": brand,
        "similarity": similarity,
        "findings": [],
        "issues": [],
    }


def content_result(score=0, findings=None, status="safe"):
    return {
        "risk_score": score,
        "status": status,
        "findings": findings if findings is not None else [],
        "issues": [],
    }


def risk(url=None, domain=None, content=None, similarity=None):
    """
    Call calculate_risk with every optional result passed BY NAME.

    The real order is (url, domain, content, similarity). Passing them by
    position is easy to get wrong: calculate_risk(url, content) silently
    treats the content result as a DOMAIN result.
    """
    return calculate_risk(
        url_result() if url is None else url,
        domain_result=domain,
        content_result=content,
        similarity_result=similarity,
    )


IMPERSONATION = domain_result("possible_impersonation", "high", "PayPal")


class TestSignature(unittest.TestCase):

    def test_argument_order_has_not_changed(self):
        # app.py passes the four results by position in this exact order.
        names = list(inspect.signature(calculate_risk).parameters)
        self.assertEqual(names, ["url_result", "domain_result", "content_result", "similarity_result"])


class TestNoisyOr(unittest.TestCase):

    def test_no_risk_returns_zero(self):
        self.assertEqual(_noisy_or([]), 0)

    def test_one_risk(self):
        self.assertAlmostEqual(_noisy_or([0.5]), 0.5)

    def test_two_risks_combine(self):
        self.assertAlmostEqual(_noisy_or([0.5, 0.5]), 0.75)

    def test_zero_risks_change_nothing(self):
        self.assertAlmostEqual(_noisy_or([0.3, 0, 0]), 0.3)

    def test_order_does_not_matter(self):
        self.assertAlmostEqual(_noisy_or([0.2, 0.7]), _noisy_or([0.7, 0.2]))

    def test_result_never_exceeds_one(self):
        self.assertLessEqual(_noisy_or([1, 1, 1]), 1)

    def test_out_of_range_values_are_clamped(self):
        self.assertEqual(_noisy_or([-1]), 0)
        self.assertEqual(_noisy_or([2]), 1)


class TestBasicValidation(unittest.TestCase):

    def test_missing_url_result_is_invalid(self):
        result = calculate_risk(None)

        self.assertEqual(result["status"], "invalid")
        self.assertEqual(result["risk_score"], 0)
        self.assertIsNotNone(result["error"])

    def test_empty_url_result_is_invalid(self):
        self.assertEqual(calculate_risk({})["status"], "invalid")

    def test_invalid_url_status_is_invalid(self):
        result = calculate_risk({"status": "invalid", "error": "Invalid URL"})

        self.assertEqual(result["status"], "invalid")
        self.assertEqual(result["error"], "Invalid URL")

    def test_non_dictionary_url_result_is_invalid(self):
        for value in ("not a dictionary", ["list"], 123):
            with self.subTest(value=value):
                self.assertEqual(calculate_risk(value)["status"], "invalid")

    def test_invalid_url_does_not_use_other_sources(self):
        result = risk(
            url={"status": "invalid"},
            domain=IMPERSONATION,
            content=content_result(100),
        )

        self.assertEqual(result["status"], "invalid")
        self.assertEqual(result["risk_score"], 0)

    def test_inputs_are_not_changed(self):
        url = url_result(findings=[finding("typosquat", 40)])
        content = content_result(30, [finding("password_field", 15)])
        before = copy.deepcopy((url, content))

        risk(url=url, domain=IMPERSONATION, content=content)

        self.assertEqual((url, content), before)


class TestSafeResults(unittest.TestCase):

    def test_safe_url_is_safe(self):
        result = risk()

        self.assertEqual(result["status"], "safe")
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["escalations"], [])
        self.assertEqual(result["sources_used"], ["url"])

    def test_safe_url_has_low_risk_summary(self):
        self.assertIn("Low risk", risk()["summary"])

    def test_missing_content_is_reported(self):
        self.assertIn("Page content was not checked", risk()["summary"])

    def test_checked_content_is_not_reported_as_missing(self):
        self.assertNotIn("not checked", risk(content=content_result())["summary"])


class TestUrlRisk(unittest.TestCase):

    def test_url_findings_increase_risk(self):
        result = risk(url=url_result(findings=[finding("no_https", 30)]))
        self.assertGreater(result["risk_score"], 0)

    def test_url_risk_uses_source_weight(self):
        result = risk(url=url_result(findings=[finding("no_https", 100)]))
        self.assertEqual(result["breakdown"]["url"], round(100 * SOURCE_WEIGHT["url"]))

    def test_url_findings_are_returned_with_their_source(self):
        result = risk(url=url_result(findings=[finding("no_https", 20, message="HTTP connection")]))

        self.assertIn("HTTP connection", result["issues"])
        self.assertEqual(result["findings"][0]["source"], "url")

    def test_brand_findings_are_not_counted_in_url_signal(self):
        result = risk(url=url_result(findings=[finding("typosquat", 45)]))

        self.assertEqual(result["breakdown"]["url"], 0)
        self.assertEqual(result["breakdown"]["brand"], 45)

    def test_url_brand_risk_is_capped(self):
        # A huge typosquat score must not jump above the brand limit.
        result = risk(url=url_result(findings=[finding("typosquat", 100)]))
        self.assertEqual(result["breakdown"]["brand"], HIGH_BRAND)

    def test_url_score_fallback_without_findings(self):
        result = risk(url=url_result(score=50))
        self.assertEqual(result["breakdown"]["url"], round(50 * SOURCE_WEIGHT["url"]))


class TestBrandRisk(unittest.TestCase):

    def test_possible_impersonation_is_suspicious(self):
        result = risk(domain=IMPERSONATION)

        self.assertEqual(result["breakdown"]["brand"], HIGH_BRAND)
        self.assertEqual(result["status"], "suspicious")

    def test_medium_confidence_has_lower_risk(self):
        result = risk(domain=domain_result("possible_impersonation", "medium", "PayPal"))
        self.assertEqual(result["breakdown"]["brand"], MEDIUM_BRAND)

    def test_lookalike_is_suspicious(self):
        result = risk(similarity=similarity_result("lookalike", "PayPal", 100))

        self.assertEqual(result["breakdown"]["brand"], round(SIMILARITY_BRAND_MAX * 100))
        self.assertEqual(result["status"], "suspicious")
        self.assertIn("similarity", result["sources_used"])

    def test_lookalike_risk_scales_with_similarity(self):
        result = risk(similarity=similarity_result("lookalike", "PayPal", 50))
        self.assertEqual(result["breakdown"]["brand"], round(0.5 * SIMILARITY_BRAND_MAX * 100))

    def test_domain_and_similarity_brand_risks_are_not_added(self):
        result = risk(domain=IMPERSONATION, similarity=similarity_result("lookalike", "PayPal", 100))

        self.assertEqual(result["breakdown"]["brand"], HIGH_BRAND)
        self.assertEqual(result["sources_used"], ["url", "domain", "similarity"])

    def test_official_domain_is_recognized(self):
        for status in ("official", "match"):
            with self.subTest(status=status):
                result = risk(domain={"status": status, "brand_match": "Google"})

                self.assertEqual(result["official_brand"], "Google")
                self.assertEqual(result["breakdown"]["brand"], 0)
                self.assertIn("official Google", result["summary"])

    def test_official_domain_cancels_lookalike_warning(self):
        result = risk(
            domain={"status": "match", "brand_match": "PayPal"},
            similarity=similarity_result("lookalike", "PayPal", 100),
        )

        self.assertEqual(result["breakdown"]["brand"], 0)

    def test_url_brand_findings_are_counted_once(self):
        result = risk(url=url_result(findings=[finding("typosquat", 40)]), domain=IMPERSONATION)

        self.assertEqual(result["breakdown"]["brand"], HIGH_BRAND)
        self.assertEqual(result["breakdown"]["url"], 0)


class TestContentRisk(unittest.TestCase):

    def test_content_risk_uses_content_weight(self):
        result = risk(content=content_result(100))
        self.assertEqual(result["breakdown"]["content"], round(100 * SOURCE_WEIGHT["content"]))

    def test_content_findings_are_returned(self):
        result = risk(content=content_result(30, [finding("suspicious_form", 20, message="Suspicious login form")]))

        self.assertIn("Suspicious login form", result["issues"])
        self.assertEqual(result["findings"][0]["source"], "content")

    def test_content_source_is_recorded(self):
        self.assertIn("content", risk(content=content_result(20))["sources_used"])

    def test_invalid_content_is_ignored(self):
        result = risk(content=content_result(100, status="invalid"))

        self.assertEqual(result["breakdown"]["content"], 0)
        self.assertNotIn("content", result["sources_used"])

    def test_content_without_findings_uses_score(self):
        result = risk(content=content_result(50))
        self.assertEqual(result["breakdown"]["content"], round(50 * SOURCE_WEIGHT["content"]))

    def test_url_and_content_combine_with_noisy_or(self):
        result = risk(url=url_result(score=50), content=content_result(50))

        expected = round(_noisy_or([0.5 * SOURCE_WEIGHT["url"], 0.5 * SOURCE_WEIGHT["content"]]) * 100)
        self.assertEqual(result["risk_score"], expected)


class TestEscalations(unittest.TestCase):

    def assertEscalated(self, result, minimum):
        self.assertGreaterEqual(result["risk_score"], minimum)
        self.assertEqual(result["status"], "dangerous")
        self.assertTrue(result["escalations"])

    def test_data_sent_somewhere_suspicious_escalates(self):
        for code in ("secret_to_other_site", "mailto_form"):
            with self.subTest(code=code):
                result = risk(content=content_result(10, [finding(code, 10)]))
                self.assertEscalated(result, FLOOR_SECRET_TO_OTHER_SITE)

    def test_brand_and_password_or_payment_escalates(self):
        for code in ("password_field", "sensitive_fields"):
            with self.subTest(code=code):
                result = risk(domain=IMPERSONATION, content=content_result(10, [finding(code, 10)]))
                self.assertEscalated(result, FLOOR_BRAND_PLUS_SECRETS)

    def test_password_without_brand_does_not_escalate(self):
        # A normal login page (GitHub, a bank's real site) must not be called dangerous.
        result = risk(content=content_result(15, [finding("password_field", 15)]))

        self.assertEqual(result["escalations"], [])
        self.assertEqual(result["status"], "safe")

    def test_fake_brand_login_escalates(self):
        result = risk(content=content_result(10, [finding("fake_brand_login", 10)]))
        self.assertEscalated(result, FLOOR_BRAND_PLUS_SECRETS)

    def test_hidden_destination_escalates(self):
        for code in ("userinfo", "obfuscated_ip"):
            with self.subTest(code=code):
                result = risk(url=url_result(findings=[finding(code, 10)]))
                self.assertEscalated(result, FLOOR_HIDDEN_DESTINATION)

    def test_highest_floor_wins_and_every_reason_is_listed(self):
        result = risk(
            url=url_result(findings=[finding("userinfo", 10)]),
            domain=IMPERSONATION,
            content=content_result(10, [finding("password_field", 10), finding("mailto_form", 10)]),
        )

        self.assertGreaterEqual(result["risk_score"], FLOOR_BRAND_PLUS_SECRETS)
        self.assertEqual(len(result["escalations"]), 3)

    def test_floor_never_lowers_a_higher_score(self):
        result = risk(url=url_result(findings=[finding("userinfo", 100)]), content=content_result(100))
        self.assertGreater(result["risk_score"], FLOOR_HIDDEN_DESTINATION)


class TestFindingHandling(unittest.TestCase):

    def test_duplicate_messages_are_removed(self):
        result = risk(url=url_result(findings=[
            finding("no_https", 10, message="Same warning"),
            finding("risky_tld", 10, message="same warning "),
        ]))

        self.assertEqual(len(result["issues"]), 1)

    def test_findings_are_sorted_by_severity(self):
        result = risk(url=url_result(findings=[
            finding("one", 10, "low", "Low warning"),
            finding("two", 10, "high", "High warning"),
            finding("three", 10, "medium", "Medium warning"),
        ]))

        self.assertEqual([f["severity"] for f in result["findings"]], ["high", "medium", "low"])

    def test_zero_point_findings_are_not_returned(self):
        result = risk(url=url_result(findings=[finding("zero", 0, message="Zero warning")]))
        self.assertNotIn("Zero warning", result["issues"])

    def test_issues_match_findings(self):
        result = risk(url=url_result(findings=[finding("a", 10), finding("b", 15)]))
        self.assertEqual(result["issues"], [f["message"] for f in result["findings"]])

    def test_plain_text_issues_are_supported(self):
        result = calculate_risk({"status": "safe", "risk_score": 10, "issues": ["Odd page behavior."]})
        self.assertIn("Odd page behavior.", result["issues"])

    def test_malformed_findings_do_not_crash(self):
        cases = {
            "findings is None": {"status": "safe", "findings": None},
            "findings is text": {"status": "safe", "findings": "invalid"},
            "items are not dicts": {"status": "safe", "findings": ["invalid", None, 123]},
            "points is None": url_result(findings=[finding("no_https", None)]),
            "points is text": url_result(findings=[finding("no_https", "invalid")]),
            "points is negative": url_result(findings=[finding("no_https", -50)]),
            "code is not text": url_result(findings=[{"code": 123, "points": 10, "message": "x"}]),
        }
        for name, url in cases.items():
            with self.subTest(case=name):
                result = risk(url=url)
                self.assertEqual(result["status"], "safe")
                self.assertGreaterEqual(result["risk_score"], 0)

    def test_numeric_text_points_are_still_counted(self):
        result = risk(url=url_result(findings=[finding("no_https", "20")]))
        self.assertEqual(result["breakdown"]["url"], round(20 * SOURCE_WEIGHT["url"]))


class TestOutputStructure(unittest.TestCase):

    REQUIRED = {
        "risk_score", "status", "summary", "breakdown", "escalations",
        "findings", "issues", "sources_used", "official_brand", "error",
    }

    def test_required_output_keys_exist(self):
        self.assertEqual(set(risk().keys()), self.REQUIRED)
        self.assertEqual(set(calculate_risk(None).keys()), self.REQUIRED)

    def test_score_is_between_zero_and_100(self):
        result = risk(url=url_result(findings=[finding("one", 1000)]), content=content_result(1000),
                      domain=IMPERSONATION)

        self.assertGreaterEqual(result["risk_score"], 0)
        self.assertLessEqual(result["risk_score"], 100)

    def test_status_always_matches_the_score(self):
        for score in range(0, 101, 5):
            with self.subTest(score=score):
                result = risk(content=content_result(score))
                final = result["risk_score"]
                expected = ("dangerous" if final >= DANGEROUS_AT
                            else "suspicious" if final >= SUSPICIOUS_AT else "safe")
                self.assertEqual(result["status"], expected)

    def test_breakdown_contains_three_sources(self):
        self.assertEqual(set(risk()["breakdown"].keys()), {"url", "brand", "content"})


if __name__ == "__main__":
    unittest.main()