"""
test_risk_calculator.py - Tests for the AstroWeb final verdict (risk_calculator.py).

Two ways to run it:
    pytest -v test_risk_calculator.py      automated tests
    python test_risk_calculator.py         readable final risk report
"""

import sys

import pytest

from content_analyzer import analyze_html
from domain_checker import check_domain
from risk_calculator import calculate_risk
from similarity_checker import check_brand_similarity
from url_detection import analyze_url

VERDICT_KEYS = {"risk_score", "status", "summary", "breakdown", "escalations", "findings",
                "issues", "sources_used", "official_brand", "error"}

# 1. Your hand-made example (simple dicts, older result format)
URL_RESULT = {"risk_score": 70, "issues": ["Suspicious keyword detected.", "Website does not use HTTPS."]}
DOMAIN_RESULT = {"status": "POSSIBLE_IMPERSONATION"}
CONTENT_RESULT = {"risk_score": 60, "issues": ["External form submission detected."]}
SIMILARITY_RESULT = {"possible_brand": "paypal", "similarity": 90, "issues": ["Domain resembles PayPal."]}


def test_hand_made_example():
    r = calculate_risk(URL_RESULT, DOMAIN_RESULT, CONTENT_RESULT, SIMILARITY_RESULT)
    assert r["status"] == "dangerous"
    assert r["risk_score"] >= 80
    assert r["breakdown"]["brand"] > 0, "brand impersonation must not be ignored"
    assert r["sources_used"] == ["url", "domain", "similarity", "content"]


def test_brand_is_counted_once_not_three_times():
    """Domain + similarity describe the SAME problem, so adding similarity must change little."""
    without = calculate_risk(URL_RESULT, DOMAIN_RESULT, CONTENT_RESULT)
    with_sim = calculate_risk(URL_RESULT, DOMAIN_RESULT, CONTENT_RESULT, SIMILARITY_RESULT)
    assert with_sim["risk_score"] - without["risk_score"] <= 5


# 2. Real end-to-end scans through every AstroWeb module
FAKE_PAYPAL_LOGIN = """<title>PayPal Login</title><h1>PayPal</h1>
<form action="/login"><input name="email"><input type="password" name="pass"></form>"""
REAL_GITHUB_LOGIN = """<title>Sign in to GitHub</title>
<form action="/session"><input name="login"><input type="password" name="password"></form>"""
CREDENTIAL_THIEF = """<title>Account Verification</title><h1>Verify your account</h1>
<form action="https://fake-example.com/collect"><input name="u"><input type="password" name="p"></form>"""


def full_scan(url, html=None):
    return calculate_risk(
        analyze_url(url), check_domain(url),
        analyze_html(html, url) if html is not None else None,
        check_brand_similarity(url),
    )


SCENARIOS = [
    # (name, url, html, expected status)
    ("Official Google",               "https://www.google.com",                      "<p>Search</p>",      "safe"),
    ("Official Google sign-in",       "https://accounts.google.com/signin",          None,                 "safe"),
    ("Real GitHub login",             "https://github.com/login",                    REAL_GITHUB_LOGIN,    "safe"),
    ("Pineapple (not Apple)",         "https://pineapple.com",                       None,                 "safe"),
    ("Look-alike only: paypa1.com",   "https://paypa1.com",                          None,                 "suspicious"),
    ("Look-alike only: gooogle.com",  "https://gooogle.com",                         None,                 "suspicious"),
    ("Look-alike + fake login",       "https://paypa1.com/login",                    FAKE_PAYPAL_LOGIN,    "dangerous"),
    ("Password sent to other site",   "https://example.com",                         CREDENTIAL_THIEF,     "dangerous"),
    ("Brand + phishing words",        "https://paypal-login-security.com",           None,                 "dangerous"),
    ("Hidden IP with @ trick",        "https://esewa.com.np@192.168.4.20/login",     None,                 "dangerous"),
    ("Disguised IP number",           "http://3232235521/admin",                     None,                 "dangerous"),
]


@pytest.mark.parametrize("name, url, html, expected", SCENARIOS, ids=[s[0] for s in SCENARIOS])
def test_end_to_end(name, url, html, expected):
    r = full_scan(url, html)
    assert r["status"] == expected, f"{name}: got {r['status']} {r['risk_score']} {r['breakdown']}"


def test_official_domain_is_never_penalised_for_similarity():
    r = full_scan("https://www.google.com")
    assert r["risk_score"] == 0
    assert r["official_brand"] == "google"


def test_escalation_brand_plus_password():
    r = full_scan("https://paypa1.com/login", FAKE_PAYPAL_LOGIN)
    assert r["risk_score"] >= 85
    assert any("password" in e for e in r["escalations"])


# 3. Bad or missing input must never crash or give a misleading "safe"
@pytest.mark.parametrize("url_result", [None, {}, "junk", 42, []])
def test_missing_url_result_is_invalid(url_result):
    r = calculate_risk(url_result)
    assert r["status"] == "invalid" and r["error"]


def test_invalid_url_is_not_scored_as_safe():
    r = full_scan("javascript:alert(1)")
    assert r["status"] == "invalid"


@pytest.mark.parametrize("bad_score", ["abc", None, -50, 500, float("nan")])
def test_weird_scores_are_clamped(bad_score):
    r = calculate_risk({"risk_score": bad_score, "issues": []})
    assert 0 <= r["risk_score"] <= 100


def test_uppercase_and_lowercase_statuses_both_work():
    upper = calculate_risk({"risk_score": 0}, {"status": "LOOKALIKE", "confidence": "HIGH"})
    lower = calculate_risk({"risk_score": 0}, {"status": "lookalike", "confidence": "high"})
    assert upper["risk_score"] == lower["risk_score"] > 0


def test_verdict_shape():
    r = calculate_risk(URL_RESULT, DOMAIN_RESULT, CONTENT_RESULT, SIMILARITY_RESULT)
    assert set(r) == VERDICT_KEYS
    for f in r["findings"]:
        assert set(f) == {"source", "severity", "message"}
    severities = [f["severity"] for f in r["findings"]]
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    assert severities == sorted(severities, key=order.get), "most serious findings must come first"

# Readable report:  python test_risk_calculator.py
COLORS = {"safe": "\033[92m", "suspicious": "\033[93m", "dangerous": "\033[91m", "invalid": "\033[90m"}
ICON = {"high": "[!!]", "medium": "[! ]", "low": "[  ]", "info": "[i ]"}
RESET = "\033[0m"


def _color(status: str) -> str:
    return f"{COLORS.get(status, '')}{status.upper()}{RESET}" if sys.stdout.isatty() else status.upper()


def print_verdict(title: str, r: dict) -> None:
    print(f"\nASTROWEB FINAL RISK REPORT: {title}")
    print("-" * 60)
    print(f"Risk Score: {r['risk_score']}/100")
    print(f"Status:     {_color(r['status'])}")
    print(f"Summary:    {r['summary']}")
    if r["breakdown"]:
        b = r["breakdown"]
        print(f"Breakdown:  URL {b['url']}%  |  Brand {b['brand']}%  |  Content {b['content']}%")
    for reason in r["escalations"]:
        print(f"Raised:     {reason}")
    print("\nDetected Findings:")
    if not r["findings"]:
        print("  none")
    for f in r["findings"]:
        print(f"  {ICON.get(f['severity'], '[  ]')} ({f['source']:<10}) {f['message']}")


if __name__ == "__main__":
    print_verdict("your example", calculate_risk(URL_RESULT, DOMAIN_RESULT, CONTENT_RESULT, SIMILARITY_RESULT))

    failures = 0
    for name, url, html, expected in SCENARIOS:
        r = full_scan(url, html)
        ok = r["status"] == expected
        failures += not ok
        print_verdict(f"{name}  ({url})  expected {expected.upper()}: {'PASS' if ok else 'FAIL'}", r)

    print("\n" + "=" * 60)
    print(f"{len(SCENARIOS) - failures}/{len(SCENARIOS)} scenarios judged correctly")
    sys.exit(1 if failures else 0)