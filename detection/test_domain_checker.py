"""
test_domain_checker.py - Tests for the AstroWeb brand checker (domain_checker.py).

Two ways to run it:
    pytest -v test_domain_checker.py      automated tests (PASS/FAIL for every case)
    python test_domain_checker.py         readable report printed in the terminal
"""

import sys

import pytest

from domain_checker import (
    INVALID, LOOKALIKE, MATCH, POSSIBLE_IMPERSONATION, TRUSTED_DOMAINS, UNKNOWN, check_domain,
)

RESULT_KEYS = {"url", "domain", "brand_match", "official_domains", "status", "confidence", "message"}
ALL_STATUSES = {MATCH, POSSIBLE_IMPERSONATION, LOOKALIKE, UNKNOWN, INVALID}

# (url, expected status, expected brand)
CASES = [
    # --- your original 5 URLs ---
    ("https://google.com",                  MATCH,                  "google"),
    ("https://paypal.com",                  MATCH,                  "paypal"),
    ("https://paypal-login-security.com",   POSSIBLE_IMPERSONATION, "paypal"),
    ("https://esewa.com.np",                MATCH,                  "esewa"),
    ("https://fake-esewa.com",              POSSIBLE_IMPERSONATION, "esewa"),

    # --- official domains, including subdomains and country versions ---
    ("https://accounts.google.com/signin",  MATCH,                  "google"),
    ("https://google.com.np",               MATCH,                  "google"),
    ("https://mail.gmail.com",              MATCH,                  "google"),
    ("https://www.amazon.co.uk",            MATCH,                  "amazon"),
    ("https://en.m.wikipedia.org/wiki/Nepal", MATCH,                "wikipedia"),
    ("khalti.com",                          MATCH,                  "khalti"),

    # --- brand name on someone else's domain ---
    ("https://paypal.com.secure-update.top", POSSIBLE_IMPERSONATION, "paypal"),
    ("https://login.khalti.com.np",         POSSIBLE_IMPERSONATION, "khalti"),
    ("https://paypalsecure.net",            POSSIBLE_IMPERSONATION, "paypal"),
    ("https://mykhalti.com",                POSSIBLE_IMPERSONATION, "khalti"),
    ("https://esewa2024.com",               POSSIBLE_IMPERSONATION, "esewa"),

    # --- look-alike tricks ---
    ("https://paypa1.com",                  LOOKALIKE,              "paypal"),
    ("https://g00gle.com",                  LOOKALIKE,              "google"),
    ("https://rnicrosoft.com",              LOOKALIKE,              "microsoft"),
    ("https://аpple.com",                   LOOKALIKE,              "apple"),      # Cyrillic "а"
    ("https://xn--pple-43d.com",            LOOKALIKE,              "apple"),      # same, as punycode
    ("https://paypall.com",                 LOOKALIKE,              "paypal"),
    ("https://faceboook.com",               LOOKALIKE,              "facebook"),

    # --- false-positive guard: these must NOT be linked to a brand ---
    ("https://pineapple.com",               UNKNOWN,                None),
    ("https://snapple.com",                 UNKNOWN,                None),
    ("https://apply.com",                   UNKNOWN,                None),
    ("https://example.com",                 UNKNOWN,                None),
    ("https://medium.com/@user",            UNKNOWN,                None),
    ("https://example.com/?r=https://paypal.com", UNKNOWN,          None),

    # --- no domain to check ---
    ("https://192.168.1.1/login",           UNKNOWN,                None),
    ("localhost:5000",                      UNKNOWN,                None),
]

INVALID_INPUTS = [
    "", "   ", None, 42,
    "javascript:alert(1)", "data:text/html,hi", "ftp://paypal.com",
    "http://", "http://[bad", "http://example.com:99999", "https://pay pal.com",
]


# ---------------------------------------------------------------------------
# Automated tests
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("url, expected_status, expected_brand", CASES)
def test_status_and_brand(url, expected_status, expected_brand):
    result = check_domain(url)
    assert result["status"] == expected_status, f"{url}: {result['message']}"
    assert result["brand_match"] == expected_brand


@pytest.mark.parametrize("bad_input", INVALID_INPUTS)
def test_invalid_input(bad_input):
    result = check_domain(bad_input)
    assert result["status"] == INVALID
    assert result["message"]                         # always explains why


@pytest.mark.parametrize("url", [c[0] for c in CASES] + INVALID_INPUTS)
def test_result_shape_is_consistent(url):
    result = check_domain(url)
    assert set(result) == RESULT_KEYS
    assert result["status"] in ALL_STATUSES
    assert result["confidence"] in {"high", "medium", None}
    if result["brand_match"]:
        assert result["official_domains"] == sorted(TRUSTED_DOMAINS[result["brand_match"]])
    else:
        assert result["official_domains"] == []


@pytest.mark.parametrize("brand, domains", TRUSTED_DOMAINS.items())
def test_every_official_domain_matches_its_brand(brand, domains):
    for domain in domains:
        result = check_domain(f"https://{domain}")
        assert (result["status"], result["brand_match"]) == (MATCH, brand), domain


# ---------------------------------------------------------------------------
# Readable report:  python test_domain_checker.py
# ---------------------------------------------------------------------------
COLORS = {MATCH: "\033[92m", UNKNOWN: "\033[96m", LOOKALIKE: "\033[93m",
          POSSIBLE_IMPERSONATION: "\033[91m", INVALID: "\033[90m"}
RESET = "\033[0m"


def _color(status: str) -> str:
    if not sys.stdout.isatty():
        return status
    return f"{COLORS.get(status, '')}{status}{RESET}"


def print_report() -> int:
    failures = 0
    for url, expected_status, expected_brand in CASES:
        result = check_domain(url)
        ok = (result["status"], result["brand_match"]) == (expected_status, expected_brand)
        failures += not ok

        print("\n" + "-" * 60)
        print(f"URL:        {url}")
        print(f"Domain:     {result['domain']}")
        print(f"Brand:      {result['brand_match'] or '-'}")
        if result["official_domains"]:
            print(f"Official:   {', '.join(result['official_domains'])}")
        print(f"Status:     {_color(result['status'])}  "
              f"(confidence: {result['confidence'] or '-'})  {'PASS' if ok else 'FAIL'}")
        print(f"Message:    {result['message']}")

    total = len(CASES)
    print("\n" + "=" * 60)
    print(f"{total - failures}/{total} cases passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(print_report())