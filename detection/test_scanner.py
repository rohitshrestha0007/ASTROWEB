"""
url_detection.py - AstroWeb URL risk analyzer.

Checks the STRUCTURE of a URL for common phishing and malware warning signs.
It never visits the URL, so it is fast and safe to run on untrusted input.

Usage:
    from url_detection import analyze_url

    report = analyze_url("http://paypa1-secure-login.xyz/verify")
    print(report["status"], report["risk_score"])
    for finding in report["findings"]:
        print(finding["severity"], finding["message"])

Quick test from the terminal:
    python url_detection.py https://example.com http://192.168.1.5/login.apk
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass
from urllib.parse import parse_qsl, unquote, urlsplit

import tldextract

# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------
MAX_URL_LENGTH = 2048
SUSPICIOUS_AT = 20      # score >= 20  -> suspicious
DANGEROUS_AT = 50       # score >= 50  -> dangerous

SUSPICIOUS_KEYWORDS = (
    "login", "signin", "sign-in", "verify", "verification", "account",
    "secure", "update", "password", "banking", "wallet", "confirm",
    "authenticate", "suspended", "unlock", "billing", "invoice", "recover",
)

# Domain endings that are cheap or free and heavily abused for phishing.
SUSPICIOUS_TLDS = frozenset({
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "zip", "mov", "click", "icu",
    "buzz", "cam", "rest", "work", "loan", "win", "bid", "country", "kim",
})

URL_SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc",
})

# Brands that phishers often imitate. A brand is "real" only when it is the
# registered domain name itself (paypal.com), not a subdomain or a part of it.
BRANDS = frozenset({
    "paypal", "google", "gmail", "facebook", "instagram", "whatsapp", "apple",
    "icloud", "microsoft", "outlook", "office365", "amazon", "netflix",
    "binance", "coinbase", "dhl", "fedex", "esewa", "khalti", "nabil",
})

# Words that, next to a brand name in the domain, almost always mean phishing.
BRAND_COMBO_WORDS = SUSPICIOUS_KEYWORDS + ("security", "support", "service", "help", "alert")

RISKY_EXTENSIONS = re.compile(
    r"\.(exe|msi|bat|cmd|scr|pif|apk|jar|vbs|ps1|hta|zip|rar|7z|iso|dmg)$",
    re.IGNORECASE,
)

# Look-alike characters used in typosquatting (paypa1 -> paypal, g00gle -> google)
LEET_TABLE = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})

_CONTROL_OR_SPACE = re.compile(r"[\x00-\x20\x7f]")
_HTTP_SCHEME = re.compile(r"^https?://", re.IGNORECASE)
_OTHER_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*:(?!\d)", re.IGNORECASE)
_NUMERIC_HOST = re.compile(r"^(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}$", re.IGNORECASE)
_PERCENT_ENCODED = re.compile(r"%[0-9a-f]{2}", re.IGNORECASE)

# Offline extractor: uses the public suffix list bundled with tldextract,
# so it never makes a network request and never writes cache files.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------
class URLValidationError(ValueError):
    """Raised when the input is not a URL we can analyse."""


@dataclass(frozen=True)
class Finding:
    code: str        # short machine-readable id, e.g. "ip_host"
    message: str     # human-readable explanation
    severity: str    # "high", "medium", "low" or "info"
    points: int      # how much it adds to the risk score


# ---------------------------------------------------------------------------
# Step 1: clean and validate the input
# ---------------------------------------------------------------------------
def normalize_url(raw: object) -> tuple[str, bool]:
    """Return (url, scheme_was_assumed). Raises URLValidationError on bad input."""
    if not isinstance(raw, str):
        raise URLValidationError("URL must be text.")

    url = raw.strip()
    if not url:
        raise URLValidationError("Please enter a URL.")
    if len(url) > MAX_URL_LENGTH:
        raise URLValidationError(f"URL is too long (max {MAX_URL_LENGTH} characters).")
    if _CONTROL_OR_SPACE.search(url):
        raise URLValidationError("URL contains spaces or hidden control characters.")

    if _HTTP_SCHEME.match(url):
        return url, False
    if _OTHER_SCHEME.match(url):
        # Blocks javascript:, data:, file:, mailto: and similar.
        raise URLValidationError("Only http:// and https:// URLs can be scanned.")
    return "https://" + url, True


def _ip_part_to_int(part: str) -> int:
    """'0x1f' -> 31 (hex), '017' -> 15 (octal), '17' -> 17 (decimal)."""
    if part.lower().startswith("0x"):
        return int(part, 16)
    if len(part) > 1 and part.startswith("0"):
        return int(part, 8)
    return int(part, 10)


def _parse_ip(host: str) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address | None, bool]:
    """Return (ip, is_obfuscated). Catches tricks like 3232235521 or 0xC0A80001."""
    try:
        return ipaddress.ip_address(host), False
    except ValueError:
        pass

    if not _NUMERIC_HOST.match(host):
        return None, False

    # Browsers accept decimal, hex and octal IPs. Convert to a real address.
    try:
        parts = [_ip_part_to_int(p) for p in host.split(".")]
        if len(parts) == 1:
            value = parts[0]
        else:
            *head, last = parts
            if any(p > 255 for p in head):
                return None, False
            value = 0
            for p in head:
                value = value * 256 + p
            value = value * (256 ** (4 - len(head))) + last
        return ipaddress.IPv4Address(value), True
    except ValueError:
        return None, False


# ---------------------------------------------------------------------------
# Step 2: run all the checks
# ---------------------------------------------------------------------------
def _run_checks(url: str, assumed_scheme: bool) -> tuple[list[Finding], str]:
    try:
        parts = urlsplit(url)
        hostname = (parts.hostname or "").rstrip(".")
        port = parts.port                     # raises ValueError on a bad port
    except ValueError as exc:
        raise URLValidationError("That doesn't look like a valid URL.") from exc

    if not hostname:
        raise URLValidationError("The URL has no domain name.")

    findings: list[Finding] = []

    def add(code: str, message: str, severity: str, points: int) -> None:
        findings.append(Finding(code, message, severity, points))

    # --- connection security -------------------------------------------------
    if parts.scheme == "http":
        add("no_https", "Website does not use HTTPS, so data is sent unencrypted.", "high", 20)
    elif assumed_scheme:
        add("assumed_https", "No protocol was given, so https:// was assumed.", "info", 0)

    # --- hidden destination with '@' ------------------------------------------
    if parts.username is not None or parts.password is not None:
        add("userinfo",
            f"Uses '@' to hide its real destination. It actually goes to {hostname}.",
            "high", 30)

    # --- IP address instead of a domain --------------------------------------
    ip, obfuscated = _parse_ip(hostname)
    if ip is not None:
        if obfuscated:
            add("obfuscated_ip", f"IP address disguised as a number (really {ip}).", "high", 40)
        else:
            add("ip_host", "Uses an IP address instead of a domain name.", "high", 30)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            add("private_ip", "Points to a private or local network address.", "medium", 10)

    # --- domain checks (skipped for IPs) -------------------------------------
    registered = str(ip) if ip is not None else hostname
    if ip is None:
        ascii_host = hostname
        if not hostname.isascii():
            add("unicode_host", "Domain contains non-English look-alike characters.", "high", 25)
            try:
                ascii_host = hostname.encode("idna").decode("ascii")
            except UnicodeError:
                pass
        elif any(label.startswith("xn--") for label in hostname.split(".")):
            add("punycode", "Domain uses punycode (xn--), often used to imitate real brands.", "high", 25)

        ext = _EXTRACT(ascii_host)
        registered = ext.top_domain_under_public_suffix or hostname
        name = ext.domain                                    # e.g. "paypal" in paypal.com
        subdomains = [s for s in ext.subdomain.split(".") if s]
        host_words = [w for w in re.split(r"[.-]", hostname) if w]

        if not ext.suffix:
            add("unknown_tld", "Domain does not end in a real public domain ending.", "medium", 15)
        elif ext.suffix.split(".")[-1] in SUSPICIOUS_TLDS:
            add("risky_tld", f"Risky domain ending: .{ext.suffix}", "medium", 15)

        if registered in URL_SHORTENERS:
            add("shortener", "Shortened link hides the final destination.", "medium", 15)

        # Typosquatting first (stronger signal), then brand misuse.
        lookalike = next(
            (b for w in host_words if w not in BRANDS
             for b in [w.translate(LEET_TABLE).replace("rn", "m").replace("vv", "w")] if b in BRANDS),
            None,
        )
        misused = next((w for w in host_words if w in BRANDS and w != name), None)
        if lookalike:
            add("typosquat", f'Imitates "{lookalike}" using look-alike characters.', "high", 35)
        elif misused:
            add("brand_misuse",
                f'Uses the "{misused}" name, but the real domain is {registered}.', "high", 30)

        # Brand + "login"/"security" words in the domain name itself is a classic phishing combo.
        if (lookalike or misused) and any(w in name for w in BRAND_COMBO_WORDS):
            add("brand_combo",
                "Brand name mixed with words like 'login' or 'security' in the domain itself.",
                "high", 15)

        if len(subdomains) >= 3:
            add("many_subdomains", f"Excessive subdomains ({len(subdomains)} levels).", "medium", 15)
        if not name.startswith("xn--") and name.count("-") >= 2:
            add("many_hyphens", "Several hyphens in the domain name (e.g. secure-login-bank).", "medium", 10)
        if re.search(r"\d{4,}", name):
            add("digits", "Long run of numbers in the domain name.", "low", 10)
        if len(hostname) > 50:
            add("long_host", "Unusually long domain name.", "low", 5)

    # --- port -----------------------------------------------------------------
    if port is not None and port != {"http": 80, "https": 443}[parts.scheme]:
        add("odd_port", f"Uses an unusual port ({port}).", "medium", 10)

    # --- path and query -------------------------------------------------------
    if len(url) > 200:
        add("very_long_url", "Very long URL.", "medium", 15)
    elif len(url) > 100:
        add("long_url", "Unusually long URL.", "low", 10)

    if RISKY_EXTENSIONS.search(parts.path):
        add("file_download", "Link downloads a file directly, which may be malware.", "high", 20)

    redirect_values = [v for _, v in parse_qsl(parts.query) if re.match(r"https?:", v, re.I)]
    if redirect_values or "//" in parts.path:
        add("redirect", "Contains another URL inside it and may redirect you elsewhere.", "medium", 10)

    if "%25" in url:
        add("double_encoding", "Uses double URL-encoding, a common filter-evasion trick.", "medium", 10)
    elif len(_PERCENT_ENCODED.findall(url)) > 5:
        add("heavy_encoding", "Heavily encoded characters hide what the URL says.", "low", 8)

    searchable = unquote(f"{hostname}{parts.path}?{parts.query}").lower()
    keywords = sorted({k for k in SUSPICIOUS_KEYWORDS if k in searchable})
    if keywords:
        add("keywords", f"Suspicious keywords: {', '.join(keywords)}",
            "medium" if len(keywords) >= 3 else "low", min(len(keywords) * 5, 20))

    return findings, registered


# ---------------------------------------------------------------------------
# Public function
# ---------------------------------------------------------------------------
def analyze_url(url: object) -> dict:
    """
    Analyse a URL and return a JSON-friendly report:

        {
          "url": original input,
          "normalized_url": URL actually checked (or None),
          "domain": registered domain, e.g. "paypal.com" (or None),
          "risk_score": 0 to 100,
          "status": "safe" | "suspicious" | "dangerous" | "invalid",
          "issues": [plain messages, for simple displays],
          "findings": [{code, message, severity, points}, ...],
          "error": message when status is "invalid", else None
        }
    """
    report = {
        "url": url if isinstance(url, str) else repr(url),
        "normalized_url": None,
        "domain": None,
        "risk_score": 0,
        "status": "invalid",
        "issues": [],
        "findings": [],
        "error": None,
    }

    try:
        normalized, assumed = normalize_url(url)
        findings, domain = _run_checks(normalized, assumed)
    except URLValidationError as exc:
        report["error"] = str(exc)
        return report

    findings.sort(key=lambda f: f.points, reverse=True)
    score = min(sum(f.points for f in findings), 100)

    if score >= DANGEROUS_AT:
        status = "dangerous"
    elif score >= SUSPICIOUS_AT:
        status = "suspicious"
    else:
        status = "safe"

    report.update(
        normalized_url=normalized,
        domain=domain,
        risk_score=score,
        status=status,
        issues=[f.message for f in findings if f.points > 0],
        findings=[asdict(f) for f in findings],
    )
    return report


# ---------------------------------------------------------------------------
# Command-line test
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import sys

    samples = sys.argv[1:] or [
        "https://www.wikipedia.org",
        "example.com",
        "http://paypa1-secure-login.xyz/verify/account",
        "https://esewa.com.np@192.168.4.20/login/update.apk",
        "http://3232235521/admin",
        "https://paypal.com.account-update.top/signin",
        "javascript:alert(1)",
    ]
    for sample in samples:
        r = analyze_url(sample)
        print(f"\n{sample}\n  -> {r['status'].upper()} ({r['risk_score']}/100) domain={r['domain']}")
        if r["error"]:
            print(f"     error: {r['error']}")
        for f in r["findings"]:
            print(f"     [{f['severity']:<6}] +{f['points']:<2} {f['message']}")