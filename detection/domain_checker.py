"""
domain_checker.py - AstroWeb brand / official-domain checker.

"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

import tldextract


from detection.url_detection import URLValidationError, normalize_url

# Official domains per brand.
# Double-check each entry on the brand's own website before relying on it.
TRUSTED_DOMAINS: dict[str, frozenset[str]] = {
    "paypal":    frozenset({"paypal.com", "paypal.me"}),
    "google":    frozenset({"google.com", "google.com.np", "gmail.com", "youtube.com",
                            "googleusercontent.com", "googleapis.com", "gstatic.com"}),
    "facebook":  frozenset({"facebook.com", "fb.com", "messenger.com"}),
    "instagram": frozenset({"instagram.com"}),
    "whatsapp":  frozenset({"whatsapp.com", "whatsapp.net"}),
    "amazon":    frozenset({"amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazon.co.jp"}),
    "apple":     frozenset({"apple.com", "icloud.com"}),
    "microsoft": frozenset({"microsoft.com", "live.com", "outlook.com", "office.com"}),
    "netflix":   frozenset({"netflix.com"}),
    "esewa":     frozenset({"esewa.com.np"}),
    "khalti":    frozenset({"khalti.com"}),
    "wikipedia": frozenset({"wikipedia.org"}),
}

# Reverse lookup: "google.com.np" -> "google"
_OFFICIAL_OWNER = {domain: brand for brand, domains in TRUSTED_DOMAINS.items() for domain in domains}

# Status values
MATCH = "MATCH"                                     # official brand domain
POSSIBLE_IMPERSONATION = "POSSIBLE_IMPERSONATION"   # brand name used on someone else's domain
LOOKALIKE = "LOOKALIKE"                             # misspelled / look-alike brand domain
UNKNOWN = "UNKNOWN"                                 # no brand involved
INVALID = "INVALID"                                 # not a usable URL

# Non-Latin letters that look identical to Latin ones (homograph attacks).
CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",   # Cyrillic
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g", "ⅼ": "l",
    "ο": "o", "α": "a", "ν": "v", "κ": "k", "ρ": "p", "τ": "t", "ι": "i",   # Greek
})

# Digits and symbols swapped in for letters (paypa1, g00gle, faceb00k).
LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})

# Words attackers glue onto a brand: paypalsecure, mykhalti, googlelogin, esewa2024.
PHISHING_WORDS = (
    "login", "signin", "secure", "security", "verify", "verification", "account",
    "update", "support", "help", "service", "services", "online", "official", "auth",
    "alert", "team", "center", "wallet", "pay", "payment", "bank", "my", "app", "web",
)
_PHISHING_LEFTOVER = re.compile(r"(?:" + "|".join(PHISHING_WORDS) + r"|\d+)+")

_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)   # offline, no cache files

# Helpers
def _levenshtein(a: str, b: str, limit: int) -> int:
    """Edit distance between a and b. Stops early once it exceeds `limit`."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, start=1):
        current = [i]
        for j, char_b in enumerate(b, start=1):
            current.append(min(
                previous[j] + 1,                        # deletion
                current[j - 1] + 1,                     # insertion
                previous[j - 1] + (char_a != char_b),   # substitution
            ))
        if min(current) > limit:
            return limit + 1
        previous = current
    return previous[-1]


def _fuzzy_limit(brand: str) -> int:
    """How many typos to allow. Short brands get none, to avoid false alarms (apply vs apple)."""
    if len(brand) >= 9:
        return 2
    if len(brand) >= 6:
        return 1
    return 0


def _skeleton(word: str) -> str:
    """Reduce a word to what it LOOKS like: 'раураl' (Cyrillic) or 'paypa1' -> 'paypal'."""
    return word.translate(CONFUSABLES).translate(LEET).replace("rn", "m").replace("vv", "w")


def _is_phishing_leftover(rest: str) -> bool:
    """True if what's left after removing the brand is only phishing words or digits."""
    return bool(rest) and bool(_PHISHING_LEFTOVER.fullmatch(rest))


def _to_unicode(host: str) -> str:
    """'xn--pple-43d.com' -> 'аpple.com' so look-alike letters can be checked."""
    try:
        return host.encode("ascii").decode("idna")
    except UnicodeError:
        return host


def _result(url, domain=None, brand=None, status=UNKNOWN, confidence=None, message=""):
    return {
        "url": url if isinstance(url, str) else repr(url),
        "domain": domain,
        "brand_match": brand,
        "official_domains": sorted(TRUSTED_DOMAINS[brand]) if brand else [],
        "status": status,
        "confidence": confidence,          # "high", "medium" or None
        "message": message,
    }

# Public function
def check_domain(url: object) -> dict:
    """Check whether a URL belongs to, imitates, or has nothing to do with a known brand."""
    try:
        normalized, _ = normalize_url(url)
        parts = urlsplit(normalized)
        hostname = (parts.hostname or "").rstrip(".")
        _ = parts.port                      # raises ValueError on an invalid port
    except (URLValidationError, ValueError) as exc:
        message = str(exc) if isinstance(exc, URLValidationError) else "That doesn't look like a valid URL."
        return _result(url, status=INVALID, message=message)

    if not hostname:
        return _result(url, status=INVALID, message="The URL has no domain name.")

    try:
        ipaddress.ip_address(hostname)
        return _result(url, domain=hostname, message="Link uses an IP address, so it has no brand domain to verify.")
    except ValueError:
        pass

    try:
        ascii_host = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        ascii_host = hostname

    ext = _EXTRACT(ascii_host)
    domain = ext.top_domain_under_public_suffix
    if not domain:
        return _result(url, domain=hostname, message="Domain does not end in a real public domain ending.")

    # 1. Official domain (or any subdomain of it, e.g. accounts.google.com)
    owner = _OFFICIAL_OWNER.get(domain)
    if owner:
        return _result(url, domain, owner, MATCH, "high",
                       f"This is an official {owner} domain.")

    unicode_name = _to_unicode(ext.domain)
    name_words = [w for w in unicode_name.split("-") if w]
    host_words = [w for w in re.split(r"[.-]", _to_unicode(ascii_host)) if w]

    # 2. Real brand name used on a different domain (paypal.com.evil.xyz, paypal-login.xyz)
    for brand in TRUSTED_DOMAINS:
        if brand in host_words:
            return _result(url, domain, brand, POSSIBLE_IMPERSONATION, "high",
                           f"Uses the name '{brand}', but the real domain is {domain}, "
                           f"not an official {brand} domain.")

    # 3. Look-alike spelling or characters (paypa1, раураl, faceb00k)
    for brand in TRUSTED_DOMAINS:
        for word in name_words:
            if word != brand and _skeleton(word) == brand:
                return _result(url, domain, brand, LOOKALIKE, "high",
                               f"'{word}' is made to look like '{brand}' using look-alike characters.")

    # 4. Near-miss typos (paypall, gooogle, faceboook)
    for brand in TRUSTED_DOMAINS:
        limit = _fuzzy_limit(brand)
        if not limit:
            continue
        for word in name_words:
            if word != brand and _levenshtein(_skeleton(word), brand, limit) <= limit:
                return _result(url, domain, brand, LOOKALIKE, "medium",
                               f"'{word}' is very close to '{brand}' and may be a typo-squatting domain.")

    # 5. Brand glued to a phishing word (paypalsecure.com, mykhalti.com).
    #    The leftover part must be a phishing word, so pineapple.com is NOT flagged.
    for brand in TRUSTED_DOMAINS:
        for word in host_words:
            if brand in word and _is_phishing_leftover(word.replace(brand, "", 1)):
                return _result(url, domain, brand, POSSIBLE_IMPERSONATION, "medium",
                               f"'{word}' joins '{brand}' with a phishing word, but {domain} "
                               f"is not an official {brand} domain.")

    return _result(url, domain, message="No known brand was identified.")

# Command-line test
if __name__ == "__main__":
    import sys

    samples = sys.argv[1:] or [
        "https://accounts.google.com",
        "https://www.esewa.com.np",
        "https://paypal-login.xyz",
        "https://paypal.com.secure-update.top/signin",
        "https://paypa1.com",
        "https://аpple.com",
        "https://faceboook.com",
        "https://paypalsecure.net",
        "https://pineapple.com",
        "javascript:alert(1)",
    ]
    for sample in samples:
        r = check_domain(sample)
        print(f"{sample:<45} {r['status']:<23} {r['confidence'] or '-':<7} {r['message']}")