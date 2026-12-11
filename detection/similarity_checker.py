"""
similarity_checker.py - AstroWeb brand similarity (typosquatting) checker.

Measures how closely a domain imitates a known brand and names the trick used:

    from similarity_checker import check_brand_similarity

    r = check_brand_similarity("https://paypa1.com")
    r["possible_brand"]   # "paypal"
    r["similarity"]       # 100.0
    r["technique"]        # "Digits used as letters (1 for l, 0 for o)"

Quick test from the terminal:
    python similarity_checker.py gooogle.com https://www.esewa.com.np
"""

from __future__ import annotations

import ipaddress
import re
from difflib import SequenceMatcher
from urllib.parse import urlsplit

import tldextract


from detection.domain_checker import CONFUSABLES, LEET, PHISHING_WORDS, TRUSTED_DOMAINS

from detection.url_detection import URLValidationError, normalize_url
# Brands come from domain_checker, so there is ONE list to maintain for the whole project.
BRANDS = TRUSTED_DOMAINS

# Keys next to each other on a QWERTY keyboard (for "fat finger" typos like goigle).
_KEYBOARD_ROWS = ("1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm")
_NEIGHBOURS: dict[str, set[str]] = {}
for _r, _row in enumerate(_KEYBOARD_ROWS):
    for _c, _key in enumerate(_row):
        near = _NEIGHBOURS.setdefault(_key, set())
        for _dr in (-1, 0, 1):
            if 0 <= _r + _dr < len(_KEYBOARD_ROWS):
                other = _KEYBOARD_ROWS[_r + _dr]
                near.update(other[max(0, _c - 1):_c + 2])
        near.discard(_key)

_PHISHING_LEFTOVER = re.compile(r"(?:" + "|".join(PHISHING_WORDS) + r"|\d+)+")
_OFFICIAL_OWNER = {d: b for b, domains in BRANDS.items() for d in domains}
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)   # offline, no network
_IGNORED_TOKENS = {"www", "m", "mail", "login", "secure", "com", "net", "org", "co", "np"}

# Statuses
OFFICIAL = "official"      # the real brand domain
LOOKALIKE = "lookalike"    # imitates a brand
NO_MATCH = "no_match"      # does not resemble any known brand
INVALID = "invalid"        # not a usable URL

# Similarity maths

def damerau_levenshtein(a: str, b: str) -> int:
    """
    Number of single edits to turn a into b. Edits: insert, delete, replace,
    or SWAP two neighbouring letters (so 'paypla' -> 'paypal' costs 1, not 2).
    """
    rows, cols = len(a) + 1, len(b) + 1
    d = [[0] * cols for _ in range(rows)]
    for i in range(rows):
        d[i][0] = i
    for j in range(cols):
        d[0][j] = j
    for i in range(1, rows):
        for j in range(1, cols):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def calculate_similarity(first: str, second: str) -> float:
    """0.0 to 1.0. Average of edit-distance similarity and difflib's ratio, for stability."""
    first, second = first.lower(), second.lower()
    if not first or not second:
        return 0.0
    edit_sim = 1 - damerau_levenshtein(first, second) / max(len(first), len(second))
    return (edit_sim + SequenceMatcher(None, first, second).ratio()) / 2


def skeleton(word: str) -> str:
    """What a word LOOKS like: 'paypa1' -> 'paypal', Cyrillic 'аpple' -> 'apple', 'rnicrosoft' -> 'microsoft'."""
    return word.lower().translate(CONFUSABLES).translate(LEET).replace("rn", "m").replace("vv", "w")


def _allowed_edits(brand: str) -> int:
    """Short names need an exact-ish match, otherwise 'apply' would match 'apple'."""
    if len(brand) >= 9:
        return 2
    return 1


def classify_typo(word: str, brand: str) -> str | None:
    """Name the typosquatting technique used to turn `brand` into `word` (1 edit only)."""
    if len(word) == len(brand):
        diffs = [i for i, (x, y) in enumerate(zip(word, brand)) if x != y]
        if len(diffs) == 2 and diffs[1] == diffs[0] + 1 and word[diffs[0]] == brand[diffs[1]] \
                and word[diffs[1]] == brand[diffs[0]]:
            return "Swapped letters"
        if len(diffs) == 1:
            wrong, right = word[diffs[0]], brand[diffs[0]]
            if wrong in _NEIGHBOURS.get(right, ()):
                return "Keyboard typo (neighbouring key)"
            return "Replaced letter"
    if len(word) == len(brand) + 1:
        for i in range(len(word)):
            if word[:i] + word[i + 1:] == brand:
                if (i > 0 and word[i] == word[i - 1]) or (i + 1 < len(word) and word[i] == word[i + 1]):
                    return "Doubled letter"
                return "Extra letter"
    if len(word) + 1 == len(brand):
        return "Missing letter"
    return None


# Main check

def _result(url, **overrides) -> dict:
    base = {
        "url": url if isinstance(url, str) else repr(url),
        "domain": None,
        "possible_brand": None,
        "official_domains": [],
        "similarity": 0.0,          # 0 to 100
        "technique": None,
        "status": NO_MATCH,
        "issues": [],
        "error": None,
    }
    base.update(overrides)
    if base["possible_brand"]:
        base["official_domains"] = sorted(BRANDS[base["possible_brand"]])
    return base


def _score_token(token: str, brand: str, where: str) -> tuple[float, str] | None:
    """
    Return (similarity 0-100, technique) if `token` imitates `brand`, else None.
    where: "alone" (the whole domain name), "part" (one piece of it), or "sub" (a subdomain).
    """
    look = skeleton(token)

    if token == brand:
        if where == "alone":
            return 100.0, "Real brand name on a different domain ending"
        if where == "part":
            return 100.0, "Real brand name mixed into another domain name"
        return 95.0, "Real brand name used as a subdomain to look trustworthy"

    if look == brand:
        if not token.isascii():
            return 100.0, "Look-alike letters from another alphabet (homograph attack)"
        if re.search(r"\d", token):
            return 100.0, "Digits used as letters (1 for l, 0 for o)"
        return 98.0, "Letter combinations that look alike (rn for m, vv for w)"

    # Brand glued to a phishing word or number: paypalsecure, mykhalti, esewa2024
    for form in (token, look):
        if brand in form and form != brand and _PHISHING_LEFTOVER.fullmatch(form.replace(brand, "", 1)):
            return 90.0, "Brand name joined with a phishing word or number"

    # Small typos. Length must be close, so pineapple/amazing never match apple/amazon.
    if abs(len(look) - len(brand)) > _allowed_edits(brand):
        return None
    edits = damerau_levenshtein(look, brand)
    if edits == 0 or edits > _allowed_edits(brand):
        return None
    technique = classify_typo(look, brand) if edits == 1 else "Several small typos"
    if len(brand) <= 5 and technique in {"Replaced letter", "Keyboard typo (neighbouring key)"}:
        return None   # 'apply', 'maple' and friends: too likely to be a real, different word
    return round(calculate_similarity(look, brand) * 100, 1), technique


def check_brand_similarity(url: object) -> dict:
    """Check whether a URL's domain imitates one of the known brands."""
    try:
        normalized, _ = normalize_url(url)
        parts = urlsplit(normalized)
        hostname = (parts.hostname or "").rstrip(".")
        _ = parts.port                                   # raises ValueError on a bad port
    except (URLValidationError, ValueError) as exc:
        msg = str(exc) if isinstance(exc, URLValidationError) else "That doesn't look like a valid URL."
        return _result(url, status=INVALID, error=msg)
    if not hostname:
        return _result(url, status=INVALID, error="The URL has no domain name.")

    try:
        ipaddress.ip_address(hostname)
        return _result(url, domain=hostname)             # IPs have no name to compare
    except ValueError:
        pass

    try:
        ascii_host = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        ascii_host = hostname
    ext = _EXTRACT(ascii_host)
    registered = ext.top_domain_under_public_suffix or hostname

    owner = _OFFICIAL_OWNER.get(registered)
    if owner:
        return _result(url, domain=registered, possible_brand=owner, similarity=100.0, status=OFFICIAL)

    def unicode_of(label: str) -> str:
        try:
            return label.encode("ascii").decode("idna")
        except UnicodeError:
            return label

    main_tokens = [t for t in unicode_of(ext.domain).lower().split("-") if t]
    sub_tokens = [t for t in re.split(r"[.-]", unicode_of(ext.subdomain).lower()) if t]

    main_where = "alone" if len(main_tokens) == 1 else "part"
    candidates = [(t, main_where) for t in main_tokens] + [(t, "sub") for t in sub_tokens]

    best: tuple[float, str, str] | None = None            # (score, brand, technique)
    for brand in BRANDS:
        for token, where in candidates:
            if token in _IGNORED_TOKENS and token != brand:
                continue
            scored = _score_token(token, brand, where)
            if scored and (best is None or scored[0] > best[0]):
                best = (scored[0], brand, scored[1])

    if not best:
        return _result(url, domain=registered)

    score, brand, technique = best
    issue = (f"Domain imitates '{brand}' ({score}% similar). Technique: {technique}. "
             f"The real site is {', '.join(sorted(BRANDS[brand]))}.")
    return _result(url, domain=registered, possible_brand=brand, similarity=score,
                   technique=technique, status=LOOKALIKE, issues=[issue])


# Command-line test

if __name__ == "__main__":
    import sys

    samples = sys.argv[1:] or [
        "https://www.google.com", "https://paypa1.com", "https://gooogle.com", "https://paypla.com",
        "https://goigle.com", "https://faceboook.com", "https://аpple.com", "https://rnicrosoft.com",
        "https://paypal.net", "https://paypal.com.evil.xyz", "https://paypal-login-security.com",
        "https://pineapple.com", "https://amazing.com", "https://maple.com", "javascript:alert(1)",
    ]
    for s in samples:
        r = check_brand_similarity(s)
        brand = r["possible_brand"] or "-"
        print(f"{s:<36} {r['status']:<9} {brand:<10} {r['similarity']:>5}%  {r['technique'] or r['error'] or ''}")