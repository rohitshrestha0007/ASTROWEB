"""
risk_calculator.py - AstroWeb final verdict.

Combines the four AstroWeb checks into ONE score and status:

    url_detection.analyze_url()                 -> url_result
    domain_checker.check_domain()               -> domain_result
    html_analyzer.analyze_html()                -> content_result     (optional)
    similarity_checker.check_brand_similarity() -> similarity_result  (optional)

How the score is combined (and why it is not a simple sum or average):

  1. Each source becomes a risk from 0.0 to 1.0.
  2. Brand checks (domain + similarity, and the URL's own brand findings) all measure
     the SAME thing, so only the strongest one counts. No double counting.
  3. Sources are combined with "noisy-OR":  risk = 1 - (1 - a) * (1 - b) * (1 - c)
     One strong signal is enough to make a link dangerous, several weak signals add up,
     and the result can never go above 100.
  4. Escalation rules raise the score for combinations that are almost always phishing,
     e.g. "imitates a brand AND asks for a password".

Run the demo from the project folder:  python -m detection.risk_calculator
"""

from __future__ import annotations

from detection.url_detection import DANGEROUS_AT, SUSPICIOUS_AT

# How much each source is trusted (0 to 1). Content sees the real page, so it is trusted most.
SOURCE_WEIGHT = {"url": 0.85, "content": 0.95}

# Brand risk per status/confidence from domain_checker and similarity_checker.
# Kept below the "dangerous" line on purpose: companies often own typo domains of their
# own name (defensive registration), so a look-alike ALONE is "suspicious". A second signal
# (bad URL tricks, a login form, scare wording) pushes it into "dangerous".
BRAND_RISK = {
    ("possible_impersonation", "high"): 0.45,
    ("possible_impersonation", "medium"): 0.35,
    ("lookalike", "high"): 0.45,
    ("lookalike", "medium"): 0.35,
}
SIMILARITY_BRAND_MAX = 0.45          # a 100% look-alike adds the same as a high-confidence impersonation

# Findings in each module that are about brands (counted once, inside the brand signal).
URL_BRAND_CODES = {"typosquat", "brand_misuse", "brand_combo"}

# Escalation rules: minimum scores for combinations that are almost always phishing.
FLOOR_SECRET_TO_OTHER_SITE = 75
FLOOR_BRAND_PLUS_SECRETS = 85
FLOOR_HIDDEN_DESTINATION = 60

CONTENT_SECRET_CODES = {"password_field", "sensitive_fields"}
CONTENT_CRITICAL_CODES = {"secret_to_other_site", "mailto_form"}
URL_CRITICAL_CODES = {"userinfo", "obfuscated_ip"}

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
OFFICIAL_STATUSES = {"match", "official"}


# Helpers
def _as_dict(value: object) -> dict:
    """Accept only dicts; anything else (None, strings, lists) counts as 'not provided'."""
    return value if isinstance(value, dict) else {}


def _status(result: dict) -> str:
    return str(result.get("status") or "").strip().lower()


def _score(result: dict) -> float:
    """Read risk_score safely and clamp it to 0..100."""
    try:
        return max(0.0, min(float(result.get("risk_score", 0)), 100.0))
    except (TypeError, ValueError):
        return 0.0


def _finding_list(result: dict) -> list[dict]:
    """Return only valid finding dictionaries."""
    findings = result.get("findings")
    if not isinstance(findings, (list, tuple)):
        return []
    return [f for f in findings if isinstance(f, dict)]


def _points(finding: dict) -> float:
    """Read finding points safely."""
    try:
        return max(0.0, float(finding.get("points", 0) or 0))
    except (TypeError, ValueError):
        return 0.0


def _codes(result: dict) -> set[str]:
    return {
        f.get("code")
        for f in _finding_list(result)
        if isinstance(f.get("code"), str)
    }


def _findings_from(
    result: dict,
    source: str,
    skip_codes: set[str] = frozenset(),
) -> list[dict]:
    """Turn structured findings or plain-text issues into a common format."""
    out = []
    structured = _finding_list(result)

    if structured:
        for f in structured:
            if _points(f) > 0 and f.get("code") not in skip_codes:
                out.append({
                    "source": source,
                    "severity": f.get("severity", "medium"),
                    "message": str(f.get("message", "")),
                })
    else:
        for issue in result.get("issues", []) or []:
            out.append({
                "source": source,
                "severity": "medium",
                "message": str(issue),
            })

    return out


def _noisy_or(risks: list[float]) -> float:
    """Combine independent risks (0..1): 1 - product of (1 - risk)."""
    remaining = 1.0
    for r in risks:
        remaining *= 1.0 - max(0.0, min(r, 1.0))
    return 1.0 - remaining


# Public function
def calculate_risk(url_result, domain_result=None, content_result=None, similarity_result=None) -> dict:
    """
    Return:
        {
          "risk_score": 0..100,
          "status": "safe" | "suspicious" | "dangerous" | "invalid",
          "summary": one plain-English sentence for the UI,
          "breakdown": {"url": %, "brand": %, "content": %},   (each source's own risk)
          "escalations": [why the score was raised, if it was],
          "findings": [{"source", "severity", "message"}, ...], most serious first,
          "issues": [plain messages],
          "sources_used": ["url", "domain", "similarity", "content"],
          "official_brand": brand name if the domain is a verified official one, else None,
          "error": message when status is "invalid", else None
        }
    """
    url_r, domain_r = _as_dict(url_result), _as_dict(domain_result)
    content_r, sim_r = _as_dict(content_result), _as_dict(similarity_result)

    verdict = {
        "risk_score": 0, "status": "invalid", "summary": "", "breakdown": {},
        "escalations": [], "findings": [], "issues": [], "sources_used": [],
        "official_brand": None, "error": None,
    }

    # The URL check is required
    if not url_r:
        verdict["error"] = "No URL scan result was provided."
        verdict["summary"] = "The link could not be checked."
        return verdict
    if _status(url_r) == "invalid":
        verdict["error"] = url_r.get("error") or "The URL is not valid."
        verdict["summary"] = "This is not a valid web link, so it was not scored."
        return verdict

    # Ignore optional sources that are missing or themselves invalid.
    if _status(domain_r) == "invalid":
        domain_r = {}
    if _status(sim_r) == "invalid":
        sim_r = {}
    if _status(content_r) == "invalid":
        content_r = {}

    sources = ["url"] + [name for name, r in (("domain", domain_r), ("similarity", sim_r),
                                                ("content", content_r)) if r]
    findings: list[dict] = []

    # 1. brand signal (strongest one only)
    official = None
    if _status(domain_r) in OFFICIAL_STATUSES:
        official = domain_r.get("brand_match")
    elif _status(sim_r) in OFFICIAL_STATUSES:
        official = sim_r.get("possible_brand")

    brand_candidates: list[tuple[float, list[dict]]] = []
    if not official:
        # Missing confidence (older/simpler result dicts) is treated as "high": safer to over-warn.
        key = (_status(domain_r), str(domain_r.get("confidence") or "high").lower())
        if key in BRAND_RISK:
            brand = domain_r.get("brand_match")
            message = domain_r.get("message") or (
                f"Possible impersonation of {brand}." if brand else "Possible brand impersonation detected.")
            brand_candidates.append((BRAND_RISK[key], [
                {"source": "domain", "severity": "high", "message": str(message)}]))

        # Older similarity results have no "status": a named brand with a score means look-alike.
        sim_is_lookalike = _status(sim_r) == "lookalike" or (
            not _status(sim_r) and sim_r.get("possible_brand") and sim_r.get("similarity"))
        if sim_is_lookalike:
            try:
                similarity = max(0.0, min(float(sim_r.get("similarity", 0)), 100.0))
            except (TypeError, ValueError):
                similarity = 0.0
            brand_candidates.append((similarity / 100 * SIMILARITY_BRAND_MAX,
                                     _findings_from(sim_r, "similarity")))

        url_brand = [
            f for f in _finding_list(url_r)
            if f.get("code") in URL_BRAND_CODES
        ]
        if url_brand:
            url_brand_risk = min(sum(_points(f) for f in url_brand), 100) / 100
            brand_candidates.append((min(url_brand_risk, max(BRAND_RISK.values())),
                                     [{"source": "url", "severity": f.get("severity", "high"),
                                       "message": str(f.get("message", ""))} for f in url_brand]))

    brand_risk, brand_findings = max(brand_candidates, key=lambda c: c[0], default=(0.0, []))
    findings.extend(brand_findings)

    # 2. URL signal (brand findings removed: already counted above)
    url_points = sum(
        _points(f) for f in _finding_list(url_r)
        if f.get("code") not in URL_BRAND_CODES
    )
    url_raw = min(url_points, 100) if url_r.get("findings") else _score(url_r)
    url_risk = url_raw / 100 * SOURCE_WEIGHT["url"]
    findings.extend(_findings_from(url_r, "url", skip_codes=URL_BRAND_CODES))

    # 3. content signal
    content_risk = _score(content_r) / 100 * SOURCE_WEIGHT["content"] if content_r else 0.0
    if content_r:
        findings.extend(_findings_from(content_r, "content"))

    # 4. combine
    score = round(_noisy_or([brand_risk, url_risk, content_risk]) * 100)

    # 5. escalation rules
    content_codes, url_codes = _codes(content_r), _codes(url_r)
    escalations: list[str] = []

    def floor(minimum: int, reason: str) -> None:
        nonlocal score
        if score < minimum:
            score = minimum
        escalations.append(reason)

    if (brand_risk and content_codes & CONTENT_SECRET_CODES) or "fake_brand_login" in content_codes:
        floor(FLOOR_BRAND_PLUS_SECRETS, "Imitates a brand AND asks for a password or payment details.")
    if content_codes & CONTENT_CRITICAL_CODES:
        floor(FLOOR_SECRET_TO_OTHER_SITE, "Page sends logins or payment data somewhere suspicious.")
    if url_codes & URL_CRITICAL_CODES:
        floor(FLOOR_HIDDEN_DESTINATION, "Link hides its real destination.")

    score = max(0, min(score, 100))
    status = "dangerous" if score >= DANGEROUS_AT else "suspicious" if score >= SUSPICIOUS_AT else "safe"

    # 6. tidy findings
    seen, unique = set(), []
    for f in findings:
        text = f["message"].strip()
        if text and text.lower() not in seen:
            seen.add(text.lower())
            unique.append(f)
    unique.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))

    # 7. plain-English summary
    if status == "dangerous":
        summary = "Dangerous: do not enter any information on this site."
    elif status == "suspicious":
        summary = "Suspicious: be careful and double-check the address before continuing."
    elif official:
        summary = f"Low risk: this is an official {official} domain."
    else:
        summary = "Low risk: no common phishing signs were found."
    if "content" not in sources and status != "dangerous":
        summary += " (Page content was not checked.)"

    verdict.update(
        risk_score=score,
        status=status,
        summary=summary,
        breakdown={"url": round(url_risk * 100), "brand": round(brand_risk * 100),
                   "content": round(content_risk * 100)},
        escalations=escalations,
        findings=unique,
        issues=[f["message"] for f in unique],
        sources_used=sources,
        official_brand=official,
    )
    return verdict


# Command-line demo: runs every AstroWeb module on a few examples
if __name__ == "__main__":
    from detection.domain_checker import check_domain
    from detection.html_analyzer import analyze_html
    from detection.similarity_checker import check_brand_similarity
    from detection.url_detection import analyze_url

    FAKE_LOGIN = """<title>PayPal Login</title><h1>PayPal</h1>
    <form action="/login"><input name="email"><input type="password" name="pass"></form>"""
    REAL_LOGIN = """<title>Sign in to GitHub</title>
    <form action="/session"><input name="login"><input type="password" name="password"></form>"""

    examples = [
        ("Official Google",           "https://www.google.com",                       "<p>Search</p>"),
        ("Real GitHub login",         "https://github.com/login",                     REAL_LOGIN),
        ("Fake PayPal (paypa1.com)",  "https://paypa1.com/login",                     FAKE_LOGIN),
        ("Hidden IP with @ trick",    "https://esewa.com.np@192.168.4.20/login",      None),
        ("Plain HTTP site",           "http://example.com",                           None),
        ("Invalid link",              "javascript:alert(1)",                          None),
    ]
    for name, url, html in examples:
        v = calculate_risk(
            analyze_url(url), check_domain(url),
            analyze_html(html, url) if html else None, check_brand_similarity(url),
        )
        print(f"\n{name}: {url}\n  {v['status'].upper()} {v['risk_score']}/100  breakdown={v['breakdown']}")
        print(f"  {v['summary']}")
        for reason in v["escalations"]:
            print(f"  ^ escalated: {reason}")
        for f in v["findings"][:4]:
            print(f"  [{f['severity']:<6}] ({f['source']}) {f['message']}")