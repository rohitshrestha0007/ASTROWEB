"""
AstroWeb - Hardened Flask app.

"""

import logging
import os
import secrets
from datetime import datetime, timezone

from flask import Flask, abort, jsonify, render_template, request, session
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

# AstroWeb detection modules
from detection.url_detection import analyze_url
from detection.domain_checker import check_domain
from detection.similarity_checker import check_brand_similarity
from detection.page_fetcher import fetch_html
from detection.html_analyzer import analyze_html
from detection.risk_calculator import calculate_risk

# AstroWeb scan history
from database.db_manager import (
    VALID_STATUSES,
    get_scan_history,
    get_stats,
    initialize_database,
    save_verdict,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
log = logging.getLogger("astroweb")


HISTORY_PAGE_SIZE = 20              # scans shown per page on /history


# Small helpers for reading settings safely from environment variables
def env_flag(name: str, default: bool = False) -> bool:
    """Read an on/off setting. Only clear 'yes' values count as True."""
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def env_port(name: str, default: int) -> int:
    """Read a port number and reject anything that is not 1 to 65535."""
    raw = os.environ.get(name, str(default))
    try:
        port = int(raw)
    except ValueError:
        log.warning("%s=%r is not a number, using %d", name, raw, default)
        return default
    if not 1 <= port <= 65535:
        log.warning("%s=%d is out of range, using %d", name, port, default)
        return default
    return port


# Security headers added to every response
CONTENT_SECURITY_POLICY = "; ".join([
    "default-src 'self'",        # only load things from our own site
    "script-src 'self'",         # no inline <script>, blocks most XSS payloads
    "style-src 'self'",          # no inline <style>
    "img-src 'self' data:",
    "object-src 'none'",         # no Flash/Java plugins
    "base-uri 'self'",
    "form-action 'self'",        # forms can only submit to us
    "frame-ancestors 'none'",    # nobody can put us in an iframe (clickjacking)
])

SECURITY_HEADERS = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}


# Application factory
def create_app() -> Flask:
    app = Flask(__name__)

    is_production = os.environ.get("APP_ENV", "development").lower() == "production"

    # Secret key: required in production, temporary random one in development.
    secret_key = os.environ.get("SECRET_KEY")
    if not secret_key:
        if is_production:
            raise RuntimeError("SECRET_KEY must be set when APP_ENV=production")
        secret_key = secrets.token_hex(32)
        log.warning("SECRET_KEY not set: using a temporary random key (dev only)")

    # Debug mode can never be switched on in production.
    debug = env_flag("FLASK_DEBUG") and not is_production

    app.config.update(
        SECRET_KEY=secret_key,
        DEBUG=debug,
        PROPAGATE_EXCEPTIONS=False,
        SESSION_COOKIE_HTTPONLY=True,          # JavaScript cannot read the cookie
        SESSION_COOKIE_SAMESITE="Lax",         # basic CSRF protection
        SESSION_COOKIE_SECURE=is_production,   # cookie only sent over HTTPS
        MAX_CONTENT_LENGTH=1 * 1024 * 1024,    # reject request bodies over 1 MB
        MAX_FORM_MEMORY_SIZE=500 * 1024,
        MAX_FORM_PARTS=100,
    )

    # Optional: only accept requests for your real domain names.
    # Example: TRUSTED_HOSTS=example.com,www.example.com
    trusted = os.environ.get("TRUSTED_HOSTS")
    if trusted:
        app.config["TRUSTED_HOSTS"] = [h.strip() for h in trusted.split(",") if h.strip()]

    # Only trust X-Forwarded-* headers when a reverse proxy (Nginx) really is in front.
    if env_flag("BEHIND_PROXY"):
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    # Scan history storage: creates the table on first run, safe to call on every start
    initialize_database()

    # CSRF protection: every form gets a secret token that other websites cannot read
    def csrf_token() -> str:
        token = session.get("csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["csrf_token"] = token
        return token

    app.jinja_env.globals["csrf_token"] = csrf_token

    def check_csrf() -> None:
        expected = session.get("csrf_token")
        sent = request.form.get("csrf_token", "")
        if not expected or not secrets.compare_digest(str(sent), expected):
            abort(400, description="Your session expired. Please reload the page and try again.")

    # Renders the dashboard; a database problem never stops the page from loading
    def dashboard(status_code: int = 200, **context):
        try:
            stats, history = get_stats(), get_scan_history(limit=10)
        except Exception:
            log.exception("Could not load scan history")
            stats, history = {}, []
        page = render_template(
            "index.html",
            year=datetime.now(timezone.utc).year,
            stats=stats,
            history=history,
            **context,
        )
        return page, status_code

    # Routes
    @app.get("/")
    def home():
        return dashboard()

    @app.post("/scan")
    def scan():
        check_csrf()

        url = (request.form.get("url") or "").strip()

        if not url:
            return dashboard(400, error="Please enter a URL.")

        # Step 1: Analyze URL structure.
        url_result = analyze_url(url)

        if url_result["status"] == "invalid":
            return dashboard(400, error=url_result["error"], url=url)

        normalized_url = url_result["normalized_url"]

        # Step 2: Analyze domain and brand similarity.
        domain_result = check_domain(normalized_url)
        similarity_result = check_brand_similarity(normalized_url)

        # Step 3: Download webpage HTML safely.
        content_result = None
        page_fetch_result = fetch_html(normalized_url)

        if page_fetch_result["ok"]:
            try:
                # Analyze the final URL after any permitted redirects.
                content_result = analyze_html(
                    page_fetch_result["html"],
                    page_fetch_result["final_url"],
                )

                # Record redirect information for the report.
                content_result["redirects"] = page_fetch_result["redirects"]

            except Exception:
                log.exception(
                    "HTML analysis failed for %s",
                    url_result.get("domain"),
                )
        else:
            log.warning(
                "Page content could not be checked for %s: %s",
                url_result.get("domain"),
                page_fetch_result["error"],
            )

        # Step 4: Calculate the combined risk score.
        verdict = calculate_risk(
            url_result,
            domain_result,
            content_result,
            similarity_result,
        )

        # Record whether webpage content was successfully analyzed.
        verdict["content_checked"] = content_result is not None

        # Step 5: Save the scan result.
        scan_id = None

        try:
            scan_id = save_verdict(
                normalized_url,
                verdict,
                domain=url_result.get("domain"),
            )

        except Exception:
            log.exception(
                "Could not save scan for %s",
                url_result.get("domain"),
            )

        # Step 6: Display results.
        return dashboard(
            result=verdict,
            url=normalized_url,
            domain=url_result.get("domain"),
            scan_id=scan_id,
            url_analysis=url_result,
            domain_analysis=domain_result,
            similarity_analysis=similarity_result,
            content_analysis=content_result,
            page_fetch_result=page_fetch_result,
        )

    @app.get("/health")
    def health():
        return jsonify(status="ok", time=datetime.now(timezone.utc).isoformat())

    @app.get("/history")
    def history():
        # Page and filter come from the address bar, e.g. /history?page=2&status=dangerous
        try:
            page = max(1, min(int(request.args.get("page", 1)), 10_000))
        except ValueError:
            page = 1
        status = request.args.get("status", "").strip().lower()
        if status not in VALID_STATUSES:
            status = ""                                 # unknown filter: show everything

        rows, stats, error = [], {}, None
        try:
            # Ask for one extra row: if it exists, there is a next page
            rows = get_scan_history(
                limit=HISTORY_PAGE_SIZE + 1,
                offset=(page - 1) * HISTORY_PAGE_SIZE,
                status=status or None,
            )
            stats = get_stats()
        except Exception:
            log.exception("Could not load scan history")
            error = "Scan history is temporarily unavailable. Please try again later."

        return render_template(
            "history.html",
            scans=rows[:HISTORY_PAGE_SIZE],
            stats=stats,
            page=page,
            has_prev=page > 1,
            has_next=len(rows) > HISTORY_PAGE_SIZE,
            status=status,
            statuses=VALID_STATUSES,
            error=error,
            year=datetime.now(timezone.utc).year,
        )

    # Security headers
    @app.after_request
    def add_security_headers(response):
        for header, value in SECURITY_HEADERS.items():
            response.headers.setdefault(header, value)
        if is_production:
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        return response

    # Error handling
    def render_error(code: int, title: str, message: str):
        """Show the AstroWeb error page. Falls back to plain text if the page itself fails."""
        try:
            return render_template("error.html", code=code, title=title, message=message), code
        except Exception:
            log.exception("Error page failed to render")
            return f"{code} {title}", code, {"Content-Type": "text/plain; charset=utf-8"}

    @app.errorhandler(HTTPException)
    def handle_http_error(error):
        # 404, 405, 413 and friends: safe to show their standard name.
        return render_error(error.code, error.name, error.description)

    @app.errorhandler(Exception)
    def handle_unexpected_error(error):
        # Real bug: log full details for you, show nothing internal to the visitor.
        log.exception("Unhandled error")
        return render_error(500, "Internal Server Error", "Something went wrong on our side.")

    return app


app = create_app()

if __name__ == "__main__":
    if os.environ.get("APP_ENV", "").lower() == "production":
        log.warning("app.run() is a development server. Use gunicorn or waitress in production.")
    app.run(
        host=os.environ.get("HOST", "127.0.0.1"),   # local only unless you choose otherwise
        port=env_port("PORT", 5000),
        debug=app.config["DEBUG"],
    )