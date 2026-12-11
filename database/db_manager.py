"""
database.py - AstroWeb scan history (SQLite).

    from database import initialize_database, save_verdict, get_scan_history, get_stats

    initialize_database()                                  # once, at app start-up
    scan_id = save_verdict(url, verdict, domain="paypa1.com")
    history = get_scan_history(limit=20)                   # newest first
    counts = get_stats()                                   # {"total": .., "safe": .., ...}

Security and reliability built in:
  * Every connection is closed after use (no leaks), committed on success, rolled back on error.
  * Only "?" placeholders are used, never string formatting, so SQL injection is impossible.
  * Secrets in URLs (token=, password=, email=, ...) are masked BEFORE they are stored.
  * Inputs are validated and the table has CHECK constraints as a second line of defence.
  * WAL mode lets the Flask app read history while another request is writing.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

log = logging.getLogger("astroweb.database")

# Database file. Override with the ASTROWEB_DB_PATH environment variable
# (for example, to keep it outside your code folder in production).
DEFAULT_DB_PATH = Path(__file__).with_name("astroweb.db")

VALID_STATUSES = ("safe", "suspicious", "dangerous", "invalid")
LEGACY_STATUSES = {"low risk": "safe", "low_risk": "safe"}   # old CyberShield labels

MAX_URL_LENGTH = 2048
MAX_DOMAIN_LENGTH = 253                 # longest legal domain name
MAX_SUMMARY_LENGTH = 500
MAX_FINDINGS = 100
MAX_FINDINGS_JSON = 64 * 1024           # 64 KB per scan
MAX_PAGE_SIZE = 200                     # most rows one history request can return

# Query parameter names whose VALUES are masked before saving.
SENSITIVE_PARAM = re.compile(
    r"token|key|secret|pass|pwd|auth|session|sid|code|otp|pin|email|mail|phone|mobile|sig|signature|jwt",
    re.IGNORECASE,
)
MASK = "***"

SCHEMA = f"""
CREATE TABLE IF NOT EXISTS scan_history (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    url         TEXT    NOT NULL CHECK (length(url) BETWEEN 1 AND {MAX_URL_LENGTH}),
    domain      TEXT             CHECK (domain IS NULL OR length(domain) <= {MAX_DOMAIN_LENGTH}),
    risk_score  INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    status      TEXT    NOT NULL CHECK (status IN ({", ".join(f"'{s}'" for s in VALID_STATUSES)})),
    summary     TEXT,
    findings    TEXT    NOT NULL DEFAULT '[]',
    scanned_at  TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scan_history_scanned_at ON scan_history (scanned_at);
CREATE INDEX IF NOT EXISTS idx_scan_history_status     ON scan_history (status);
CREATE INDEX IF NOT EXISTS idx_scan_history_domain     ON scan_history (domain);
"""


# Connection handling
def get_db_path() -> Path:
    return Path(os.environ.get("ASTROWEB_DB_PATH") or DEFAULT_DB_PATH)


@contextmanager
def get_connection():
    """
    Open a connection, commit if everything worked, roll back if anything failed,
    and ALWAYS close it. Use as:  with get_connection() as conn: ...
    """
    connection = sqlite3.connect(get_db_path(), timeout=10)   # wait up to 10 s if the DB is busy
    connection.row_factory = sqlite3.Row
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def initialize_database() -> None:
    """Create the table, indexes and settings. Safe to call every time the app starts."""
    path = get_db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    is_new = not path.exists()

    with get_connection() as connection:
        connection.execute("PRAGMA journal_mode=WAL")          # readers don't block the writer
        connection.executescript(SCHEMA)
        _migrate(connection)

    if is_new and os.name == "posix":
        try:
            os.chmod(path, 0o600)                              # only the app's user can read it
        except OSError:
            log.warning("Could not restrict permissions on %s", path)

    log.info("AstroWeb database ready at %s", path)


def _migrate(connection: sqlite3.Connection) -> None:
    """Add columns that older versions of the table did not have."""
    columns = {row["name"] for row in connection.execute("PRAGMA table_info(scan_history)")}
    if "summary" not in columns:
        connection.execute("ALTER TABLE scan_history ADD COLUMN summary TEXT")
        log.info("Migrated scan_history: added 'summary' column")


# Cleaning and validation
def redact_url(url: str) -> str:
    """
    Mask secrets before storing a URL:
        https://shop.com/reset?token=abc&page=2   ->  https://shop.com/reset?token=***&page=2
        https://user:pa55@host.com                ->  https://user:***@host.com
    The username part is kept on purpose: tricks like 'esewa.com.np@evil.com' are evidence.
    """
    try:
        parts = urlsplit(url)
    except ValueError:
        return url

    netloc = parts.netloc
    if "@" in netloc:
        userinfo, host = netloc.rsplit("@", 1)
        if ":" in userinfo:
            netloc = f"{userinfo.split(':', 1)[0]}:{MASK}@{host}"

    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        query = urlencode(
            [(k, MASK if SENSITIVE_PARAM.search(k) else v) for k, v in pairs], safe="*/:@"
        )

    return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))


def _clean_status(status: object) -> str:
    value = str(status or "").strip().lower()
    value = LEGACY_STATUSES.get(value, value)
    if value not in VALID_STATUSES:
        raise ValueError(f"status must be one of {VALID_STATUSES}, got {status!r}")
    return value


def _clean_score(risk_score: object) -> int:
    try:
        score = float(risk_score)
    except (TypeError, ValueError):
        raise ValueError(f"risk_score must be a number, got {risk_score!r}") from None
    if score != score:                                          # NaN is not equal to itself
        raise ValueError("risk_score cannot be NaN")
    return int(round(max(0.0, min(score, 100.0))))


def _clean_findings(findings: object) -> str:
    """Store findings as JSON. Accepts lists, tuples, sets, or a single item; never crashes."""
    if findings is None:
        items: list = []
    elif isinstance(findings, (list, tuple)):
        items = list(findings)
    elif isinstance(findings, (set, frozenset)):
        items = sorted(findings, key=str)
    else:
        items = [findings]

    items = items[:MAX_FINDINGS]
    text = json.dumps(items, default=str, ensure_ascii=False)
    while len(text) > MAX_FINDINGS_JSON and items:              # keep the most serious (first) ones
        items = items[: len(items) // 2]
        text = json.dumps(items, default=str, ensure_ascii=False)
    return text


def _row_to_dict(row: sqlite3.Row) -> dict:
    item = dict(row)
    try:
        item["findings"] = json.loads(item.get("findings") or "[]")
    except (TypeError, json.JSONDecodeError):
        item["findings"] = []
    return item


# Writing
def save_scan(url: str, domain: str | None, risk_score: object, status: str,
              findings: object = None, summary: str | None = None) -> int:
    """Save one scan and return its new id. Raises ValueError on invalid input."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("url must be a non-empty string")

    clean_url = redact_url(url.strip())[:MAX_URL_LENGTH]
    clean_domain = (str(domain).strip().lower()[:MAX_DOMAIN_LENGTH] or None) if domain else None
    clean_summary = str(summary)[:MAX_SUMMARY_LENGTH] if summary else None
    scanned_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    with get_connection() as connection:
        cursor = connection.execute(
            """
            INSERT INTO scan_history (url, domain, risk_score, status, summary, findings, scanned_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (clean_url, clean_domain, _clean_score(risk_score), _clean_status(status),
             clean_summary, _clean_findings(findings), scanned_at),
        )
        return cursor.lastrowid


def save_verdict(url: str, verdict: dict, domain: str | None = None) -> int:
    """Save the result of risk_calculator.calculate_risk() directly."""
    if not isinstance(verdict, dict):
        raise ValueError("verdict must be the dict returned by calculate_risk()")
    return save_scan(
        url=url,
        domain=domain,
        risk_score=verdict.get("risk_score", 0),
        status=verdict.get("status", "invalid"),
        findings=verdict.get("findings", []),
        summary=verdict.get("summary"),
    )


def delete_scans_older_than(days: int) -> int:
    """Delete old history (data retention). Returns how many rows were removed."""
    if not isinstance(days, int) or days < 1:
        raise ValueError("days must be a whole number of at least 1")
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
    with get_connection() as connection:
        return connection.execute("DELETE FROM scan_history WHERE scanned_at < ?", (cutoff,)).rowcount


def clear_history() -> int:
    """Delete ALL scan history. Returns how many rows were removed."""
    with get_connection() as connection:
        return connection.execute("DELETE FROM scan_history").rowcount


# Reading
def get_scan_history(limit: int = 50, offset: int = 0, status: str | None = None) -> list[dict]:
    """
    Newest scans first. `limit` is forced into 1..MAX_PAGE_SIZE (a negative LIMIT in
    SQLite means "everything", which would let a caller dump the whole table).
    """
    try:
        limit = max(1, min(int(limit), MAX_PAGE_SIZE))
        offset = max(0, int(offset))
    except (TypeError, ValueError):
        raise ValueError("limit and offset must be whole numbers") from None

    sql = "SELECT * FROM scan_history"
    params: list = []
    if status is not None:
        sql += " WHERE status = ?"
        params.append(_clean_status(status))
    sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
    params += [limit, offset]

    with get_connection() as connection:
        return [_row_to_dict(row) for row in connection.execute(sql, params).fetchall()]


def get_scan(scan_id: int) -> dict | None:
    """One scan by id, or None if it does not exist."""
    try:
        scan_id = int(scan_id)
    except (TypeError, ValueError):
        return None
    with get_connection() as connection:
        row = connection.execute("SELECT * FROM scan_history WHERE id = ?", (scan_id,)).fetchone()
    return _row_to_dict(row) if row else None


def get_stats() -> dict:
    """Counts for the dashboard cards: total, safe, suspicious, dangerous, invalid."""
    stats = {"total": 0, **{s: 0 for s in VALID_STATUSES}}
    with get_connection() as connection:
        for row in connection.execute("SELECT status, COUNT(*) AS n FROM scan_history GROUP BY status"):
            stats[row["status"]] = row["n"]
    stats["total"] = sum(stats[s] for s in VALID_STATUSES)
    return stats


# Command-line demo (uses a temporary database, so your real one is untouched)
if __name__ == "__main__":
    import tempfile

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    with tempfile.TemporaryDirectory() as tmp:
        os.environ["ASTROWEB_DB_PATH"] = str(Path(tmp) / "demo.db")
        initialize_database()

        save_scan("https://www.google.com", "google.com", 0, "safe", [], "Low risk.")
        save_scan("https://shop.com/reset?token=SECRET123&email=me@mail.com&page=2",
                  "shop.com", 18, "safe", [{"message": "Page asks for a password."}])
        save_verdict("https://paypa1.com/login",
                     {"risk_score": 85, "status": "dangerous", "summary": "Dangerous.",
                      "findings": [{"source": "domain", "severity": "high",
                                    "message": "'paypa1' imitates 'paypal'"}]},
                     domain="paypa1.com")

        for item in get_scan_history(limit=10):
            print(f"#{item['id']} {item['status']:<10} {item['risk_score']:>3}  {item['url']}")
        print("Stats:", get_stats())