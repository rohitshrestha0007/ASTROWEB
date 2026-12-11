"""
test_database.py - Tests for the AstroWeb scan history (db_manager.py).

Two ways to run it:
    pytest -v test_database.py      automated tests
    python test_database.py         readable scan history demo

Both use a TEMPORARY database, so your real astroweb.db is never touched.
"""

import gc
import os
import sys
import tempfile
import threading
from datetime import datetime
from pathlib import Path

import pytest

import db_manager
from db_manager import (
    MAX_PAGE_SIZE,
    clear_history,
    delete_scans_older_than,
    get_connection,
    get_scan,
    get_scan_history,
    get_stats,
    initialize_database,
    save_scan,
    save_verdict,
)

# Your sample scan
SAMPLE = {
    "url": "https://paypa1-secure-login.xyz",
    "domain": "paypa1-secure-login.xyz",
    "risk_score": 95,
    "status": "DANGEROUS",
    "findings": [
        "Look-alike brand detected.",
        "Suspicious domain ending.",
        "Suspicious login keywords.",
    ],
}


# Every test gets its own empty database in a temporary folder
@pytest.fixture(autouse=True)
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("ASTROWEB_DB_PATH", str(tmp_path / "test.db"))
    initialize_database()
    return tmp_path / "test.db"


# Saving and reading
def test_save_and_read_back_your_sample():
    scan_id = save_scan(**SAMPLE)
    scan = get_scan(scan_id)

    assert isinstance(scan_id, int) and scan_id > 0
    assert scan["url"] == SAMPLE["url"]
    assert scan["domain"] == SAMPLE["domain"]
    assert scan["risk_score"] == 95
    assert scan["status"] == "dangerous"              # "DANGEROUS" is normalised to lowercase
    assert scan["findings"] == SAMPLE["findings"]     # JSON round-trip keeps the list intact
    assert datetime.fromisoformat(scan["scanned_at"]).tzinfo is not None   # stored in UTC


def test_history_is_newest_first():
    first = save_scan("https://a.com", "a.com", 10, "safe")
    second = save_scan("https://b.com", "b.com", 20, "suspicious")
    assert [s["id"] for s in get_scan_history()] == [second, first]


def test_save_verdict_from_risk_calculator():
    from risk_calculator import calculate_risk
    from url_detection import analyze_url

    url = "http://paypa1-secure-login.xyz/verify"
    verdict = calculate_risk(analyze_url(url))
    scan = get_scan(save_verdict(url, verdict, domain="paypa1-secure-login.xyz"))

    assert scan["status"] == verdict["status"]
    assert scan["risk_score"] == verdict["risk_score"]
    assert scan["summary"] == verdict["summary"]


def test_initialize_is_safe_to_call_twice():
    save_scan(**SAMPLE)
    initialize_database()
    assert get_stats()["total"] == 1                  # data is not wiped


# Validation
@pytest.mark.parametrize("bad", [
    {"status": "banana"},
    {"url": ""},
    {"url": None},
    {"risk_score": "abc"},
    {"risk_score": float("nan")},
])
def test_invalid_input_is_rejected(bad):
    with pytest.raises(ValueError):
        save_scan(**{**SAMPLE, **bad})
    assert get_stats()["total"] == 0                  # nothing half-saved


@pytest.mark.parametrize("score, expected", [(500, 100), (-20, 0), (49.6, 50), ("75", 75)])
def test_scores_are_clamped_to_0_100(score, expected):
    assert get_scan(save_scan(**{**SAMPLE, "risk_score": score}))["risk_score"] == expected


def test_old_cybershield_status_is_converted():
    assert get_scan(save_scan(**{**SAMPLE, "status": "LOW RISK"}))["status"] == "safe"


@pytest.mark.parametrize("findings", [None, ("a", "b"), {"b", "a"}, "single text", [{"x": object()}]])
def test_any_findings_type_is_stored_without_crashing(findings):
    assert isinstance(get_scan(save_scan(**{**SAMPLE, "findings": findings}))["findings"], list)


# Security
def test_secrets_in_urls_are_masked():
    scan_id = save_scan("https://shop.com/reset?token=SECRET123&email=me@mail.com&page=2",
                        "shop.com", 10, "safe")
    stored = get_scan(scan_id)["url"]
    assert "SECRET123" not in stored and "me@mail.com" not in stored
    assert "page=2" in stored                         # harmless parameters are kept


def test_at_sign_trick_is_kept_as_evidence():
    url = "https://esewa.com.np@192.168.4.20/login"
    assert get_scan(save_scan(url, None, 90, "dangerous"))["url"] == url


def test_sql_injection_is_stored_as_plain_text():
    evil = "https://a.com/'); DROP TABLE scan_history;--"
    scan_id = save_scan(evil, "a.com", 1, "safe")
    assert get_scan(scan_id)["url"] == evil           # stored literally
    assert get_stats()["total"] == 1                  # table still exists


@pytest.mark.parametrize("limit, expected", [(-1, 1), (0, 1), (10**9, MAX_PAGE_SIZE), (5, 5)])
def test_limit_cannot_dump_the_whole_table(limit, expected):
    for i in range(MAX_PAGE_SIZE + 10):
        save_scan(f"https://x{i}.com", "x.com", 1, "safe")
    assert len(get_scan_history(limit)) == expected


@pytest.mark.skipif(os.name != "posix", reason="file permissions are a Linux/macOS feature")
def test_database_file_is_private(temp_db):
    assert (temp_db.stat().st_mode & 0o777) == 0o600


@pytest.mark.filterwarnings("error::ResourceWarning")
def test_no_connection_leaks():
    for _ in range(50):
        save_scan(**SAMPLE)
        get_scan_history(5)
    gc.collect()                                      # any unclosed connection would warn here


def test_failed_write_is_rolled_back():
    with pytest.raises(RuntimeError):
        with get_connection() as conn:
            conn.execute("INSERT INTO scan_history (url, risk_score, status, findings, scanned_at) "
                         "VALUES ('https://a.com', 1, 'safe', '[]', '2026-01-01')")
            raise RuntimeError("something broke mid-way")
    assert get_stats()["total"] == 0


# Dashboard helpers
def test_stats_match_the_dashboard_cards():
    save_scan("https://a.com", "a.com", 0, "safe")
    save_scan("https://b.com", "b.com", 30, "suspicious")
    save_scan(**SAMPLE)
    assert get_stats() == {"total": 3, "safe": 1, "suspicious": 1, "dangerous": 1, "invalid": 0}


def test_filter_history_by_status():
    save_scan("https://a.com", "a.com", 0, "safe")
    save_scan(**SAMPLE)
    assert [s["status"] for s in get_scan_history(status="dangerous")] == ["dangerous"]


def test_retention_and_clear():
    save_scan(**SAMPLE)
    with get_connection() as conn:
        conn.execute("UPDATE scan_history SET scanned_at = '2020-01-01T00:00:00+00:00'")
    save_scan(**SAMPLE)
    assert delete_scans_older_than(30) == 1
    assert clear_history() == 1
    assert get_stats()["total"] == 0


def test_get_scan_with_bad_id_returns_none():
    assert get_scan(999_999) is None
    assert get_scan("abc") is None


def test_many_threads_writing_at_once():
    errors = []

    def worker(n):
        try:
            for k in range(20):
                save_scan(f"https://t{n}-{k}.com", "t.com", 1, "safe")
                get_scan_history(5)
        except Exception as exc:                      # collect, so the test can report it
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert get_stats()["total"] == 160


# Readable demo:  python test_database.py
def _local_time(iso_text: str) -> str:
    return datetime.fromisoformat(iso_text).astimezone().strftime("%Y-%m-%d %H:%M:%S")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        os.environ["ASTROWEB_DB_PATH"] = str(Path(tmp) / "demo.db")
        initialize_database()

        scan_id = save_scan(**SAMPLE)
        save_scan("https://www.google.com", "google.com", 0, "safe", [], "Low risk: official google domain.")
        save_scan("https://shop.com/reset?token=SECRET123&page=2", "shop.com", 18, "safe",
                  ["Page asks for a password."])

        print("\nScan saved successfully!")
        print("Scan ID:", scan_id)

        print("\nASTROWEB SCAN HISTORY")
        print("-" * 40)
        for scan in get_scan_history():
            print(f"\nScan ID:    {scan['id']}")
            print(f"URL:        {scan['url']}")
            print(f"Domain:     {scan['domain'] or '-'}")
            print(f"Risk Score: {scan['risk_score']}/100")
            print(f"Status:     {scan['status'].upper()}")
            print("Findings:")
            for finding in scan["findings"] or ["none"]:
                text = finding.get("message", finding) if isinstance(finding, dict) else finding
                print(f"  - {text}")
            print(f"Scanned At: {_local_time(scan['scanned_at'])} (your local time)")

        print("\nDashboard counts:", get_stats())
        print(f"(Temporary database used: {db_manager.get_db_path()}, deleted on exit)")

    sys.exit(0)