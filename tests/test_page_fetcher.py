"""
Tests for AstroWeb's safe webpage downloader.

Run from the project root:
    python -m unittest discover -s tests -p "test_page_fetcher.py" -v

All network activity is mocked. No real websites or DNS servers are contacted:
any accidental real DNS lookup makes the test fail instead of passing by luck.
"""

import ipaddress
import socket
import unittest
from unittest.mock import Mock, patch
from urllib.parse import urlsplit

from urllib3.exceptions import (
    NewConnectionError,
    ProtocolError,
    ReadTimeoutError,
    SSLError,
)

from detection import page_fetcher as pf

PUBLIC_IP = ipaddress.ip_address("93.184.216.34")
REAL_CHECK_URL = pf.check_url          # kept before any test replaces it with a mock


def no_real_dns(*args, **kwargs):
    raise AssertionError("A test tried to make a real DNS lookup.")


def checked(url, ip=PUBLIC_IP):
    """What check_url() returns for an allowed URL."""
    parts = urlsplit(url)
    return parts, parts.scheme, parts.hostname, pf.ALLOWED_PORTS[parts.scheme], ip


def make_response(status=200, headers=None, body=b"<h1>Example</h1>"):
    response = Mock()
    response.status = status
    response.headers = headers if headers is not None else {"Content-Type": "text/html; charset=utf-8"}
    response.read1.side_effect = [body, b""]
    return response


class NoNetworkTestCase(unittest.TestCase):
    """Blocks real DNS for every test in the classes below."""

    def setUp(self):
        guard = patch("detection.page_fetcher.socket.getaddrinfo", side_effect=no_real_dns)
        self.mock_dns = guard.start()
        self.addCleanup(guard.stop)


# Which IP addresses count as public
class TestPublicIP(unittest.TestCase):

    def assertBlocked(self, *addresses):
        for address in addresses:
            with self.subTest(address=address):
                self.assertFalse(pf.is_public_ip(ipaddress.ip_address(address)))

    def test_public_addresses_are_allowed(self):
        for address in ("8.8.8.8", "2606:4700:4700::1111", "::ffff:8.8.8.8"):
            with self.subTest(address=address):
                self.assertTrue(pf.is_public_ip(ipaddress.ip_address(address)))

    def test_private_ipv4_is_blocked(self):
        self.assertBlocked("10.0.0.1", "172.16.0.1", "192.168.1.1")

    def test_localhost_is_blocked(self):
        self.assertBlocked("127.0.0.1", "::1")

    def test_link_local_and_metadata_addresses_are_blocked(self):
        self.assertBlocked("169.254.169.254", "169.254.1.1", "fe80::1")

    def test_ipv4_mapped_private_ipv6_is_blocked(self):
        self.assertBlocked("::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254")

    def test_other_non_public_ranges_are_blocked(self):
        self.assertBlocked(
            "0.0.0.0",          # "this host"
            "100.64.0.1",       # carrier-grade NAT
            "224.0.0.1",        # multicast
            "255.255.255.255",  # broadcast
            "fc00::1",          # IPv6 private (unique local)
            "ff02::1",          # IPv6 multicast
        )


# DNS lookups
class TestDNSResolution(NoNetworkTestCase):

    def test_public_hostname_resolves(self):
        self.mock_dns.side_effect = None
        self.mock_dns.return_value = [(2, 1, 6, "", ("93.184.216.34", 443))]

        self.assertEqual(pf.resolve_public_ip("example.com", 443), PUBLIC_IP)
        self.mock_dns.assert_called_once()

    def test_private_dns_answer_is_blocked(self):
        # One private answer is enough to refuse, even next to a public one.
        self.mock_dns.side_effect = None
        self.mock_dns.return_value = [
            (2, 1, 6, "", ("93.184.216.34", 443)),
            (2, 1, 6, "", ("192.168.1.10", 443)),
        ]

        with self.assertRaisesRegex(pf.PageFetchError, "private"):
            pf.resolve_public_ip("example.com", 443)

    def test_ipv6_answer_with_scope_id_is_checked(self):
        self.mock_dns.side_effect = None
        self.mock_dns.return_value = [(10, 1, 6, "", ("fe80::1%eth0", 443, 0, 0))]

        with self.assertRaisesRegex(pf.PageFetchError, "private"):
            pf.resolve_public_ip("example.com", 443)

    def test_dns_failure_is_reported(self):
        self.mock_dns.side_effect = socket.gaierror("DNS failure")

        with self.assertRaisesRegex(pf.PageFetchError, "resolve"):
            pf.resolve_public_ip("unknown.invalid", 443)

    def test_empty_dns_answer_is_reported(self):
        self.mock_dns.side_effect = None
        self.mock_dns.return_value = []

        with self.assertRaisesRegex(pf.PageFetchError, "no IP addresses"):
            pf.resolve_public_ip("example.com", 443)

    def test_duplicate_dns_addresses_are_removed(self):
        record = (2, 1, 6, "", ("93.184.216.34", 443))
        self.mock_dns.side_effect = None
        self.mock_dns.return_value = [record, record]

        self.assertEqual(pf.resolve_public_ip("example.com", 443), PUBLIC_IP)

    def test_ip_literal_skips_dns(self):
        self.assertEqual(pf.resolve_public_ip("93.184.216.34", 443), PUBLIC_IP)
        self.mock_dns.assert_not_called()


# URL checks before any connection
class TestURLValidation(NoNetworkTestCase):

    def setUp(self):
        super().setUp()
        resolver = patch("detection.page_fetcher.resolve_public_ip", return_value=PUBLIC_IP)
        self.mock_resolve = resolver.start()
        self.addCleanup(resolver.stop)

    def test_https_url_is_accepted(self):
        parts, scheme, hostname, port, address = pf.check_url("https://example.com")

        self.assertEqual(scheme, "https")
        self.assertEqual(hostname, "example.com")
        self.assertEqual(port, 443)
        self.assertEqual(address, PUBLIC_IP)

    def test_http_url_is_accepted(self):
        _, scheme, _, port, _ = pf.check_url("http://example.com")

        self.assertEqual(scheme, "http")
        self.assertEqual(port, 80)

    def test_explicit_standard_ports_are_accepted(self):
        for url, expected in (("http://example.com:80", 80), ("https://example.com:443", 443)):
            with self.subTest(url=url):
                self.assertEqual(pf.check_url(url)[3], expected)

    def test_non_http_schemes_are_rejected(self):
        for url in ("javascript:alert(1)", "file:///etc/passwd", "ftp://example.com", "data:text/html,test"):
            with self.subTest(url=url):
                with self.assertRaisesRegex(pf.PageFetchError, "Only HTTP and HTTPS"):
                    pf.check_url(url)

    def test_credentials_are_rejected(self):
        for url in ("https://user:password@example.com", "https://user@example.com"):
            with self.subTest(url=url):
                with self.assertRaisesRegex(pf.PageFetchError, "credentials"):
                    pf.check_url(url)

    def test_nonstandard_ports_are_rejected(self):
        # The message is checked, so the test cannot pass for another reason
        # (for example a DNS failure) the way the old version did.
        for url in ("http://example.com:8080", "https://example.com:444",
                    "http://example.com:0", "https://example.com:0", "https://example.com:80"):
            with self.subTest(url=url):
                with self.assertRaisesRegex(pf.PageFetchError, "ports are blocked"):
                    pf.check_url(url)
        self.mock_resolve.assert_not_called()

    def test_invalid_port_is_rejected(self):
        for url in ("https://example.com:abc", "https://example.com:99999"):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    pf.check_url(url)

    def test_empty_oversized_and_non_text_urls_are_rejected(self):
        for url in ("", " " * 10, "https://example.com/" + "a" * 2100, None, 123):
            with self.subTest(url=url):
                with self.assertRaises(pf.PageFetchError):
                    pf.check_url(url)

    def test_missing_hostname_is_rejected(self):
        with self.assertRaisesRegex(pf.PageFetchError, "hostname"):
            pf.check_url("https:///path-only")

    def test_hostname_is_converted_to_ascii(self):
        _, _, hostname, _, _ = pf.check_url("https://bücher.de")

        self.assertEqual(hostname, "xn--bcher-kva.de")
        self.mock_resolve.assert_called_once_with("xn--bcher-kva.de", 443)


# Turning bytes into text
class TestHTMLDecoding(unittest.TestCase):

    def test_utf8_content_is_decoded(self):
        self.assertEqual(pf._decode("<h1>Hello</h1>".encode(), "text/html"), "<h1>Hello</h1>")

    def test_utf8_bom_is_removed(self):
        self.assertEqual(pf._decode(b"\xef\xbb\xbf<h1>Hello</h1>", "text/html"), "<h1>Hello</h1>")

    def test_header_charset_is_used(self):
        content = "<h1>café</h1>".encode("latin-1")
        self.assertEqual(pf._decode(content, "text/html; charset=latin-1"), "<h1>café</h1>")

    def test_meta_charset_is_used(self):
        content = '<meta charset="latin-1"><h1>café</h1>'.encode("latin-1")
        self.assertIn("café", pf._decode(content, "text/html"))

    def test_invalid_charset_falls_back_safely(self):
        self.assertEqual(pf._decode(b"<h1>Hello</h1>", "text/html; charset=unknown-xyz"), "<h1>Hello</h1>")

    def test_utf7_is_never_used(self):
        # In UTF-7, "+ADw-" means "<", a classic trick to sneak in HTML tags.
        payload = b"+ADw-script+AD4-"
        for content_type, body in (
            ("text/html; charset=utf-7", payload),
            ("text/html", b'<meta charset="utf-7">' + payload),
        ):
            with self.subTest(content_type=content_type):
                self.assertNotIn("<script>", pf._decode(body, content_type))

    def test_invalid_bytes_do_not_crash(self):
        self.assertIn("\ufffd", pf._decode(b"\xff\xfe\xfa", "text/html; charset=utf-8"))


# Size and time limits while reading
class TestReadLimits(unittest.TestCase):

    def test_slow_drip_stops_at_the_deadline(self):
        response = make_response()
        with self.assertRaisesRegex(pf.PageFetchError, "too long"):
            pf._read_limited(response, deadline=pf.time.monotonic() - 1)

    def test_many_small_chunks_over_the_limit_are_rejected(self):
        response = make_response()
        chunk = b"x" * 8192
        response.read1.side_effect = [chunk] * (pf.MAX_HTML_SIZE // len(chunk) + 2) + [b""]

        with self.assertRaisesRegex(pf.PageFetchError, "size limit"):
            pf._read_limited(response, deadline=pf.time.monotonic() + 60)

    def test_page_exactly_at_the_limit_is_accepted(self):
        response = make_response(body=b"x" * pf.MAX_HTML_SIZE)
        data = pf._read_limited(response, deadline=pf.time.monotonic() + 60)
        self.assertEqual(len(data), pf.MAX_HTML_SIZE)


# The whole download, with check_url and _open mocked
@patch("detection.page_fetcher._open")
@patch("detection.page_fetcher.check_url")
class TestFetchHTML(NoNetworkTestCase):

    URL = "https://example.com"

    def serve(self, mock_check, mock_open, *responses):
        """Make check_url allow URL and _open return these responses in order."""
        mock_check.side_effect = lambda url: checked(url)
        pools = [Mock() for _ in responses]
        mock_open.side_effect = list(zip(pools, responses))
        return pools

    def test_successful_html_download(self, mock_check, mock_open):
        response = make_response()
        (pool,) = self.serve(mock_check, mock_open, response)

        result = pf.fetch_html(self.URL)

        self.assertTrue(result["ok"])
        self.assertEqual(result["html"], "<h1>Example</h1>")
        self.assertEqual(result["final_url"], self.URL)
        self.assertEqual(result["status_code"], 200)
        self.assertEqual(result["redirects"], [])
        self.assertIsNone(result["error"])
        response.release_conn.assert_called_once()
        pool.close.assert_called_once()

    def test_xhtml_is_accepted(self, mock_check, mock_open):
        self.serve(mock_check, mock_open, make_response(headers={"Content-Type": "application/xhtml+xml"}))
        self.assertTrue(pf.fetch_html(self.URL)["ok"])

    def test_spaces_around_url_are_removed(self, mock_check, mock_open):
        self.serve(mock_check, mock_open, make_response())

        pf.fetch_html("   https://example.com   ")

        mock_check.assert_called_once_with(self.URL)

    def test_non_text_url_does_not_crash(self, mock_check, mock_open):
        mock_check.side_effect = REAL_CHECK_URL

        for url in (None, 123, ["https://example.com"]):
            with self.subTest(url=url):
                result = pf.fetch_html(url)
                self.assertFalse(result["ok"])
                self.assertIsNotNone(result["error"])

    def test_private_destination_is_rejected(self, mock_check, mock_open):
        mock_check.side_effect = pf.PageFetchError("Access to private or non-public IP addresses is blocked.")

        result = pf.fetch_html("http://127.0.0.1")

        self.assertFalse(result["ok"])
        self.assertEqual(result["html"], "")
        self.assertIn("private", result["error"])
        mock_open.assert_not_called()

    def test_non_html_content_is_rejected(self, mock_check, mock_open):
        response = make_response(headers={"Content-Type": "application/pdf"})
        (pool,) = self.serve(mock_check, mock_open, response)

        result = pf.fetch_html(self.URL)

        self.assertFalse(result["ok"])
        self.assertIn("did not return HTML", result["error"])
        response.release_conn.assert_called_once()   # cleaned up on errors too
        pool.close.assert_called_once()

    def test_compressed_content_is_rejected(self, mock_check, mock_open):
        self.serve(mock_check, mock_open, make_response(
            headers={"Content-Type": "text/html", "Content-Encoding": "gzip"}))

        result = pf.fetch_html(self.URL)

        self.assertFalse(result["ok"])
        self.assertIn("compressed", result["error"])

    def test_declared_oversized_content_is_rejected(self, mock_check, mock_open):
        response = make_response(headers={
            "Content-Type": "text/html",
            "Content-Length": str(pf.MAX_HTML_SIZE + 1),
        })
        self.serve(mock_check, mock_open, response)

        result = pf.fetch_html(self.URL)

        self.assertFalse(result["ok"])
        self.assertIn("size limit", result["error"])
        response.read1.assert_not_called()          # refused before reading anything

    def test_oversized_chunked_content_is_rejected(self, mock_check, mock_open):
        response = make_response(body=b"x" * (pf.MAX_HTML_SIZE + 1))
        self.serve(mock_check, mock_open, response)

        result = pf.fetch_html(self.URL)

        self.assertFalse(result["ok"])
        self.assertIn("size limit", result["error"])

    def test_redirect_is_followed(self, mock_check, mock_open):
        second = "https://www.example.com"
        self.serve(mock_check, mock_open,
                   make_response(status=301, headers={"Location": second}),
                   make_response())

        result = pf.fetch_html(self.URL)

        self.assertTrue(result["ok"])
        self.assertEqual(result["final_url"], second)
        self.assertEqual(result["redirects"], [self.URL])
        self.assertEqual(mock_check.call_count, 2)

    def test_relative_redirect_becomes_a_full_url(self, mock_check, mock_open):
        self.serve(mock_check, mock_open,
                   make_response(status=302, headers={"Location": "/login"}),
                   make_response())

        result = pf.fetch_html(self.URL)

        self.assertEqual(result["final_url"], "https://example.com/login")
        mock_check.assert_called_with("https://example.com/login")

    def test_protocol_relative_redirect_is_rechecked(self, mock_check, mock_open):
        # "//evil.example" keeps the scheme but changes the host: it must be checked again.
        self.serve(mock_check, mock_open,
                   make_response(status=302, headers={"Location": "//evil.example/x"}),
                   make_response())

        pf.fetch_html(self.URL)

        mock_check.assert_called_with("https://evil.example/x")

    def test_redirect_to_private_address_is_blocked(self, mock_check, mock_open):
        mock_check.side_effect = [
            checked(self.URL),
            pf.PageFetchError("Access to private or non-public IP addresses is blocked."),
        ]
        mock_open.return_value = (Mock(), make_response(status=302, headers={"Location": "http://127.0.0.1"}))

        result = pf.fetch_html(self.URL)

        self.assertFalse(result["ok"])
        self.assertIn("private", result["error"].lower())
        self.assertEqual(result["redirects"], [self.URL])
        self.assertEqual(mock_check.call_count, 2)
        mock_open.assert_called_once()

    def test_redirect_without_location_is_rejected(self, mock_check, mock_open):
        self.serve(mock_check, mock_open, make_response(status=302, headers={"Content-Type": "text/html"}))

        result = pf.fetch_html(self.URL)

        self.assertFalse(result["ok"])
        self.assertIn("without a destination", result["error"])

    def test_too_many_redirects_are_rejected(self, mock_check, mock_open):
        mock_check.side_effect = lambda url: checked(url)
        mock_open.side_effect = lambda *a, **k: (
            Mock(), make_response(status=302, headers={"Location": self.URL}))

        result = pf.fetch_html(self.URL)

        self.assertFalse(result["ok"])
        self.assertIn("Too many redirects", result["error"])
        self.assertEqual(mock_open.call_count, pf.MAX_REDIRECTS + 1)

    def test_error_and_unexpected_statuses_are_reported(self, mock_check, mock_open):
        for status, text in ((404, "HTTP 404"), (500, "HTTP 500"), (304, "Unexpected response")):
            with self.subTest(status=status):
                self.serve(mock_check, mock_open, make_response(status=status))
                result = pf.fetch_html(self.URL)
                self.assertFalse(result["ok"])
                self.assertIn(text, result["error"])
                self.assertEqual(result["status_code"], status)

    def test_total_time_limit(self, mock_check, mock_open):
        mock_check.side_effect = lambda url: checked(url)

        with patch.object(pf, "TOTAL_TIMEOUT", -1):
            result = pf.fetch_html(self.URL)

        self.assertFalse(result["ok"])
        self.assertIn("too long", result["error"])
        mock_open.assert_not_called()

    def test_network_errors_become_friendly_messages(self, mock_check, mock_open):
        mock_check.side_effect = lambda url: checked(url)
        cases = (
            (SSLError("bad certificate"), "certificate"),
            (ReadTimeoutError(None, "/", "timed out"), "too long"),
            (NewConnectionError(None, "refused"), "Could not connect"),
            (ProtocolError("connection reset"), "invalid response"),
            (OSError("network down"), "Invalid URL or webpage response"),
        )
        for error, text in cases:
            with self.subTest(error=type(error).__name__):
                mock_open.side_effect = error
                result = pf.fetch_html(self.URL)
                self.assertFalse(result["ok"])
                self.assertIn(text, result["error"])

    def test_result_always_has_the_same_keys(self, mock_check, mock_open):
        keys = {"ok", "html", "final_url", "status_code", "content_type", "redirects", "error"}

        self.serve(mock_check, mock_open, make_response())
        self.assertEqual(set(pf.fetch_html(self.URL)), keys)

        mock_check.side_effect = pf.PageFetchError("blocked")
        self.assertEqual(set(pf.fetch_html(self.URL)), keys)


if __name__ == "__main__":
    unittest.main()