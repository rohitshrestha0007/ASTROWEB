"""
page_fetcher.py - AstroWeb safe webpage downloader.

Downloads a page's HTML so html_analyzer can inspect it, without letting a
malicious URL turn AstroWeb into a tool for attacking private networks (SSRF).

    from detection.page_fetcher import fetch_html

    page = fetch_html("https://example.com")
    if page["ok"]:
        report = analyze_html(page["html"], page["final_url"])   # use final_url, not the input

Security protections:
  * Only http and https, only ports 80 and 443, no "user:password@" URLs.
  * Every IP address the name resolves to must be public (no localhost, 10.x, 192.168.x,
    169.254.169.254 cloud metadata, IPv6 private ranges or IPv4-mapped tricks).
  * DNS is looked up ONCE and the connection goes to that exact checked IP, so the
    answer cannot be swapped for 127.0.0.1 between the check and the request (DNS rebinding).
  * HTTPS certificates are still verified against the real hostname.
  * Up to 3 redirects are followed, and every hop is checked again from scratch.
  * Timeouts per network step AND a total time limit (stops "slow drip" servers).
  * At most 1 MB is read; compression is refused so a tiny download cannot expand into gigabytes.
  * Only HTML is accepted. JavaScript is never run.
"""

from __future__ import annotations

import codecs
import ipaddress
import re
import socket
import time
from urllib.parse import urljoin, urlsplit

import certifi
import urllib3
from urllib3.exceptions import (
    ConnectTimeoutError,
    HTTPError,
    MaxRetryError,
    NewConnectionError,
    ProtocolError,
    ReadTimeoutError,
    SSLError,
)

MAX_HTML_SIZE = 1_000_000           # bytes
MAX_URL_LENGTH = 2048
MAX_REDIRECTS = 3
CONNECT_TIMEOUT = 5                 # seconds to open a connection
READ_TIMEOUT = 10                   # seconds to wait for each piece of data
TOTAL_TIMEOUT = 15                  # seconds for the whole download, including redirects
ALLOWED_PORTS = {"http": 80, "https": 443}
REDIRECT_CODES = {301, 302, 303, 307, 308}

HEADERS = {
    "User-Agent": "AstroWeb-Security-Scanner/1.0",
    "Accept": "text/html,application/xhtml+xml",
    "Accept-Encoding": "identity",          # no compression: blocks decompression bombs
    "Connection": "close",
}

_CHARSET_HEADER = re.compile(r"charset=[\"']?([\w.:-]+)", re.IGNORECASE)
_CHARSET_META = re.compile(rb"<meta[^>]+charset=[\"']?([\w.:-]+)", re.IGNORECASE)


class PageFetchError(Exception):
    """Raised when a webpage cannot be fetched safely."""


# Address checks
def is_public_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True only for normal internet addresses."""
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped               # ::ffff:127.0.0.1 is really 127.0.0.1
    return address.is_global and not address.is_multicast


def resolve_public_ip(hostname: str, port: int) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """
    Look up the hostname ONCE and return an address to connect to.
    Every address in the answer must be public, otherwise the whole request is refused.
    """
    try:
        addresses = [ipaddress.ip_address(hostname)]
    except ValueError:
        try:
            records = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError):
            raise PageFetchError("Unable to resolve the website's hostname.") from None
        addresses = list(dict.fromkeys(
            ipaddress.ip_address(record[4][0].split("%")[0]) for record in records
        ))

    if not addresses:
        raise PageFetchError("The website's hostname has no IP addresses.")
    for address in addresses:
        if not is_public_ip(address):
            raise PageFetchError("Access to private or non-public IP addresses is blocked.")
    return addresses[0]


def check_url(url: str) -> tuple:
    """Validate one URL (the first one or a redirect target). Returns its parts and pinned IP."""
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LENGTH:
        raise PageFetchError("Invalid or too long URL.")

    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_PORTS:
        raise PageFetchError("Only HTTP and HTTPS URLs are allowed.")
    if parts.username is not None or parts.password is not None:
        raise PageFetchError("URLs containing credentials are blocked.")

    hostname = (parts.hostname or "").rstrip(".")
    if not hostname:
        raise PageFetchError("Invalid website hostname.")

    port = parts.port                                   # .port raises ValueError if invalid
    if port is None:
        port = ALLOWED_PORTS[scheme]
    if port != ALLOWED_PORTS[scheme]:
        raise PageFetchError("Non-standard website ports are blocked.")

    try:
        ascii_host = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        raise PageFetchError("Invalid website hostname.") from None

    ip = resolve_public_ip(ascii_host, port)
    return parts, scheme, ascii_host, port, ip


# Downloading
def _open(parts, scheme: str, ascii_host: str, port: int, ip, remaining: float):
    """Connect to the already-checked IP, while TLS and the Host header use the real name."""
    timeout = urllib3.Timeout(
        connect=min(CONNECT_TIMEOUT, remaining),
        read=min(READ_TIMEOUT, remaining),
    )
    if scheme == "https":
        pool = urllib3.HTTPSConnectionPool(
            str(ip), port=port, timeout=timeout, retries=False, maxsize=1,
            cert_reqs="CERT_REQUIRED", ca_certs=certifi.where(),
            server_hostname=ascii_host,                 # SNI: which site we want
            assert_hostname=ascii_host,                 # certificate must match the real name
        )
    else:
        pool = urllib3.HTTPConnectionPool(str(ip), port=port, timeout=timeout, retries=False, maxsize=1)

    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    response = pool.urlopen(
        "GET", path,
        headers={**HEADERS, "Host": ascii_host},
        redirect=False, retries=False, preload_content=False,
        decode_content=False, assert_same_host=False,
    )
    return pool, response


def _read_limited(response, deadline: float) -> bytes:
    """Read at most MAX_HTML_SIZE bytes, and stop if the total time limit passes."""
    declared = response.headers.get("Content-Length", "")
    if declared.isdigit() and int(declared) > MAX_HTML_SIZE:
        raise PageFetchError("Webpage exceeds the 1 MB size limit.")

    content = bytearray()
    while True:
        if time.monotonic() > deadline:
            raise PageFetchError("The website took too long to send its page.")
        chunk = response.read1(8192)        # returns as soon as ANY data arrives, so slow drips are caught
        if not chunk:
            break
        content.extend(chunk)
        if len(content) > MAX_HTML_SIZE:
            raise PageFetchError("Webpage exceeds the 1 MB size limit.")
    return bytes(content)


def _decode(content: bytes, content_type: str) -> str:
    """Pick the page's text encoding safely: header, then <meta charset>, then UTF-8."""
    if content.startswith(codecs.BOM_UTF8):
        return content.decode("utf-8-sig", errors="replace")

    candidates = []
    header = _CHARSET_HEADER.search(content_type)
    if header:
        candidates.append(header.group(1))
    meta = _CHARSET_META.search(content[:4096])
    if meta:
        candidates.append(meta.group(1).decode("ascii", "ignore"))
    candidates.append("utf-8")

    for name in candidates:
        try:
            codec = codecs.lookup(name)             # unknown names raise LookupError
        except LookupError:
            continue
        if codec.name in {"utf-7", "utf_7"}:
            continue                                # UTF-7 is a known XSS trick, never use it
        return content.decode(codec.name, errors="replace")
    return content.decode("utf-8", errors="replace")


def _result(url, ok=False, html="", final_url=None, status_code=None,
            content_type=None, redirects=None, error=None) -> dict:
    return {
        "ok": ok,
        "html": html,
        "final_url": final_url or url,
        "status_code": status_code,
        "content_type": content_type,
        "redirects": redirects or [],
        "error": error,
    }


def fetch_html(url: str) -> dict:
    """
    Safely download a page's HTML.

    Returns:
        {
            "ok": True/False,
            "html": "...",                 # "" when ok is False
            "final_url": "...",            # URL after redirects: give THIS to analyze_html()
            "status_code": 200,
            "content_type": "text/html; charset=utf-8",
            "redirects": ["http://a.com", ...],   # every hop followed (a phishing signal too)
            "error": "..." or None
        }
    """
    deadline = time.monotonic() + TOTAL_TIMEOUT
    current = url.strip() if isinstance(url, str) else url
    redirects: list[str] = []
    status = None

    try:
        for _ in range(MAX_REDIRECTS + 1):
            parts, scheme, ascii_host, port, ip = check_url(current)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise PageFetchError("The website took too long to respond.")

            pool, response = _open(parts, scheme, ascii_host, port, ip, remaining)
            try:
                status = response.status
                content_type = response.headers.get("Content-Type", "")

                if status in REDIRECT_CODES:
                    location = response.headers.get("Location")
                    if not location:
                        raise PageFetchError("Website sent a redirect without a destination.")
                    redirects.append(current)
                    current = urljoin(current, location.strip())
                    continue                        # the new URL is fully re-checked at the top

                if status >= 400:
                    raise PageFetchError(f"Website returned an error (HTTP {status}).")
                if not 200 <= status < 300:
                    raise PageFetchError(f"Unexpected response from website (HTTP {status}).")

                lowered = content_type.lower()
                if "text/html" not in lowered and "application/xhtml+xml" not in lowered:
                    raise PageFetchError("The website did not return HTML content.")
                if response.headers.get("Content-Encoding", "identity").lower() not in {"", "identity"}:
                    raise PageFetchError("The website sent compressed content, which is not accepted.")

                html = _decode(_read_limited(response, deadline), content_type)
                return _result(url, True, html, current, status, content_type, redirects)
            finally:
                response.release_conn()
                pool.close()

        raise PageFetchError(f"Too many redirects (more than {MAX_REDIRECTS}).")

    except PageFetchError as error:
        message = str(error)
    except SSLError:
        message = "The website's HTTPS certificate could not be verified."
    except (NewConnectionError, MaxRetryError):
        message = "Could not connect to the website."
    except (ConnectTimeoutError, ReadTimeoutError):
        message = "The website took too long to respond."
    except (ProtocolError, HTTPError):
        message = "The website sent an invalid response."
    except (ValueError, UnicodeError, OSError):
        message = "Invalid URL or webpage response."

    return _result(url, final_url=current if isinstance(current, str) else None,
                   status_code=status, redirects=redirects, error=message)