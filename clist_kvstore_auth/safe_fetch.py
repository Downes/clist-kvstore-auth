# Safe fetching of issuer metadata and keys (CList service-authentication
# spec, section 8: https://clist.mooc.ca/docs/service-authentication.md).
#
# An issuer address comes from an unverified token, so every fetch here is a
# request to an address an attacker may choose. The rules:
#   - https only, canonical origin form (section 4.1) for the issuer;
#   - resolve the host once, refuse it if ANY address is non-public, then
#     connect to that checked address itself — not a second lookup, which DNS
#     rebinding could point somewhere else. TLS is still verified against the
#     hostname, so a pinned address can't impersonate another site;
#   - no redirects (http.client never follows them; anything but 200 fails);
#   - one overall deadline (5 s) and a 64 KiB cap on the body;
#   - a bounded cache with a short negative TTL, so a failing or hostile issuer
#     costs at most one fetch per minute.
#
# Standard library only, so the asyncio variant can reuse it later (in a thread).

import http.client
import ipaddress
import json
import re
import socket
import ssl
import threading
import time
from collections import OrderedDict
from urllib.parse import urlsplit

TIMEOUT = 5.0
MAX_BYTES = 64 * 1024
_HOST_CHARS = re.compile(r"^[a-z0-9.-]+$")


class FetchError(Exception):
    """Any refusal or failure while fetching; the message is for logs only."""


def canonical_origin(value):
    """Return value if it is a canonical https origin (section 4.1), else None:
    lowercase host, default port omitted, no user info, path, query, fragment
    or trailing slash. Same rule kvstore applies to its own ISSUER_URL."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme != "https" or not parts.hostname:
        return None
    if parts.username is not None or parts.password is not None:
        return None
    # A host name is letters, digits, dots and hyphens; no percent escapes
    # or other characters a URL parser might pass through.
    if not _HOST_CHARS.match(parts.hostname):
        return None
    if parts.path or parts.query or parts.fragment or "#" in value or "?" in value:
        return None
    rebuilt = f"https://{parts.hostname}" + (f":{port}" if port and port != 443 else "")
    return value if value == rebuilt else None


def is_public_address(addr):
    """True only for globally routable unicast addresses. Refuses loopback,
    private, link-local, unique-local, shared (CGNAT), reserved, multicast and
    unspecified ranges, including IPv4 addresses wrapped in IPv6."""
    try:
        ip = ipaddress.ip_address(addr.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif ip.sixtofour is not None:
            ip = ip.sixtofour
        elif ip.teredo is not None:
            return False
    return ip.is_global and not ip.is_multicast


# Replaced in tests; same signature as socket.getaddrinfo.
_resolve = socket.getaddrinfo


def _checked_address(host, port):
    try:
        infos = _resolve(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError) as exc:
        raise FetchError(f"cannot resolve {host}: {exc}") from None
    addrs = [info[4][0] for info in infos]
    if not addrs:
        raise FetchError(f"no address for {host}")
    bad = [a for a in addrs if not is_public_address(a)]
    if bad:
        raise FetchError(f"{host} resolves to a non-public address")
    return addrs[0]


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS to an address already checked, with SNI, certificate and Host
    header all for the original hostname."""

    def __init__(self, host, port, address, timeout):
        super().__init__(host, port, timeout=timeout,
                         context=ssl.create_default_context())
        self._address = address

    def connect(self):
        sock = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def fetch_json(url, timeout=TIMEOUT, max_bytes=MAX_BYTES):
    """GET url under the rules above and return the parsed JSON object.
    Raises FetchError on anything else. Sends no credentials."""
    deadline = time.monotonic() + timeout
    try:
        parts = urlsplit(url)
        port = parts.port or 443
    except ValueError:
        raise FetchError("bad URL") from None
    if parts.scheme != "https" or not parts.hostname:
        raise FetchError("only https URLs are fetched")
    if parts.username is not None or parts.password is not None:
        raise FetchError("user info not allowed in URL")
    host = parts.hostname
    address = _checked_address(host, port)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")

    conn = _PinnedHTTPSConnection(host, port, address, timeout)
    try:
        conn.request("GET", path, headers={"Accept": "application/json",
                                           "User-Agent": "clist-kvstore-auth"})
        resp = conn.getresponse()
        if resp.status != 200:
            raise FetchError(f"HTTP {resp.status} from {host}")
        length = resp.getheader("Content-Length")
        if length and length.isdigit() and int(length) > max_bytes:
            raise FetchError("response too large")
        body = b""
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise FetchError("timed out")
            conn.sock.settimeout(remaining)
            chunk = resp.read1(8192)
            if not chunk:
                break
            body += chunk
            if len(body) > max_bytes:
                raise FetchError("response too large")
    except (OSError, http.client.HTTPException) as exc:
        raise FetchError(f"fetch failed for {host}: {exc.__class__.__name__}") from None
    finally:
        conn.close()
    try:
        data = json.loads(body)
    except ValueError:
        raise FetchError("response is not JSON") from None
    if not isinstance(data, dict):
        raise FetchError("response is not a JSON object")
    return data


class TTLCache:
    """Small thread-safe LRU cache whose entries expire. Failures are cached
    too (as the exception), for a shorter time."""

    def __init__(self, max_entries=64, ttl=600.0, negative_ttl=60.0):
        self.max_entries = max_entries
        self.ttl = ttl
        self.negative_ttl = negative_ttl
        self._data = OrderedDict()
        self._lock = threading.Lock()

    def get_or_load(self, key, loader, max_age=None):
        """Return the cached value for key, loading it if absent or expired.
        max_age, if given, forces a reload of a value older than that many
        seconds (used to refetch keys when a token names an unknown kid)."""
        now = time.monotonic()
        with self._lock:
            entry = self._data.get(key)
            if entry is not None:
                loaded_at, expires, value = entry
                fresh = now < expires and (max_age is None or now - loaded_at < max_age)
                if fresh:
                    self._data.move_to_end(key)
                    if isinstance(value, FetchError):
                        raise value
                    return value
        try:
            value = loader()
            ttl = self.ttl
        except FetchError as exc:
            value = exc
            ttl = self.negative_ttl
        with self._lock:
            self._data[key] = (now, now + ttl, value)
            self._data.move_to_end(key)
            while len(self._data) > self.max_entries:
                self._data.popitem(last=False)
        if isinstance(value, FetchError):
            raise value
        return value

    def clear(self):
        with self._lock:
            self._data.clear()
